//! 绑定 guest ntdll 的系统服务号，处理 Windows x64 syscall ABI。

mod memory;
mod process;
mod registry;
mod system;

use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot, Register};
use winemu_pe::PAGE_SIZE;

use crate::{Error, memory::Memory, registry::Registry};

const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;
const ALLOCATION_GRANULARITY: u64 = 0x1_0000;
const CURRENT_PROCESS: u64 = u64::MAX;
const INVALID_INFO_CLASS: u32 = 0xc000_0003;
const INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const ACCESS_VIOLATION: u32 = 0xc000_0005;
const INVALID_HANDLE: u32 = 0xc000_0008;
const INVALID_PARAMETER: u32 = 0xc000_000d;

/// 由服务号选中的 Windows 原生系统服务。
#[derive(Clone, Copy)]
enum NativeSystemService {
    Memory(memory::Operation),
    QuerySystem,
    QueryProcess,
    OpenKey,
}

impl NativeSystemService {
    const ALL: [Self; 7] = [
        Self::Memory(memory::Operation::Allocate),
        Self::Memory(memory::Operation::AllocateEx),
        Self::Memory(memory::Operation::Free),
        Self::Memory(memory::Operation::Protect),
        Self::QuerySystem,
        Self::QueryProcess,
        Self::OpenKey,
    ];

    /// 返回可由实际 ntdll 导出定位的服务名。
    fn name(self) -> &'static str {
        match self {
            Self::Memory(operation) => operation.name(),
            Self::QuerySystem => "NtQuerySystemInformation",
            Self::QueryProcess => "NtQueryInformationProcess",
            Self::OpenKey => "NtOpenKey",
        }
    }
}

/// 当前 guest 在实际 ntdll 导出上绑定的系统服务表。
pub struct SyscallTable(BTreeMap<u32, NativeSystemService>);

/// 供 runtime 写入执行报告的分派结果。
pub enum Dispatch {
    Completed { service: &'static str, status: u32 },
    Unsupported { number: u32 },
}

impl SyscallTable {
    /// 从真实 x64 thunk 读取服务号，并提供 thunk 所读的共享数据页。
    pub fn bind<E: From<Error>>(
        cpu: &mut Machine,
        resolve: impl Fn(&str) -> Result<u64, E>,
    ) -> Result<Self, E> {
        let mut services = BTreeMap::new();
        for service in NativeSystemService::ALL {
            let entry = resolve(service.name())?;
            let mut thunk = [0; 8];
            cpu.read(entry, &mut thunk).map_err(Error::from)?;
            let [0x4c, 0x8b, 0xd1, 0xb8, a, b, c, d] = thunk else {
                return Err(Error::UnsupportedSyscallEntry.into());
            };
            services.insert(u32::from_le_bytes([a, b, c, d]), service);
        }
        // 共享数据中的分派标志保持零，使原生 thunk 选择 x64 SYSCALL。
        cpu.map(KUSER_SHARED_DATA, PAGE_SIZE, Prot::READ)
            .map_err(Error::from)?;
        Ok(Self(services))
    }

    /// 在实际 SYSCALL 处派发服务，再恢复 Windows x64 用户态约定。
    pub fn dispatch(
        &self,
        pc: u64,
        cpu: &mut Machine,
        memory: &mut Memory,
        registry: &mut Registry,
        contains_image: &dyn Fn(u64, u64) -> bool,
    ) -> Result<Dispatch, Error> {
        let number = dword(cpu.reg(Register::RAX)?);
        let mut opcode = [0; 2];
        cpu.read(pc, &mut opcode)?;
        let Some(service) = self
            .0
            .get(&number)
            .copied()
            .filter(|_| opcode == [0x0f, 0x05])
        else {
            return Ok(Dispatch::Unsupported { number });
        };
        // 只把服务所需的内核状态传给对应的处理模块。
        let mut call = Call { cpu };
        let status = match service {
            NativeSystemService::Memory(operation) => {
                operation.dispatch(&mut call, memory, contains_image)?
            }
            NativeSystemService::QuerySystem => system::query(&mut call)?,
            NativeSystemService::QueryProcess => process::query(&mut call)?,
            NativeSystemService::OpenKey => registry::open(&mut call, registry)?,
        };

        // 模拟 SYSCALL 覆盖的寄存器，并从下一条用户态指令继续执行。
        let next = pc + 2;
        cpu.set_reg(Register::RCX, next)?;
        cpu.set_reg(Register::R11, cpu.reg(Register::EFLAGS)?)?;
        cpu.set_reg(Register::RAX, u64::from(status))?;
        cpu.set_reg(Register::RIP, next)?;
        Ok(Dispatch::Completed {
            service: service.name(),
            status,
        })
    }
}

/// 当前 syscall 的参数和 guest 缓冲区访问入口。
struct Call<'a> {
    cpu: &'a mut Machine,
}

impl Call<'_> {
    /// syscall 的首参数在 R10，后续参数沿用寄存器和用户栈约定。
    fn argument(&self, index: usize) -> Result<u64, Error> {
        let registers = [Register::R10, Register::RDX, Register::R8, Register::R9];
        if let Some(&register) = registers.get(index) {
            return Ok(self.cpu.reg(register)?);
        }
        let sp = self.cpu.reg(Register::RSP)?;
        let address = ((index - registers.len()) as u64)
            .checked_mul(8)
            .and_then(|offset| offset.checked_add(40))
            .and_then(|offset| sp.checked_add(offset))
            .ok_or(Error::SyscallArgument)?;
        let mut bytes = [0; 8];
        self.cpu.read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

/// Windows 服务号、状态和标志使用寄存器低 32 位。
#[allow(clippy::cast_possible_truncation)]
fn dword(value: u64) -> u32 {
    value as u32
}
