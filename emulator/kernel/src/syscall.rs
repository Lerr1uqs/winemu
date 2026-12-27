//! Windows x64 syscall ABI、分发表和 guest 内核服务。

use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot, Register};
use winemu_pe::{PAGE_SIZE, page_align};
use zerocopy::IntoBytes;

use crate::{
    Error, PROCESS_ID, THREAD_ID,
    memory::{GUEST_MEMORY_CAPACITY, MIN_USER_ADDRESS, Memory, Protection, SCRATCH_END},
    registry::{HKLM, Registry},
    system::{BasicSystemInformation, SystemInfoArgs},
};

const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;
const ALLOCATION_GRANULARITY: u64 = 0x1_0000;
const CURRENT_PROCESS: u64 = u64::MAX;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_TOP_DOWN: u32 = 0x10_0000;
const MEM_RESERVE_COMMIT: u32 = MEM_RESERVE | MEM_COMMIT;
const ACCESS_VIOLATION: u32 = 0xc000_0005;
const INVALID_HANDLE: u32 = 0xc000_0008;
const INVALID_PARAMETER: u32 = 0xc000_000d;
const CONFLICTING_ADDRESSES: u32 = 0xc000_0018;

#[derive(Clone, Copy)]
enum Service {
    Allocate,
    AllocateEx,
    Free,
    Protect,
    QuerySystem,
    QueryProcess,
    OpenKey,
}

impl Service {
    const ALL: [Self; 7] = [
        Self::Allocate,
        Self::AllocateEx,
        Self::Free,
        Self::Protect,
        Self::QuerySystem,
        Self::QueryProcess,
        Self::OpenKey,
    ];

    /// 返回可由实际 ntdll 导出定位的服务名。
    fn name(self) -> &'static str {
        match self {
            Self::Allocate => "NtAllocateVirtualMemory",
            Self::AllocateEx => "NtAllocateVirtualMemoryEx",
            Self::Free => "NtFreeVirtualMemory",
            Self::Protect => "NtProtectVirtualMemory",
            Self::QuerySystem => "NtQuerySystemInformation",
            Self::QueryProcess => "NtQueryInformationProcess",
            Self::OpenKey => "NtOpenKey",
        }
    }
}

/// 当前 guest 在实际 ntdll 导出上绑定的系统服务表。
pub struct SyscallTable(BTreeMap<u32, Service>);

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
        for service in Service::ALL {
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
        let mut call = Syscall {
            cpu,
            memory,
            registry,
            contains_image,
        };
        let status = match service {
            Service::QuerySystem => call.query_basic_system()?,
            Service::QueryProcess => call.query_heap_process()?,
            Service::OpenKey => call.open_native_registry_key()?,
            _ => call.virtual_memory_service(service)?,
        };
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

/// 一次系统调用可访问的 guest 内核状态。
struct Syscall<'a> {
    cpu: &'a mut Machine,
    memory: &'a mut Memory,
    registry: &'a mut Registry,
    contains_image: &'a dyn Fn(u64, u64) -> bool,
}

impl Syscall<'_> {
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

    /// ntdll 读取启动选项时，NT 注册表路径仍由 guest 自己的注册表处理。
    fn open_native_registry_key(&mut self) -> Result<u32, Error> {
        let output = self.argument(0)?;
        let attributes = self.argument(2)?;
        if !self.cpu.allows_access(output, 8, Prot::WRITE)?
            || !self.cpu.allows_access(attributes, 48, Prot::READ)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        let mut object = [0; 48];
        self.cpu.read(attributes, &mut object)?;
        let root = u64::from_le_bytes(
            object[8..16]
                .try_into()
                .expect("OBJECT_ATTRIBUTES RootDirectory"),
        );
        let name = u64::from_le_bytes(
            object[16..24]
                .try_into()
                .expect("OBJECT_ATTRIBUTES ObjectName"),
        );
        if !self.cpu.allows_access(name, 16, Prot::READ)? {
            return Ok(ACCESS_VIOLATION);
        }
        let mut text = [0; 16];
        self.cpu.read(name, &mut text)?;
        let size = usize::from(u16::from_le_bytes([text[0], text[1]]));
        let buffer = u64::from_le_bytes(text[8..].try_into().expect("UNICODE_STRING Buffer"));
        if size == 0 || size % 2 != 0 {
            return Ok(INVALID_PARAMETER);
        }
        if !self.cpu.allows_access(buffer, size as u64, Prot::READ)? {
            return Ok(ACCESS_VIOLATION);
        }
        let mut bytes = vec![0; size];
        self.cpu.read(buffer, &mut bytes)?;
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let Ok(path) = String::from_utf16(&units) else {
            return Ok(INVALID_PARAMETER);
        };
        let path = path.to_ascii_uppercase();
        let (root, path) = if root == 0 {
            let Some(subkey) = path.strip_prefix("\\REGISTRY\\MACHINE\\") else {
                return Ok(0xc000_003a); // STATUS_OBJECT_PATH_NOT_FOUND
            };
            (u64::from(HKLM), subkey)
        } else {
            (root, path.as_str())
        };
        match self.registry.open(root, path, false) {
            Ok((handle, _)) => {
                self.cpu.write(output, &handle.to_le_bytes())?;
                Ok(0)
            }
            Err(6) => Ok(INVALID_HANDLE),
            Err(_) => Ok(0xc000_0034), // STATUS_OBJECT_NAME_NOT_FOUND
        }
    }

    /// 堆引导使用当前 guest 的 `ProcessCookie`。
    fn query_heap_process(&mut self) -> Result<u32, Error> {
        if self.argument(0)? != CURRENT_PROCESS {
            return Ok(INVALID_HANDLE);
        }
        if self.argument(1)? != 36 {
            return Ok(0xc000_0003); // STATUS_INVALID_INFO_CLASS
        }
        if self.argument(3)? != 4 {
            return Ok(0xc000_0004); // STATUS_INFO_LENGTH_MISMATCH
        }
        let buffer = self.argument(2)?;
        let returned = self.argument(4)?;
        if !self.cpu.allows_access(buffer, 4, Prot::WRITE)?
            || (returned != 0 && !self.cpu.allows_access(returned, 4, Prot::WRITE)?)
        {
            return Ok(ACCESS_VIOLATION);
        }
        let cookie = (PROCESS_ID << 16) | THREAD_ID;
        self.cpu.write(buffer, &cookie.to_le_bytes())?;
        if returned != 0 {
            self.cpu.write(returned, &4_u32.to_le_bytes())?;
        }
        Ok(0)
    }

    /// 原生堆引导时读取与 guest 虚拟页布局一致的系统元数据。
    fn query_basic_system(&mut self) -> Result<u32, Error> {
        // 堆管理器同时读取本机和仿真地址空间的基本信息；WinEmu 只提供 x64 布局。
        if !matches!(self.argument(0)?, 0 | 62) {
            return Ok(0xc000_0003); // STATUS_INVALID_INFO_CLASS
        }
        let result = BasicSystemInformation::x64(
            &SystemInfoArgs {
                page_size: u32::try_from(PAGE_SIZE).expect("x64 页大小"),
                minimum_address: MIN_USER_ADDRESS,
                maximum_address: SCRATCH_END - 1,
                allocation_granularity: u32::try_from(ALLOCATION_GRANULARITY)
                    .expect("x64 分配粒度"),
            },
            u32::try_from(GUEST_MEMORY_CAPACITY / PAGE_SIZE).expect("guest 物理页数"),
        );
        let data = result.as_bytes();
        let required = u32::try_from(data.len()).expect("x64 系统基本信息结构长度");
        let output = self.argument(1)?;
        let size = dword(self.argument(2)?);
        let returned = self.argument(3)?;
        if returned != 0 {
            if !self.cpu.allows_access(returned, 4, Prot::WRITE)? {
                return Ok(ACCESS_VIOLATION);
            }
            self.cpu.write(returned, &required.to_le_bytes())?;
        }
        if size < required {
            return Ok(0xc000_0004); // STATUS_INFO_LENGTH_MISMATCH
        }
        if !self
            .cpu
            .allows_access(output, data.len() as u64, Prot::WRITE)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        self.cpu.write(output, data)?;
        Ok(0)
    }

    /// 读取 NT 虚拟内存服务共同的进程句柄及输入输出地址。
    fn virtual_memory_service(&mut self, service: Service) -> Result<u32, Error> {
        if self.argument(0)? != CURRENT_PROCESS {
            return Ok(INVALID_HANDLE);
        }
        let base_ptr = self.argument(1)?;
        let standard_allocate = matches!(service, Service::Allocate);
        let allocating = matches!(service, Service::Allocate | Service::AllocateEx);
        let size_ptr = self.argument(if standard_allocate { 3 } else { 2 })?;
        for pointer in [base_ptr, size_ptr] {
            if !self
                .cpu
                .allows_access(pointer, 8, Prot::READ | Prot::WRITE)?
            {
                return Ok(ACCESS_VIOLATION);
            }
        }
        let mut base_bytes = [0; 8];
        let mut size_bytes = [0; 8];
        self.cpu.read(base_ptr, &mut base_bytes)?;
        self.cpu.read(size_ptr, &mut size_bytes)?;
        let requested = u64::from_le_bytes(base_bytes);
        let length = u64::from_le_bytes(size_bytes);
        let flags = dword(self.argument(if standard_allocate { 4 } else { 3 })?);
        let alignment = if allocating && flags & MEM_RESERVE != 0 {
            ALLOCATION_GRANULARITY
        } else {
            PAGE_SIZE
        };
        let mut base = requested & !(alignment - 1);
        let Some(end) = requested
            .checked_add(length)
            .filter(|end| *end <= SCRATCH_END)
        else {
            return Ok(INVALID_PARAMETER);
        };
        let mut size = if length == 0 {
            0
        } else {
            page_align(end) - base
        };
        let result = match service {
            Service::Allocate | Service::AllocateEx if length != 0 => {
                if standard_allocate && self.argument(2)? != 0 {
                    return Ok(INVALID_PARAMETER);
                }
                if !standard_allocate && !self.heap_address_requirements()? {
                    return Ok(INVALID_PARAMETER);
                }
                let Ok(protection) =
                    Protection::try_from(dword(self.argument(if standard_allocate {
                        5
                    } else {
                        4
                    })?))
                else {
                    return Ok(INVALID_PARAMETER);
                };
                let top_down = flags & MEM_TOP_DOWN != 0;
                match flags & !MEM_TOP_DOWN {
                    MEM_COMMIT if base != 0 => self
                        .memory
                        .protect(self.cpu, base, size, protection, true)
                        .map(|_| ()),
                    MEM_RESERVE | MEM_RESERVE_COMMIT | MEM_COMMIT => self
                        .memory
                        .reserve_aligned(
                            self.cpu,
                            base,
                            size,
                            (flags & MEM_COMMIT != 0).then_some(protection),
                            ALLOCATION_GRANULARITY,
                            top_down,
                        )
                        .map(|address| base = address),
                    _ => return Ok(INVALID_PARAMETER),
                }
            }
            Service::Free if flags == MEM_RELEASE && base == requested => self
                .memory
                .release_prefix(self.cpu, base, size)
                .map(|released| size = released),
            Service::Free if flags == MEM_DECOMMIT => self.memory.decommit(self.cpu, base, size),
            Service::Protect if size != 0 => {
                let Ok(protection) = Protection::try_from(flags) else {
                    return Ok(INVALID_PARAMETER);
                };
                let old_ptr = self.argument(4)?;
                if !self.cpu.allows_access(old_ptr, 4, Prot::WRITE)? {
                    return Ok(ACCESS_VIOLATION);
                }
                self.memory
                    .protect_region(self.cpu, base, size, protection, self.contains_image)
                    .and_then(|old| Ok(self.cpu.write(old_ptr, &(old as u32).to_le_bytes())?))
            }
            _ => return Ok(INVALID_PARAMETER),
        };
        match result {
            Ok(()) => {
                self.cpu.write(base_ptr, &base.to_le_bytes())?;
                self.cpu.write(size_ptr, &size.to_le_bytes())?;
                Ok(0)
            }
            Err(Error::MemoryRequest) => Ok(CONFLICTING_ADDRESSES),
            Err(error) => Err(error),
        }
    }

    /// 当前堆引导传入一项全零的地址范围要求，表示由系统选择地址。
    fn heap_address_requirements(&self) -> Result<bool, Error> {
        let count = self.argument(6)?;
        if count == 0 {
            return Ok(true);
        }
        let pointer = self.argument(5)?;
        if count != 1 || !self.cpu.allows_access(pointer, 16, Prot::READ)? {
            return Ok(false);
        }
        let mut parameter = [0; 16];
        self.cpu.read(pointer, &mut parameter)?;
        let kind = u64::from_le_bytes(
            parameter[..8]
                .try_into()
                .expect("MEM_EXTENDED_PARAMETER Type"),
        );
        let requirements = u64::from_le_bytes(
            parameter[8..]
                .try_into()
                .expect("MEM_EXTENDED_PARAMETER Pointer"),
        );
        if kind != 1 || !self.cpu.allows_access(requirements, 24, Prot::READ)? {
            return Ok(false);
        }
        let mut bytes = [0; 24];
        self.cpu.read(requirements, &mut bytes)?;
        Ok(bytes == [0; 24])
    }
}

/// Windows 服务号、状态和标志使用寄存器低 32 位。
#[allow(clippy::cast_possible_truncation)]
fn dword(value: u64) -> u32 {
    value as u32
}
