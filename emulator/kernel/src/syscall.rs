//! 绑定 guest ntdll 的系统服务号，处理 Windows x64 syscall ABI。

mod completion;
mod event;
mod file;
mod memory;
mod process;
mod registry;
mod system;
mod time;

use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot, Register};
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::{Error, files::Files, memory::Memory, processes::Processes, registry::Registry};

pub use completion::CompletionObjects;
pub use event::EVENT_ALL_ACCESS;

const ALLOCATION_GRANULARITY: u64 = 0x1_0000;
const CURRENT_PROCESS: u64 = u64::MAX;
const INVALID_INFO_CLASS: u32 = 0xc000_0003;
const INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const ACCESS_VIOLATION: u32 = 0xc000_0005;
const INVALID_HANDLE: u32 = 0xc000_0008;
const INVALID_CID: u32 = 0xc000_000b;
const INVALID_PARAMETER: u32 = 0xc000_000d;
const OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
const NO_YIELD_PERFORMED: u32 = 0x4000_0024;
pub const STATUS_ALERTED: u32 = 0x101;
const STATUS_TIMEOUT: u32 = 0x102;

/// 同步 I/O 和完成端口共享的 x64 IO_STATUS_BLOCK。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct IoStatusBlock {
    status: U32,
    reserved: U32,
    information: U64,
}

impl IoStatusBlock {
    /// 将 NTSTATUS 与对应的操作信息编码为 guest 结构。
    fn new(status: u32, information: u64) -> Self {
        Self {
            status: status.into(),
            reserved: U32::ZERO,
            information: information.into(),
        }
    }
}

/// 由服务号选中的 Windows 原生系统服务。
#[derive(Clone, Copy)]
enum NativeSystemService {
    Memory(memory::Operation),
    QuerySystem,
    QuerySystemExtended,
    QueryMemory,
    FlushInstructions,
    QueryProcess,
    OpenKey,
    QueryValueKey,
    SetValueKey,
    OpenFile,
    CreateFile,
    ReadFile,
    QueryFile,
    QueryVolume,
    FileAttributes,
    FullFileAttributes,
    CreateEvent,
    CreateWaitCompletionPacket,
    CreateIoCompletion,
    SetIoCompletion,
    RemoveIoCompletion,
    Close,
    QueryCounter,
    Delay,
    WaitForThreadAlert,
    AlertThread(bool),
    Yield,
}

impl NativeSystemService {
    const ALL: [Self; 31] = [
        Self::Memory(memory::Operation::Allocate),
        Self::Memory(memory::Operation::AllocateEx),
        Self::Memory(memory::Operation::Free),
        Self::Memory(memory::Operation::Protect),
        Self::QuerySystem,
        Self::QuerySystemExtended,
        Self::QueryMemory,
        Self::FlushInstructions,
        Self::QueryProcess,
        Self::OpenKey,
        Self::QueryValueKey,
        Self::SetValueKey,
        Self::OpenFile,
        Self::CreateFile,
        Self::ReadFile,
        Self::QueryFile,
        Self::QueryVolume,
        Self::FileAttributes,
        Self::FullFileAttributes,
        Self::CreateEvent,
        Self::CreateWaitCompletionPacket,
        Self::CreateIoCompletion,
        Self::SetIoCompletion,
        Self::RemoveIoCompletion,
        Self::Close,
        Self::QueryCounter,
        Self::Delay,
        Self::WaitForThreadAlert,
        Self::AlertThread(false),
        Self::AlertThread(true),
        Self::Yield,
    ];

    /// 返回可由实际 ntdll 导出定位的服务名。
    fn name(self) -> &'static str {
        match self {
            Self::Memory(operation) => operation.name(),
            Self::QuerySystem => "NtQuerySystemInformation",
            Self::QuerySystemExtended => "NtQuerySystemInformationEx",
            Self::QueryMemory => "NtQueryVirtualMemory",
            Self::FlushInstructions => "NtFlushInstructionCache",
            Self::QueryProcess => "NtQueryInformationProcess",
            Self::OpenKey => "NtOpenKey",
            Self::QueryValueKey => "NtQueryValueKey",
            Self::SetValueKey => "NtSetValueKey",
            Self::OpenFile => "NtOpenFile",
            Self::CreateFile => "NtCreateFile",
            Self::ReadFile => "NtReadFile",
            Self::QueryFile => "NtQueryInformationFile",
            Self::QueryVolume => "NtQueryVolumeInformationFile",
            Self::FileAttributes => "NtQueryAttributesFile",
            Self::FullFileAttributes => "NtQueryFullAttributesFile",
            Self::CreateEvent => "NtCreateEvent",
            Self::CreateWaitCompletionPacket => "NtCreateWaitCompletionPacket",
            Self::CreateIoCompletion => "NtCreateIoCompletion",
            Self::SetIoCompletion => "NtSetIoCompletion",
            Self::RemoveIoCompletion => "NtRemoveIoCompletion",
            Self::Close => "NtClose",
            Self::QueryCounter => "NtQueryPerformanceCounter",
            Self::Delay => "NtDelayExecution",
            Self::WaitForThreadAlert => "NtWaitForAlertByThreadId",
            Self::AlertThread(false) => "NtAlertThreadByThreadId",
            Self::AlertThread(true) => "NtAlertThreadByThreadIdEx",
            Self::Yield => "NtYieldExecution",
        }
    }
}

/// 当前 guest 在实际 ntdll 导出上绑定的系统服务表。
pub struct SyscallTable {
    services: BTreeMap<u32, NativeSystemService>,
}

/// 单次系统调用使用的 guest 对象和调度信息。
pub struct Environment<'a> {
    pub memory: &'a mut Memory,
    pub registry: &'a mut Registry,
    pub files: &'a mut Files,
    pub processes: &'a mut Processes,
    pub completions: &'a mut CompletionObjects,
    pub contains_image: &'a dyn Fn(u64, u64) -> bool,
    pub image_base: &'a dyn Fn(u64) -> Option<u64>,
    pub clock_ms: u64,
    pub has_ready_thread: bool,
    pub scheduler: &'a mut dyn SchedulerServices,
}

/// NT 服务使用调度器持有的同步对象、线程句柄和通知状态。
pub trait SchedulerServices {
    /// 在 Win32 和 NT 共用的对象表创建无名事件。
    fn create_event(&mut self, access: u32, manual: bool, signaled: bool) -> u64;
    /// 关闭调度器持有的同步对象或线程句柄。
    fn close_handle(&mut self, handle: u64) -> bool;
    /// 消耗当前线程已经收到的按 TID 通知。
    fn consume_alert(&mut self) -> bool;
    /// 向当前 guest 中的目标线程发出按 TID 通知。
    fn alert_thread(&mut self, id: u32) -> bool;
}

/// 恢复用户态寄存器后，runtime 负责应用的线程调度动作。
pub enum Action {
    Continue,
    Yield,
    WaitUntil(u64),
    WaitForThreadAlert(Option<u64>),
}

/// 供 runtime 写入执行报告的分派结果。
pub enum Dispatch {
    Completed {
        service: &'static str,
        status: u32,
        action: Action,
    },
    Unsupported {
        number: u32,
    },
}

impl SyscallTable {
    /// 从真实 x64 thunk 读取服务号，建立当前资产对应的分发表。
    pub fn bind<E: From<Error>>(
        cpu: &Machine,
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
        Ok(Self { services })
    }

    /// 在实际 SYSCALL 处派发服务，再恢复 Windows x64 用户态约定。
    pub fn dispatch(
        &self,
        pc: u64,
        cpu: &mut Machine,
        env: Environment<'_>,
    ) -> Result<Dispatch, Error> {
        let number = dword(cpu.reg(Register::RAX)?);
        let mut opcode = [0; 2];
        cpu.read(pc, &mut opcode)?;
        let Some(service) = self
            .services
            .get(&number)
            .copied()
            .filter(|_| opcode == [0x0f, 0x05])
        else {
            return Ok(Dispatch::Unsupported { number });
        };
        // 只把服务所需的内核状态传给对应的处理模块。
        let mut call = Call { cpu };
        let mut action = Action::Continue;
        let status = match service {
            NativeSystemService::Memory(operation) => {
                operation.dispatch(&mut call, env.memory, env.contains_image)?
            }
            NativeSystemService::QuerySystem => system::query(&mut call)?,
            NativeSystemService::QuerySystemExtended => system::query_extended(&mut call)?,
            NativeSystemService::QueryMemory => {
                memory::query(&mut call, env.memory, env.image_base)?
            }
            NativeSystemService::FlushInstructions => memory::flush(&mut call)?,
            NativeSystemService::QueryProcess => process::query(&mut call)?,
            NativeSystemService::OpenKey => registry::open(&mut call, env.registry)?,
            NativeSystemService::QueryValueKey => registry::query(&mut call, env.registry)?,
            NativeSystemService::SetValueKey => registry::set(&mut call, env.registry)?,
            NativeSystemService::OpenFile => file::open(&mut call, env.files, false)?,
            NativeSystemService::CreateFile => file::open(&mut call, env.files, true)?,
            NativeSystemService::ReadFile => file::read(&mut call, env.files)?,
            NativeSystemService::QueryFile => file::query(&mut call, env.files)?,
            NativeSystemService::QueryVolume => {
                file::query_volume(&mut call, env.files, env.processes)?
            }
            NativeSystemService::FileAttributes => file::attributes(&mut call, env.files, false)?,
            NativeSystemService::FullFileAttributes => {
                file::attributes(&mut call, env.files, true)?
            }
            NativeSystemService::CreateEvent => event::create(&mut call, env.scheduler)?,
            NativeSystemService::CreateWaitCompletionPacket => {
                completion::create_packet(&mut call, env.completions)?
            }
            NativeSystemService::CreateIoCompletion => {
                completion::create_port(&mut call, env.completions)?
            }
            NativeSystemService::SetIoCompletion => completion::post(&call, env.completions)?,
            NativeSystemService::RemoveIoCompletion => {
                completion::remove(&mut call, env.completions)?
            }
            NativeSystemService::Close => {
                let handle = call.argument(0)?;
                if env.files.close(handle)
                    || env.processes.close(handle)
                    || env.registry.close_native(handle)
                    || env.completions.close(handle)
                    || env.scheduler.close_handle(handle)
                {
                    0
                } else {
                    INVALID_HANDLE
                }
            }
            NativeSystemService::QueryCounter => time::counter(&mut call, env.clock_ms)?,
            NativeSystemService::Delay => {
                let (status, wait) = time::delay(&call, env.clock_ms)?;
                action = wait;
                status
            }
            NativeSystemService::WaitForThreadAlert => {
                let timeout = call.argument(1)?;
                let deadline = if timeout == 0 {
                    Ok(None)
                } else {
                    time::deadline(&call, timeout, env.clock_ms)?.map(Some)
                };
                match deadline {
                    Err(status) => status,
                    Ok(_) if env.scheduler.consume_alert() => STATUS_ALERTED,
                    Ok(Some(deadline)) if deadline <= env.clock_ms => STATUS_TIMEOUT,
                    Ok(deadline) => {
                        action = Action::WaitForThreadAlert(deadline);
                        0
                    }
                }
            }
            NativeSystemService::AlertThread(_) => {
                // 单进程按 TID 交接信号。Ex 入口的锁提示不参与 guest 调度选择。
                let thread = u32::try_from(call.argument(0)?).ok();
                if thread.is_some_and(|id| env.scheduler.alert_thread(id)) {
                    0
                } else {
                    INVALID_CID
                }
            }
            NativeSystemService::Yield if env.has_ready_thread => {
                action = Action::Yield;
                0
            }
            NativeSystemService::Yield => NO_YIELD_PERFORMED,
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
            action,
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

    /// 读取 x64 OBJECT_ATTRIBUTES 中的根句柄和对象路径。
    fn object_name(&self, address: u64) -> Result<Result<(u64, String), u32>, Error> {
        if !self.cpu.allows_access(address, 48, Prot::READ)? {
            return Ok(Err(ACCESS_VIOLATION));
        }
        let mut object = [0; 48];
        self.cpu.read(address, &mut object)?;
        let root = u64::from_le_bytes(object[8..16].try_into().expect("RootDirectory"));
        let name = u64::from_le_bytes(object[16..24].try_into().expect("ObjectName"));
        Ok(self.unicode_string(name)?.map(|text| (root, text)))
    }

    /// 拷贝 x64 UNICODE_STRING 在 guest 中引用的 UTF-16 数据。
    fn unicode_string(&self, address: u64) -> Result<Result<String, u32>, Error> {
        if !self.cpu.allows_access(address, 16, Prot::READ)? {
            return Ok(Err(ACCESS_VIOLATION));
        }
        let mut text = [0; 16];
        self.cpu.read(address, &mut text)?;
        let size = usize::from(u16::from_le_bytes([text[0], text[1]]));
        if size == 0 {
            return Ok(Ok(String::new()));
        }
        if size % 2 != 0 {
            return Ok(Err(INVALID_PARAMETER));
        }
        let buffer = u64::from_le_bytes(text[8..].try_into().expect("UNICODE_STRING Buffer"));
        if !self.cpu.allows_access(buffer, size as u64, Prot::READ)? {
            return Ok(Err(ACCESS_VIOLATION));
        }
        let mut bytes = vec![0; size];
        self.cpu.read(buffer, &mut bytes)?;
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Ok(String::from_utf16(&units).map_err(|_| INVALID_PARAMETER))
    }
}

/// Windows 服务号、状态和标志使用寄存器低 32 位。
#[allow(clippy::cast_possible_truncation)]
fn dword(value: u64) -> u32 {
    value as u32
}
