//! 绑定 guest ntdll 的系统服务号，处理 Windows x64 syscall ABI。

mod atom;
mod completion;
mod csr;
mod device;
mod directory;
mod event;
mod file;
mod memory;
mod nls;
mod process;
mod registry;
mod section;
mod semaphore;
mod system;
mod thread;
mod time;
mod timer;
mod token;
mod trace;
mod wait;
mod win32k;
mod wnf;
mod worker;

use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot, Register};
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::{
    Error, files::Files, memory::Memory, processes::Processes, registry::Registry,
    sections::Sections,
};

pub use atom::Atoms;
pub use completion::CompletionObjects;
pub use csr::CsrSession;
pub use device::Devices;
pub use directory::ObjectDirectories;
pub use event::EVENT_ALL_ACCESS;
pub use memory::ImageMapping;
pub use nls::NlsFiles;
pub use trace::TraceControl;
pub use win32k::{THREAD_DESKTOP, Win32k};
pub use wnf::WnfNotifications;
pub use worker::WorkerLaunch;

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
#[derive(Clone, Copy, Immutable, IntoBytes)]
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
    CurrentProcessor,
    QueryPower,
    QueryDebugFilter,
    InitializeNlsFiles,
    GetNlsSection,
    QueryMemory,
    ReadMemory,
    OpenSection,
    OpenDirectory,
    CreateSection,
    MapSection,
    UnmapSection,
    ConnectPort,
    AlpcRequest,
    AddAtom(bool),
    FindAtom,
    DeleteAtom,
    FlushInstructions,
    QueryProcess,
    SetThread,
    OpenToken(bool),
    OpenThreadToken(bool),
    QueryToken,
    QueryWnf,
    SetWnfEvent,
    SubscribeWnf,
    UnsubscribeWnf,
    QueryLicense,
    OpenKey(bool),
    QueryKey,
    NotifyKey(bool),
    QueryValueKey,
    SetValueKey,
    OpenFile,
    CreateFile,
    DeviceIoControl,
    ReadFile,
    QueryFile,
    QueryVolume,
    FileAttributes,
    FullFileAttributes,
    CreateEvent,
    SetEvent,
    ResetEvent,
    ClearEvent,
    CreateSemaphore,
    QuerySemaphore,
    ReleaseSemaphore,
    WaitForSingleObject,
    WaitForMultipleObjects,
    CreateWaitCompletionPacket,
    AssociateWaitCompletionPacket,
    CancelWaitCompletionPacket,
    CreateIoCompletion,
    SetIoCompletion,
    RemoveIoCompletion,
    CreateWorkerFactory,
    QueryWorkerFactory,
    WorkerFactoryReady,
    ReleaseWorkerFactory,
    WaitForWork,
    SetWorkerFactory,
    CreateTimer2,
    SetTimer2,
    CancelTimer2,
    TraceControl,
    Close,
    QueryCounter,
    Delay,
    WaitForThreadAlert,
    AlertThread(bool),
    Yield,
}

impl NativeSystemService {
    const ALL: &[Self] = &[
        Self::Memory(memory::Operation::Allocate),
        Self::Memory(memory::Operation::AllocateEx),
        Self::Memory(memory::Operation::Free),
        Self::Memory(memory::Operation::Protect),
        Self::QuerySystem,
        Self::QuerySystemExtended,
        Self::CurrentProcessor,
        Self::QueryPower,
        Self::QueryDebugFilter,
        Self::InitializeNlsFiles,
        Self::GetNlsSection,
        Self::QueryMemory,
        Self::ReadMemory,
        Self::OpenSection,
        Self::OpenDirectory,
        Self::CreateSection,
        Self::MapSection,
        Self::UnmapSection,
        Self::ConnectPort,
        Self::AlpcRequest,
        Self::AddAtom(false),
        Self::AddAtom(true),
        Self::FindAtom,
        Self::DeleteAtom,
        Self::FlushInstructions,
        Self::QueryProcess,
        Self::SetThread,
        Self::OpenToken(false),
        Self::OpenToken(true),
        Self::OpenThreadToken(false),
        Self::OpenThreadToken(true),
        Self::QueryToken,
        Self::QueryWnf,
        Self::SetWnfEvent,
        Self::SubscribeWnf,
        Self::UnsubscribeWnf,
        Self::QueryLicense,
        Self::OpenKey(false),
        Self::OpenKey(true),
        Self::QueryKey,
        Self::NotifyKey(false),
        Self::NotifyKey(true),
        Self::QueryValueKey,
        Self::SetValueKey,
        Self::OpenFile,
        Self::CreateFile,
        Self::DeviceIoControl,
        Self::ReadFile,
        Self::QueryFile,
        Self::QueryVolume,
        Self::FileAttributes,
        Self::FullFileAttributes,
        Self::CreateEvent,
        Self::SetEvent,
        Self::ResetEvent,
        Self::ClearEvent,
        Self::CreateSemaphore,
        Self::QuerySemaphore,
        Self::ReleaseSemaphore,
        Self::WaitForSingleObject,
        Self::WaitForMultipleObjects,
        Self::CreateWaitCompletionPacket,
        Self::AssociateWaitCompletionPacket,
        Self::CancelWaitCompletionPacket,
        Self::CreateIoCompletion,
        Self::SetIoCompletion,
        Self::RemoveIoCompletion,
        Self::CreateWorkerFactory,
        Self::QueryWorkerFactory,
        Self::WorkerFactoryReady,
        Self::ReleaseWorkerFactory,
        Self::WaitForWork,
        Self::SetWorkerFactory,
        Self::CreateTimer2,
        Self::SetTimer2,
        Self::CancelTimer2,
        Self::TraceControl,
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
            Self::CurrentProcessor => "NtGetCurrentProcessorNumberEx",
            Self::QueryPower => "NtPowerInformation",
            Self::QueryDebugFilter => "NtQueryDebugFilterState",
            Self::InitializeNlsFiles => "NtInitializeNlsFiles",
            Self::GetNlsSection => "NtGetNlsSectionPtr",
            Self::QueryMemory => "NtQueryVirtualMemory",
            Self::ReadMemory => "NtReadVirtualMemory",
            Self::OpenSection => "NtOpenSection",
            Self::OpenDirectory => "NtOpenDirectoryObject",
            Self::CreateSection => "NtCreateSection",
            Self::MapSection => "NtMapViewOfSection",
            Self::UnmapSection => "NtUnmapViewOfSection",
            Self::ConnectPort => "NtConnectPort",
            Self::AlpcRequest => "NtAlpcSendWaitReceivePort",
            Self::AddAtom(false) => "NtAddAtom",
            Self::AddAtom(true) => "NtAddAtomEx",
            Self::FindAtom => "NtFindAtom",
            Self::DeleteAtom => "NtDeleteAtom",
            Self::FlushInstructions => "NtFlushInstructionCache",
            Self::QueryProcess => "NtQueryInformationProcess",
            Self::SetThread => "NtSetInformationThread",
            Self::OpenToken(false) => "NtOpenProcessToken",
            Self::OpenToken(true) => "NtOpenProcessTokenEx",
            Self::OpenThreadToken(false) => "NtOpenThreadToken",
            Self::OpenThreadToken(true) => "NtOpenThreadTokenEx",
            Self::QueryToken => "NtQueryInformationToken",
            Self::QueryWnf => "NtQueryWnfStateData",
            Self::SetWnfEvent => "NtSetWnfProcessNotificationEvent",
            Self::SubscribeWnf => "NtSubscribeWnfStateChange",
            Self::UnsubscribeWnf => "NtUnsubscribeWnfStateChange",
            Self::QueryLicense => "NtQueryLicenseValue",
            Self::OpenKey(false) => "NtOpenKey",
            Self::OpenKey(true) => "NtOpenKeyEx",
            Self::QueryKey => "NtQueryKey",
            Self::NotifyKey(false) => "NtNotifyChangeKey",
            Self::NotifyKey(true) => "NtNotifyChangeMultipleKeys",
            Self::QueryValueKey => "NtQueryValueKey",
            Self::SetValueKey => "NtSetValueKey",
            Self::OpenFile => "NtOpenFile",
            Self::CreateFile => "NtCreateFile",
            Self::DeviceIoControl => "NtDeviceIoControlFile",
            Self::ReadFile => "NtReadFile",
            Self::QueryFile => "NtQueryInformationFile",
            Self::QueryVolume => "NtQueryVolumeInformationFile",
            Self::FileAttributes => "NtQueryAttributesFile",
            Self::FullFileAttributes => "NtQueryFullAttributesFile",
            Self::CreateEvent => "NtCreateEvent",
            Self::SetEvent => "NtSetEvent",
            Self::ResetEvent => "NtResetEvent",
            Self::ClearEvent => "NtClearEvent",
            Self::CreateSemaphore => "NtCreateSemaphore",
            Self::QuerySemaphore => "NtQuerySemaphore",
            Self::ReleaseSemaphore => "NtReleaseSemaphore",
            Self::WaitForSingleObject => "NtWaitForSingleObject",
            Self::WaitForMultipleObjects => "NtWaitForMultipleObjects",
            Self::CreateWaitCompletionPacket => "NtCreateWaitCompletionPacket",
            Self::AssociateWaitCompletionPacket => "NtAssociateWaitCompletionPacket",
            Self::CancelWaitCompletionPacket => "NtCancelWaitCompletionPacket",
            Self::CreateIoCompletion => "NtCreateIoCompletion",
            Self::SetIoCompletion => "NtSetIoCompletion",
            Self::RemoveIoCompletion => "NtRemoveIoCompletion",
            Self::CreateWorkerFactory => "NtCreateWorkerFactory",
            Self::QueryWorkerFactory => "NtQueryInformationWorkerFactory",
            Self::WorkerFactoryReady => "NtWorkerFactoryWorkerReady",
            Self::ReleaseWorkerFactory => "NtReleaseWorkerFactoryWorker",
            Self::WaitForWork => "NtWaitForWorkViaWorkerFactory",
            Self::SetWorkerFactory => "NtSetInformationWorkerFactory",
            Self::CreateTimer2 => "NtCreateTimer2",
            Self::SetTimer2 => "NtSetTimer2",
            Self::CancelTimer2 => "NtCancelTimer2",
            Self::TraceControl => "NtTraceControl",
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
    win32k: BTreeMap<u32, win32k::Service>,
}

/// 单次系统调用使用的 guest 对象和调度信息。
pub struct Environment<'a> {
    pub memory: &'a mut Memory,
    pub registry: &'a mut Registry,
    pub files: &'a mut Files,
    pub nls: &'a NlsFiles,
    pub sections: &'a mut Sections,
    pub directories: &'a mut ObjectDirectories,
    pub csr: &'a mut CsrSession,
    pub win32k: &'a mut Win32k,
    pub atoms: &'a mut Atoms,
    pub devices: &'a mut Devices,
    pub processes: &'a mut Processes,
    pub completions: &'a mut CompletionObjects,
    pub trace_control: &'a mut TraceControl,
    pub wnf: &'a mut WnfNotifications,
    pub contains_image: &'a dyn Fn(u64, u64) -> bool,
    pub image_mapping: &'a dyn Fn(u64) -> Option<ImageMapping>,
    pub clock_ms: u64,
    pub thread: u32,
    pub teb: u64,
    pub has_ready_thread: bool,
    pub scheduler: &'a mut dyn SchedulerServices,
}

/// NT 服务使用调度器持有的同步对象、线程句柄和通知状态。
pub trait SchedulerServices {
    /// 判断指定线程是否仍属于当前进程的运行环境。
    fn has_thread(&self, id: u32) -> bool;
    /// 返回当前进程尚未退出的线程 TEB，供动态 TLS 跨线程清理。
    fn active_teb_addresses(&self) -> Vec<u64>;
    /// 验证普通线程句柄属于当前进程。
    fn is_thread_handle(&self, handle: u64) -> bool;
    /// 在 Win32 和 NT 共用的对象表创建无名事件。
    fn create_event(&mut self, access: u32, manual: bool, signaled: bool) -> u64;
    /// 从具有等待权限的事件句柄取出事件的内部编号。
    fn event_wait_id(&self, handle: u64) -> Result<u64, u32>;
    /// ETW 需持有事件的置位权限。
    fn event_modify_id(&self, handle: u64) -> Result<u64, u32>;
    /// 在完成包消费事件时重置自动复位事件的信号。
    fn take_event_signal(&mut self, id: u64) -> bool;
    /// 修改事件并返回内部编号和之前的信号状态。
    fn change_signal(&mut self, handle: u64, signal: bool) -> Result<(u64, bool), u32>;
    /// 在共享同步对象表创建无名信号量。
    fn create_semaphore(&mut self, access: u32, count: u32, maximum: u32) -> u64;
    /// 返回信号量的计数和上限。
    fn query_semaphore(&self, handle: u64) -> Result<(u32, u32), u32>;
    /// 发布计数并立即满足已有的同步等待。
    fn release_semaphore(&mut self, handle: u64, count: u32) -> Result<u32, u32>;
    /// 尝试消费一个对象的信号，未就绪时返回调度目标。
    fn take_wait_object(&mut self, handle: u64) -> Result<WaitState, u32>;
    /// 查询句柄对应的等待身份，不消费对象信号。
    fn wait_object(&self, handle: u64) -> Result<WaitObject, u32>;
    /// 在同一调度步骤内消费满足 WaitAny 或 WaitAll 的对象信号。
    fn take_wait_group(&mut self, group: &WaitGroup, timers: &mut CompletionObjects)
    -> Option<u32>;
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
    ProviderResult(&'static str),
    LaunchWorkers(WorkerLaunch),
    Yield,
    WaitUntil(u64),
    WaitForThreadAlert(Option<u64>),
    WaitForIo {
        port: u64,
        deadline: Option<u64>,
        through_factory: bool,
    },
    WaitForObject {
        object: WaitObject,
        deadline: Option<u64>,
    },
    WaitForObjects {
        group: WaitGroup,
        deadline: Option<u64>,
    },
}

/// 可由现有 guest 调度器等待的原生对象身份。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WaitObject {
    Synchronization(u64),
    Timer(u64),
    Thread(u32),
    ExitedProcess(u64),
}

/// 已验证、按调用参数排列的一组等待对象。
#[derive(PartialEq, Eq)]
pub struct WaitGroup {
    pub objects: Vec<WaitObject>,
    pub wait_all: bool,
}

/// 单对象等待已经消费信号，或需要调度器保存等待目标。
pub enum WaitState {
    Signaled(u32),
    Pending(WaitObject),
}
/// 供 runtime 写入执行报告的分派结果。
pub enum Dispatch {
    Completed {
        service: &'static str,
        status: u64,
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
        for &service in NativeSystemService::ALL {
            let entry = resolve(service.name())?;
            services.insert(Self::service_number(cpu, entry)?, service);
        }
        Ok(Self {
            services,
            win32k: BTreeMap::new(),
        })
    }

    /// win32u 首次装载时，根据该映像的实际导出发布会话服务号。
    pub fn bind_win32k<E: From<Error>>(
        &mut self,
        cpu: &Machine,
        resolve: impl Fn(&str) -> Result<u64, E>,
    ) -> Result<(), E> {
        for &service in win32k::Service::ALL {
            self.win32k.insert(
                Self::service_number(cpu, resolve(service.name())?)?,
                service,
            );
        }
        Ok(())
    }

    /// 同一 Windows x64 thunk 布局供 ntdll 和 win32u 使用。
    fn service_number(cpu: &Machine, entry: u64) -> Result<u32, Error> {
        let mut thunk = [0; 8];
        cpu.read(entry, &mut thunk)?;
        Self::decode_service_number(&thunk)
    }

    /// 从导出 thunk 的序言读取 x64 服务号。
    pub fn decode_service_number(thunk: &[u8]) -> Result<u32, Error> {
        let [0x4c, 0x8b, 0xd1, 0xb8, a, b, c, d, ..] = *thunk else {
            return Err(Error::UnsupportedSyscallEntry);
        };
        Ok(u32::from_le_bytes([a, b, c, d]))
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
        if opcode != [0x0f, 0x05] {
            return Ok(Dispatch::Unsupported { number });
        }
        if let Some(&service) = self.win32k.get(&number) {
            let status = service.dispatch(&mut Call { cpu }, env)?;
            Self::resume(cpu, pc, status)?;
            return Ok(Dispatch::Completed {
                service: service.name(),
                status,
                action: Action::Continue,
            });
        }
        let Some(service) = self.services.get(&number).copied() else {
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
            NativeSystemService::CurrentProcessor => system::current_processor(&mut call)?,
            NativeSystemService::QueryPower => system::power_information(&mut call)?,
            // 基础 guest 的内核调试打印筛选器处于关闭状态。
            NativeSystemService::QueryDebugFilter => 0,
            NativeSystemService::InitializeNlsFiles => nls::initialize(&mut call, env.nls)?,
            NativeSystemService::GetNlsSection => nls::section(&mut call, env.nls)?,
            NativeSystemService::QueryMemory => {
                memory::query(&mut call, env.memory, env.image_mapping)?
            }
            NativeSystemService::ReadMemory => memory::read(&mut call, env.processes)?,
            NativeSystemService::OpenSection => section::open(&mut call, env.sections)?,
            NativeSystemService::OpenDirectory => directory::open(&mut call, env.directories)?,
            NativeSystemService::CreateSection => section::create(&mut call, env.sections)?,
            NativeSystemService::MapSection => section::map(&mut call, env.memory, env.sections)?,
            NativeSystemService::UnmapSection => {
                section::unmap(&mut call, env.memory, env.sections)?
            }
            NativeSystemService::ConnectPort => {
                csr::connect(&mut call, env.memory, env.sections, env.csr)?
            }
            NativeSystemService::AlpcRequest => csr::request(&mut call, env.csr, env.thread)?,
            NativeSystemService::AddAtom(extended) => {
                atom::lookup(&mut call, env.atoms, true, extended)?
            }
            NativeSystemService::FindAtom => atom::lookup(&mut call, env.atoms, false, false)?,
            NativeSystemService::DeleteAtom => atom::delete(&call, env.atoms)?,
            NativeSystemService::FlushInstructions => memory::flush(&mut call)?,
            NativeSystemService::QueryProcess => process::query(&mut call)?,
            NativeSystemService::SetThread => thread::set(&mut call, env.scheduler)?,
            NativeSystemService::OpenToken(extended) => {
                token::open(&mut call, env.processes, extended)?
            }
            NativeSystemService::OpenThreadToken(extended) => {
                token::open_thread(&call, env.scheduler, extended)?
            }
            NativeSystemService::QueryToken => token::query(&mut call, env.processes)?,
            NativeSystemService::QueryWnf => wnf::query(&mut call)?,
            NativeSystemService::SetWnfEvent => {
                wnf::set_process_event(&call, env.wnf, env.scheduler)?
            }
            NativeSystemService::SubscribeWnf => wnf::subscribe(&mut call, env.wnf)?,
            NativeSystemService::UnsubscribeWnf => wnf::unsubscribe(&call, env.wnf)?,
            NativeSystemService::QueryLicense => process::query_license(&call)?,
            NativeSystemService::OpenKey(extended) => {
                registry::open(&mut call, env.registry, extended)?
            }
            NativeSystemService::QueryKey => registry::query_key(&mut call, env.registry)?,
            NativeSystemService::NotifyKey(multiple) => {
                registry::notify(&mut call, env.registry, env.scheduler, multiple)?
            }
            NativeSystemService::QueryValueKey => registry::query(&mut call, env.registry)?,
            NativeSystemService::SetValueKey => registry::set(&mut call, env.registry)?,
            NativeSystemService::OpenFile => file::open(&mut call, env.files, env.devices, false)?,
            NativeSystemService::CreateFile => file::open(&mut call, env.files, env.devices, true)?,
            NativeSystemService::DeviceIoControl => {
                let (status, next) = device::control(&mut call, env.devices, env.scheduler)?;
                action = next;
                status
            }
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
            NativeSystemService::CreateSemaphore => semaphore::create(&mut call, env.scheduler)?,
            NativeSystemService::QuerySemaphore => semaphore::query(&mut call, env.scheduler)?,
            NativeSystemService::ReleaseSemaphore => semaphore::release(&mut call, env.scheduler)?,
            NativeSystemService::WaitForSingleObject => {
                let (status, next) = wait::single(
                    &call,
                    env.scheduler,
                    env.completions,
                    env.processes,
                    env.clock_ms,
                )?;
                action = next;
                status
            }
            NativeSystemService::WaitForMultipleObjects => {
                let (status, next) = wait::multiple(&call, env)?;
                action = next;
                status
            }
            NativeSystemService::SetEvent
            | NativeSystemService::ResetEvent
            | NativeSystemService::ClearEvent => event::change(
                &mut call,
                env.completions,
                env.scheduler,
                matches!(service, NativeSystemService::SetEvent),
                !matches!(service, NativeSystemService::ClearEvent),
            )?,
            NativeSystemService::CreateWaitCompletionPacket => {
                completion::create_packet(&mut call, env.completions)?
            }
            NativeSystemService::AssociateWaitCompletionPacket => {
                completion::associate(&mut call, env.completions, env.scheduler)?
            }
            NativeSystemService::CancelWaitCompletionPacket => {
                completion::cancel_packet(&call, env.completions)?
            }
            NativeSystemService::CreateIoCompletion => {
                completion::create_port(&mut call, env.completions)?
            }
            NativeSystemService::SetIoCompletion => completion::post(&call, env.completions)?,
            NativeSystemService::RemoveIoCompletion => {
                let (status, next) = completion::remove(&mut call, env.completions, env.clock_ms)?;
                action = next;
                status
            }
            NativeSystemService::CreateWorkerFactory => worker::create(&mut call, env.completions)?,
            NativeSystemService::QueryWorkerFactory => worker::query(&mut call, env.completions)?,
            NativeSystemService::WorkerFactoryReady => {
                worker::ready(&call, env.completions, env.thread)?
            }
            NativeSystemService::ReleaseWorkerFactory => {
                let (status, next) = worker::release(&call, env.completions)?;
                action = next;
                status
            }
            NativeSystemService::WaitForWork => {
                let (status, next) = worker::wait(&mut call, env.completions, env.thread)?;
                action = next;
                status
            }
            NativeSystemService::SetWorkerFactory => {
                let (status, next) = worker::set(&call, env.completions)?;
                action = next;
                status
            }
            NativeSystemService::CreateTimer2 => timer::create(&mut call, env.completions)?,
            NativeSystemService::SetTimer2 => timer::set(&call, env.completions, env.clock_ms)?,
            NativeSystemService::CancelTimer2 => timer::cancel(&call, env.completions)?,
            NativeSystemService::TraceControl => {
                trace::control(&mut call, env.trace_control, env.scheduler)?
            }
            NativeSystemService::Close => {
                let handle = call.argument(0)?;
                if env.files.close(handle)
                    || env.devices.close(handle)
                    || env.sections.close(handle)
                    || env.directories.close(handle)
                    || env.csr.close(handle, call.cpu, env.memory, env.sections)?
                    || env.processes.close(handle)
                    || env.registry.close_native(handle)
                    || env.completions.close(handle)
                    || env.trace_control.close(handle)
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

        // 等待完成包的线程保存原始参数，唤醒后在同一条 syscall 重新取包。
        if matches!(action, Action::WaitForIo { .. }) {
            // Unicorn 在 syscall 停点返回前可能已经将 CPU 的 RIP 移到下一条指令。
            cpu.set_reg(Register::RIP, pc)?;
        } else {
            Self::resume(cpu, pc, u64::from(status))?;
        }
        Ok(Dispatch::Completed {
            service: service.name(),
            status: u64::from(status),
            action,
        })
    }

    /// 模拟 SYSCALL 覆盖的寄存器，从下一条用户态指令继续执行。
    pub fn resume(cpu: &mut Machine, pc: u64, value: u64) -> Result<(), Error> {
        let next = pc + 2;
        cpu.set_reg(Register::RCX, next)?;
        cpu.set_reg(Register::R11, cpu.reg(Register::EFLAGS)?)?;
        cpu.set_reg(Register::RAX, value)?;
        cpu.set_reg(Register::RIP, next)?;
        Ok(())
    }
}

/// 交付由 NT 或 Win32 注册表变更触发的异步通知。
pub fn complete_registry_notifications(
    cpu: &mut Machine,
    registry: &mut Registry,
    completions: &mut CompletionObjects,
    scheduler: &mut dyn SchedulerServices,
) -> Result<(), Error> {
    for notification in registry.take_notifications() {
        if cpu.allows_access(
            notification.iosb,
            size_of::<IoStatusBlock>() as u64,
            Prot::WRITE,
        )? {
            cpu.write(
                notification.iosb,
                IoStatusBlock::new(notification.status, 0).as_bytes(),
            )?;
        }
        if let Ok((id, _)) = scheduler.change_signal(notification.event, true) {
            completions.signal_event(id, scheduler);
        }
    }
    Ok(())
}

/// 当前 syscall 的参数和 guest 缓冲区访问入口。
struct Call<'a> {
    cpu: &'a mut Machine,
}

/// 参数既可在系统调用寄存器中，也可在用户栈的参数区。
enum ArgumentSlot {
    Register(Register),
    Stack(u64),
}

impl ArgumentSlot {
    /// 内置服务与脚本共用 Windows x64 syscall ABI 的参数定位。
    fn at(cpu: &Machine, index: usize) -> Result<Self, Error> {
        let registers = [Register::R10, Register::RDX, Register::R8, Register::R9];
        if let Some(&register) = registers.get(index) {
            return Ok(Self::Register(register));
        }
        let sp = cpu.reg(Register::RSP)?;
        let address = ((index - registers.len()) as u64)
            .checked_mul(8)
            .and_then(|offset| offset.checked_add(40))
            .and_then(|offset| sp.checked_add(offset))
            .ok_or(Error::SyscallArgument)?;
        Ok(Self::Stack(address))
    }
}

/// 读取实际 syscall 的寄存器或栈参数。
pub fn syscall_argument(cpu: &Machine, index: usize) -> Result<u64, Error> {
    match ArgumentSlot::at(cpu, index)? {
        ArgumentSlot::Register(register) => Ok(cpu.reg(register)?),
        ArgumentSlot::Stack(address) => {
            let mut bytes = [0; 8];
            cpu.read(address, &mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        }
    }
}

/// 将脚本修改写回实际参数槽，供后续回调和内置分派读取。
pub fn set_syscall_argument(cpu: &mut Machine, index: usize, value: u64) -> Result<(), Error> {
    match ArgumentSlot::at(cpu, index)? {
        ArgumentSlot::Register(register) => cpu.set_reg(register, value)?,
        ArgumentSlot::Stack(address) => cpu.write(address, &value.to_le_bytes())?,
    }
    Ok(())
}

impl Call<'_> {
    /// syscall 的首参数在 R10，后续参数沿用寄存器和用户栈约定。
    fn argument(&self, index: usize) -> Result<u64, Error> {
        syscall_argument(self.cpu, index)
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
