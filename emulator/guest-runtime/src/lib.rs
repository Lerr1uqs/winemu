//! Windows PE、Unicorn 和虚拟 Win32 环境的公共执行入口。

mod abi;
mod command;
mod debug;
mod init_once;
mod loader;
mod loader_state;
mod native_heap;
mod process_info;
mod scheduler;
mod syscall_interceptor;
mod tls;
mod token;
mod windows;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
    path::{Path, PathBuf},
};

use thiserror::Error;
use winemu_backend_unicorn::{CpuState, Machine, Prot, Stop};
use winemu_kernel::{
    PEB_ADDRESS, Process, ProcessMemory, TEB_ADDRESS, THREAD_ID, ThreadArgs,
    memory::Memory,
    registry,
    shared_data::SharedUserData,
    syscall::{
        Action, CompletionObjects, Devices, Dispatch, Environment, SyscallTable, TraceControl,
        WaitObject, WorkerLaunch,
    },
};
use winemu_pe::{Image, PAGE_SIZE};

pub use command::{CommandOutput, CommandRequest};
pub use debug::{DebugSnapshot, StackFrame};
pub use loader::Module;
pub use winemu_backend_unicorn::{Instruction, MemoryAccess, Register};
pub use winemu_kernel::files::{FileProperties, MountEntry};
pub use winemu_kernel::memory::Protection;
pub use winemu_kernel::processes::VirtualProcess;
pub use winemu_kernel::registry::Value as RegistryValue;
pub use winemu_pe::Symbol;

use scheduler::{QUANTUM, Scheduler, WorkerStart};
use windows::{ApiRegistry, Effect, Route};

pub const DEFAULT_BUDGET: u64 = 10_000_000;
const TRAP_BASE: u64 = 0x6000_0000_0000;
const TRAP_SIZE: u64 = PAGE_SIZE;
const RETURN_ADDRESS: u64 = TRAP_BASE;
const INTERCEPT_RETURN: u64 = TRAP_BASE + 1;
const ATTACH_RETURN: u64 = TRAP_BASE + 2;
const NESTED_RETURN: u64 = TRAP_BASE + 3;
const STACK_BASE: u64 = 0x7100_0000_0000;
const STACK_SIZE: u64 = 0x10_0000;
const STACK_TOP: u64 = STACK_BASE + STACK_SIZE;
const TEB_SIZE: u64 = PAGE_SIZE * 2;
const EVENT_LIMIT: usize = 65_536;
const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Pe(#[from] winemu_pe::Error),
    #[error(transparent)]
    Backend(#[from] winemu_backend_unicorn::Error),
    #[error("无法读取 {path}: {source}")]
    File {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("无法装载依赖 {path}: {source}")]
    DependencyImage {
        path: PathBuf,
        source: winemu_pe::Error,
    },
    #[error("{0}")]
    Input(&'static str),
    #[error("模块已装载或进程已有主映像：{0}")]
    DuplicateModule(String),
    #[error("无法解析 {library}!{symbol}，请提供 DLL 或注册 API")]
    MissingSymbol { library: String, symbol: Symbol },
    #[error("{importer} 延迟导入 {library}!{symbol} 失败：{source}")]
    DelayImport {
        importer: String,
        library: String,
        symbol: Symbol,
        source: Box<Error>,
    },
    #[error("导出转发成环：{library}!{symbol}")]
    ForwardCycle { library: String, symbol: Symbol },
    #[error("映像无法使用基址 {0:#x}，且没有基址重定位目录")]
    CannotRelocate(u64),
    #[error("DLL_PROCESS_ATTACH 返回 FALSE：{0}")]
    DllAttach(String),
    #[error("guest 地址空间用尽")]
    AddressSpace,
    #[error("无效的 guest 分配、提交或释放请求")]
    MemoryRequest,
    #[error("无法挂载 {0}：Windows 路径冲突或超出虚拟盘容量")]
    MountEntry(String),
    #[error("当前没有可执行的 guest 调用")]
    Idle,
    #[error("guest 调用正在进行")]
    Active,
    #[error("必须先完成当前脚本回调")]
    PendingCallback,
    #[error("guest 执行已经终止")]
    Exited,
    #[error("guest 指令预算耗尽，RIP={0:#x}")]
    Budget(u64),
    #[error("所有 guest 线程正在等待，且没有可触发的虚拟计时器")]
    Deadlock,
    #[error("当前 Windows API 模型不支持直接系统调用，RIP={0:#x}")]
    Syscall(u64),
    #[error("guest 调用了未支持的系统服务 {number:#x}，RIP={pc:#x}，资产 {system32}")]
    NativeSyscall {
        pc: u64,
        number: u32,
        system32: PathBuf,
    },
    #[error("原生进程引导 {routine} 返回失败状态 {status:#x}")]
    NativeHeapInit { routine: &'static str, status: u64 },
    #[error("未建模 guest 中断 {vector:#x}，RIP={pc:#x}")]
    Interrupt { vector: u32, pc: u64 },
    #[error("找不到 Windows API 跳板 {0:#x}")]
    UnknownTrap(u64),
}

impl From<winemu_kernel::Error> for Error {
    /// 保持对脚本暴露的错误类型和诊断文本。
    fn from(error: winemu_kernel::Error) -> Self {
        match error {
            winemu_kernel::Error::Backend(error) => Self::Backend(error),
            winemu_kernel::Error::MemoryRequest => Self::MemoryRequest,
            winemu_kernel::Error::SyscallArgument => Self::Input("API 参数索引超出范围"),
            winemu_kernel::Error::UnsupportedSyscallEntry => {
                Self::Input("选定 ntdll.dll 使用未支持的 x64 系统调用入口")
            }
        }
    }
}

/// 执行驱动器交给脚本处理的停点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Returned(u64),
    Exited(u32),
    Api(u64),
    Command,
    Breakpoint(u64),
    InterceptorEnter(u64),
    InterceptorLeave(u64),
    SyscallInterceptor(u64),
    DebugLimit(u64),
    Watchpoint(MemoryAccess),
}

/// 独立于脚本停点的可采集结构化事件。
#[derive(Debug, Clone)]
pub enum GuestEvent {
    ModuleLoaded(Module),
    DllAttached(String),
    Api {
        library: String,
        symbol: Symbol,
        address: u64,
    },
    ApiReturned {
        library: String,
        symbol: Symbol,
        address: u64,
        value: u64,
    },
    ProviderStatus {
        name: String,
        value: u64,
    },
    Syscall {
        address: u64,
        service: &'static str,
        status: u64,
    },
    SyscallIntercepted {
        address: u64,
        service: String,
        value: u64,
    },
    Breakpoint(u64),
    Interceptor {
        address: u64,
        entering: bool,
    },
    ThreadCreated(u32),
    ThreadSwitched {
        from: u32,
        to: u32,
    },
    ThreadExited {
        id: u32,
        code: u32,
    },
    ProcessExited(u32),
    FastFail {
        address: u64,
        reason: u32,
    },
    Output {
        stream: u32,
        data: Vec<u8>,
    },
}

/// 可观测事件携带发生时的 guest 线程。
#[derive(Debug, Clone)]
pub struct EventRecord {
    pub thread: u32,
    pub event: GuestEvent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Running,
    Api,
    Command,
    Breakpoint,
    Enter,
    Leave,
    Syscall { address: u64, number: u32 },
    Exited,
}

struct AttachBatch {
    saved: CpuState,
    stack_top: u64,
    rest: VecDeque<InitCall>,
    current: InitCall,
    delay_binding: Option<loader::DelayBinding>,
}

struct InitCall {
    module: Module,
    address: u64,
    dll_main: bool,
    reason: u64,
    publish: bool,
}

struct NestedCall {
    saved: CpuState,
    phase: Phase,
    breakpoint_resume: Option<u64>,
}

struct InterceptFrame {
    id: u64,
    address: u64,
    destination: u64,
}

/// Rust 装配根拥有完整的同进程 CPU、PE、线程及 Windows 环境。
pub struct GuestRuntime {
    cpu: Machine,
    modules: loader::Modules,
    apis: ApiRegistry,
    phase: Phase,
    memory: Memory,
    shared_data: SharedUserData,
    syscalls: Option<SyscallTable>,
    scheduler: Scheduler,
    dirs: Vec<PathBuf>,
    pending_attach: Vec<Module>,
    loader_data: u64,
    loader_entries: BTreeMap<u64, u64>,
    loader_initialization_order: Vec<u64>,
    attaching: BTreeMap<u32, Vec<AttachBatch>>,
    initialized: Vec<Module>,
    thread_start: BTreeSet<u32>,
    thread_end: BTreeMap<u32, u32>,
    tls: tls::TlsState,
    nested: BTreeMap<u32, Vec<NestedCall>>,
    interceptors: BTreeMap<u64, u64>,
    interceptions: BTreeMap<u32, Vec<InterceptFrame>>,
    events: VecDeque<EventRecord>,
    events_dropped: u64,
    output_bytes: usize,
    registry: registry::Registry,
    apartments: windows::com::Apartments,
    files: winemu_kernel::files::Files,
    devices: Devices,
    sections: winemu_kernel::sections::Sections,
    csr: winemu_kernel::syscall::CsrSession,
    win32k: winemu_kernel::syscall::Win32k,
    atoms: winemu_kernel::syscall::Atoms,
    processes: winemu_kernel::processes::Processes,
    completions: CompletionObjects,
    trace_control: TraceControl,
    nls: winemu_kernel::syscall::NlsFiles,
    directories: winemu_kernel::syscall::ObjectDirectories,
    wnf: winemu_kernel::syscall::WnfNotifications,
    desktop: windows::ui::DesktopSession,
    local_allocations: BTreeSet<u64>,
    once_owners: BTreeMap<u64, u32>,
    condition_waits: BTreeMap<u32, windows::sync::ConditionResume>,
    timers: windows::timers::Timers,
    pending_syscall_waits: BTreeMap<u32, (u64, &'static str)>,
    syscall_interceptors: BTreeMap<u32, usize>,
    pending_command: Option<command::PendingCommand>,
    environment: BTreeMap<String, String>,
    environment_blocks: BTreeMap<u64, bool>,
    command_line: [u64; 2],
    command_line_set: bool,
}

impl GuestRuntime {
    /// 初始化 Windows guest 进程、主线程和内置 API 跳板。
    pub fn new() -> Result<Self, Error> {
        let mut cpu = Machine::new(
            TEB_ADDRESS,
            RETURN_ADDRESS,
            TRAP_BASE..TRAP_BASE + TRAP_SIZE,
        )?;
        cpu.map(TRAP_BASE, TRAP_SIZE, Prot::READ | Prot::EXEC)?;
        cpu.write(TRAP_BASE, &[0xcc; 4096])?;
        cpu.map(PEB_ADDRESS, PAGE_SIZE + TEB_SIZE, Prot::READ | Prot::WRITE)?;
        cpu.map(STACK_BASE, STACK_SIZE, Prot::READ | Prot::WRITE)?;
        let shared_data = SharedUserData::install(&mut cpu)?;
        let mut runtime = Self {
            cpu,
            modules: loader::Modules::default(),
            apis: ApiRegistry::new()?,
            phase: Phase::Idle,
            memory: Memory::default(),
            shared_data,
            syscalls: None,
            scheduler: Scheduler::new(),
            dirs: Vec::new(),
            pending_attach: Vec::new(),
            loader_data: 0,
            loader_entries: BTreeMap::new(),
            loader_initialization_order: Vec::new(),
            attaching: BTreeMap::new(),
            initialized: Vec::new(),
            thread_start: BTreeSet::new(),
            thread_end: BTreeMap::new(),
            tls: tls::TlsState::default(),
            nested: BTreeMap::new(),
            interceptors: BTreeMap::new(),
            interceptions: BTreeMap::new(),
            events: VecDeque::new(),
            events_dropped: 0,
            output_bytes: 0,
            registry: registry::Registry::default(),
            apartments: windows::com::Apartments::default(),
            files: winemu_kernel::files::Files::default(),
            devices: Devices::default(),
            sections: winemu_kernel::sections::Sections::default(),
            csr: winemu_kernel::syscall::CsrSession::default(),
            win32k: winemu_kernel::syscall::Win32k::default(),
            atoms: winemu_kernel::syscall::Atoms::default(),
            processes: winemu_kernel::processes::Processes::default(),
            completions: CompletionObjects::default(),
            trace_control: TraceControl::default(),
            nls: winemu_kernel::syscall::NlsFiles::default(),
            directories: winemu_kernel::syscall::ObjectDirectories::default(),
            wnf: winemu_kernel::syscall::WnfNotifications::default(),
            desktop: windows::ui::DesktopSession::default(),
            local_allocations: BTreeSet::new(),
            once_owners: BTreeMap::new(),
            condition_waits: BTreeMap::new(),
            timers: windows::timers::Timers::default(),
            pending_syscall_waits: BTreeMap::new(),
            syscall_interceptors: BTreeMap::new(),
            pending_command: None,
            environment: BTreeMap::new(),
            environment_blocks: BTreeMap::new(),
            command_line: [0; 2],
            command_line_set: false,
        };
        Process::install(&mut runtime)?;
        let loader_data = runtime.allocate(PAGE_SIZE, Protection::ReadWrite)?;
        Process::install_loader_data(&mut runtime, loader_data)?;
        runtime.loader_data = loader_data;
        // CRT 工作者会直接读取 PEB.ProcessParameters，所有堆模式共享同一个进程参数块。
        let parameters = runtime.allocate(PAGE_SIZE, Protection::ReadWrite)?;
        Process::install_parameters(&mut runtime, parameters)?;
        Process::install_thread(
            &mut runtime,
            ThreadArgs {
                teb: TEB_ADDRESS,
                id: THREAD_ID,
                stack_base: STACK_TOP,
                stack_limit: STACK_BASE,
            },
        )?;
        runtime.store_command_line("")?;
        Ok(runtime)
    }

    /// 将宿主授权目录加入 DLL 搜索路径，并读取其中可选的 API-set 数据。
    pub fn add_dll_directory(&mut self, path: &Path) -> Result<(), Error> {
        self.require_idle()?;
        let path = path.canonicalize().map_err(|source| Error::File {
            path: path.into(),
            source,
        })?;
        if !path.is_dir() {
            return Err(Error::Input("DLL 搜索路径必须是目录"));
        }
        if let Some(schema) = loader::find_dll(std::slice::from_ref(&path), "apisetschema.dll")? {
            let bytes = loader::read_pe(&schema)?;
            let section =
                winemu_pe::api_set_section(&bytes)?.ok_or(Error::Input("缺少 .apiset 节"))?;
            let mappings = windows::apiset::parse(section)
                .ok_or(Error::Input("无效或不支持的 API-set schema"))?;
            self.apis.set_contracts(mappings);
        }
        self.dirs.push(path);
        Ok(())
    }

    /// 显式注册一个 API-set 合约的宿主 DLL。
    pub fn api_set(&mut self, contract: &str, host: &str) -> Result<(), Error> {
        self.require_idle()?;
        self.apis.set_contract(contract, host)
    }

    /// 从文件装载主映像或 DLL，同时自动查找其静态依赖。
    pub fn load_path(&mut self, path: &Path) -> Result<Module, Error> {
        self.load_at(path, None)
    }

    /// 装载 PE 文件，允许调用方指定根映像的实际基址。
    pub fn load_at(&mut self, path: &Path, base: Option<u64>) -> Result<Module, Error> {
        self.load_file(path, base, false)
    }

    /// 在当前会话中装载 DLL。已有主映像可继续承载后续装载。
    pub fn dlopen(&mut self, path: &Path, base: Option<u64>) -> Result<Module, Error> {
        self.load_file(path, base, true)
    }

    /// 一个会话只发布一个主映像，调用方也可预先装载自己的 EXE。
    pub fn start_session(&mut self) -> Result<Module, Error> {
        self.require_idle()?;
        let windows = self
            .environment
            .get("SYSTEMROOT")
            .map_or(r"C:\Windows", String::as_str);
        self.csr
            .start(&mut self.cpu, &mut self.memory, &mut self.sections, windows)?;
        self.directories.publish(r"\Windows");
        self.directories.publish(r"\BaseNamedObjects");
        if let Err(error) = self.initialize_session_nls() {
            self.phase = Phase::Exited;
            return Err(error);
        }
        if let Some(base) = self.modules.main {
            return Ok(self.modules.by_base(base).expect("主映像已登记").clone());
        }
        let bytes = winemu_pe::session_host_image()?;
        self.load("winemu-host.exe", &bytes)
    }

    /// 两种装载入口共用同一个解析和链接流程。
    fn load_file(
        &mut self,
        path: &Path,
        base: Option<u64>,
        dll_only: bool,
    ) -> Result<Module, Error> {
        self.require_idle()?;
        let path = path.canonicalize().map_err(|source| Error::File {
            path: path.into(),
            source,
        })?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Input("PE 文件名不是有效 Unicode"))?
            .to_owned();
        let bytes = loader::read_pe(&path)?;
        let image = Image::parse(&bytes)?;
        if dll_only {
            if !image.is_dll {
                return Err(Error::Input("dlopen 的 path 必须指向 Windows x64 DLL"));
            }
            self.start_session()?;
            // 重复打开同一个文件复用原映像和已经排队的初始化。
            if let Some(module) = self
                .modules
                .handle(&loader::module_name(&name))
                .and_then(|base| self.modules.by_base(base))
                .filter(|module| module.path.as_deref() == Some(path.as_path()))
            {
                if base.is_some_and(|base| base != module.base) {
                    return Err(Error::Input("dlopen 的 base 与已装载的 DLL 基址不同"));
                }
                return Ok(module.clone());
            }
        }
        let (module, pending) = self.load_image(&name, Some(path), image, base)?;
        self.pending_attach.extend(pending);
        Ok(module)
    }

    /// 从内存装载一个给定身份的 PE，依赖仍从显式目录查找。
    pub fn load(&mut self, name: &str, bytes: &[u8]) -> Result<Module, Error> {
        self.require_idle()?;
        let (module, pending) = self.load_image(name, None, Image::parse(bytes)?, None)?;
        self.pending_attach.extend(pending);
        Ok(module)
    }

    /// 物化依赖图并记下此批 DLL 的初始化顺序。
    fn load_image(
        &mut self,
        name: &str,
        path: Option<PathBuf>,
        image: Image,
        base: Option<u64>,
    ) -> Result<(Module, Vec<Module>), Error> {
        let mut dirs = self.dirs.clone();
        if let Some(parent) = path.as_deref().and_then(Path::parent) {
            dirs.insert(0, parent.to_owned());
        }
        let (module, mut pending) = self.modules.load(
            &mut self.cpu,
            &self.apis,
            &dirs,
            loader::LoadImage {
                name,
                path,
                image,
                base,
            },
        )?;
        for dependency in pending.iter().filter(|dll| dll.base != module.base) {
            self.record(GuestEvent::ModuleLoaded(dependency.clone()));
        }
        if !module.is_dll && self.modules.tls(&module.name).is_some() {
            pending.push(module.clone());
        }
        self.prepare_notifications(&mut pending)?;
        self.record(GuestEvent::ModuleLoaded(module.clone()));
        if !module.is_dll {
            self.cpu
                .write(Process::IMAGE_BASE, &module.base.to_le_bytes())?;
            if self.command_line[0] != 0 && !self.command_line_set {
                self.store_command_line(&module.name)?;
            }
        }
        Ok((module, pending))
    }

    /// 为后续 DLL 初始化和 EXE TLS 回调安装每个线程需要的 TLS。
    fn prepare_notifications(&mut self, pending: &mut Vec<Module>) -> Result<(), Error> {
        self.publish_loader_images(pending)?;
        if pending.iter().any(|module| module.name == "win32u.dll")
            && let Some(table) = self.syscalls.as_mut()
        {
            table.bind_win32k(&self.cpu, |name| {
                self.modules
                    .resolve(&self.apis, "win32u.dll", &Symbol::Name(name.into()))
            })?;
        }
        // 原生堆使用的底层系统库由独立引导流程初始化。
        pending.retain(|dll| self.apis.native_directory(&dll.name).is_none());
        for mapped in pending {
            if let Some(tls) = self.modules.tls(&mapped.name).cloned() {
                self.add_module_tls(mapped, &tls)?;
            }
        }
        Ok(())
    }

    /// 枚举目前装载的 PE 映像。
    #[must_use]
    pub fn modules(&self) -> Vec<Module> {
        self.modules.list()
    }

    /// 按模块及导出名或序号查询 guest 地址。
    pub fn resolve(&self, library: &str, symbol: &Symbol) -> Result<u64, Error> {
        self.modules.resolve(&self.apis, library, symbol)
    }

    /// 注册由脚本驱动的 Win32 API hook。
    pub fn register_api(&mut self, library: &str, symbol: Symbol, id: u64) -> Result<(), Error> {
        self.require_idle()?;
        if self
            .apis
            .native_heap_export(&loader::module_name(library), &symbol)
        {
            return Err(Error::Input("原生堆导出不能绑定脚本替代实现"));
        }
        self.apis.register(library, symbol, Route::Script(id))
    }

    /// 设置指令前置断点。
    pub fn breakpoint(&mut self, address: u64) {
        self.cpu.breakpoint(address);
    }

    /// 移除脚本断点，函数 Interceptor 仍保有自己的入口停点。
    pub fn remove_breakpoint(&mut self, address: u64) {
        if !self.interceptors.contains_key(&address) {
            self.cpu.remove_breakpoint(address);
        }
    }

    /// 为调试会话注册 guest 地址范围监视。
    pub fn watchpoint(
        &mut self,
        address: u64,
        size: u64,
        read: bool,
        write: bool,
    ) -> Result<u64, Error> {
        let end = address
            .checked_add(size)
            .filter(|end| *end > address && (read || write))
            .ok_or(Error::Input("watchpoint 需要有效的地址范围和读写模式"))?;
        Ok(self.cpu.watchpoint(address..end, read, write)?)
    }

    /// 关闭指定的内存监视。
    pub fn remove_watchpoint(&mut self, id: u64) -> Result<bool, Error> {
        Ok(self.cpu.remove_watchpoint(id)?)
    }

    /// 执行调试时间片。切回 Python 检查请求时不推进 guest 虚拟时间。
    pub fn advance_debug(&mut self, step: bool) -> Result<Event, Error> {
        self.cpu.set_debug_limit(Some(if step { 1 } else { 4096 }));
        let result = self.advance();
        self.cpu.set_debug_limit(None);
        result
    }

    /// 拦截原生函数入口和返回，可以选择替换执行。
    pub fn intercept(&mut self, address: u64, id: u64) -> Result<(), Error> {
        self.require_idle()?;
        if address == 0 || address >= TRAP_BASE {
            return Err(Error::Input("Interceptor 需要实际 guest 函数地址"));
        }
        self.interceptors.insert(address, id);
        self.cpu.breakpoint(address);
        Ok(())
    }

    /// 启动有限容量的指令追踪。
    pub fn start_trace(&mut self, range: Range<u64>, limit: usize) -> Result<(), Error> {
        if range.is_empty() || !(1..=1_000_000).contains(&limit) {
            return Err(Error::Input("trace 范围为空或容量超出 1..=1000000"));
        }
        self.cpu.start_trace(range, limit)?;
        Ok(())
    }

    /// 取出指令记录及截断数量。
    pub fn stop_trace(&mut self) -> (Vec<Instruction>, u64) {
        self.cpu.stop_trace()
    }

    /// 取出事件及超过记录上限的条数。
    pub fn take_events(&mut self) -> (Vec<EventRecord>, u64) {
        self.output_bytes = 0;
        (
            self.events.drain(..).collect(),
            std::mem::take(&mut self.events_dropped),
        )
    }

    /// 从 guest 停点记录脚本提供程序的协议结果。
    ///
    /// # Errors
    /// 名称为空、超过 128 字节或当前没有脚本停点时返回输入错误。
    pub fn record_provider_status(&mut self, name: &str, value: u64) -> Result<(), Error> {
        if !matches!(
            self.phase,
            Phase::Api | Phase::Enter | Phase::Leave | Phase::Breakpoint
        ) || name.is_empty()
            || name.len() > 128
        {
            return Err(Error::Input("提供程序事件需要有效名称和脚本停点"));
        }
        self.record(GuestEvent::ProviderStatus {
            name: name.into(),
            value,
        });
        Ok(())
    }

    /// 发布带 guest 线程号的结构化观测事件。
    fn record(&mut self, event: GuestEvent) {
        if let GuestEvent::Output { data, .. } = &event {
            self.output_bytes += data.len();
        }
        // 记录数量和输出字节分别计帐，避免输出密集的 guest 占满宿主内存。
        while self.events.len() == EVENT_LIMIT || self.output_bytes > OUTPUT_LIMIT {
            if let Some(EventRecord {
                event: GuestEvent::Output { data, .. },
                ..
            }) = self.events.pop_front()
            {
                self.output_bytes -= data.len();
            }
            self.events_dropped += 1;
        }
        self.events.push_back(EventRecord {
            thread: self.scheduler.current,
            event,
        });
    }

    /// 映射确定性的 guest 用户缓冲区。
    pub fn allocate(&mut self, size: u64, protection: Protection) -> Result<u64, Error> {
        Ok(self
            .memory
            .reserve(&mut self.cpu, 0, size, Some(protection))?)
    }

    /// 更新已分配缓冲区或映像范围的 guest 页权限，返回首个页的旧权限。
    pub fn protect(
        &mut self,
        address: u64,
        size: u64,
        protection: Protection,
    ) -> Result<Protection, Error> {
        Ok(self.memory.protect_region(
            &mut self.cpu,
            address,
            size,
            protection,
            &|start, end| self.modules.contains_range(start, end),
        )?)
    }

    /// 释放由 allocate 或 `VirtualAlloc` 创建的完整分配。
    pub fn release(&mut self, address: u64) -> Result<(), Error> {
        self.memory.release(&mut self.cpu, address)?;
        Ok(())
    }

    /// 从 guest 地址复制字节。
    pub fn read(&self, address: u64, data: &mut [u8]) -> Result<(), Error> {
        Ok(self.cpu.read(address, data)?)
    }

    /// 将字节写入 guest 地址。
    pub fn write(&mut self, address: u64, data: &[u8]) -> Result<(), Error> {
        Ok(self.cpu.write(address, data)?)
    }

    /// 读取当前 guest 线程的寄存器。
    pub fn register(&self, register: Register) -> Result<u64, Error> {
        Ok(self.cpu.reg(register)?)
    }

    /// 读取当前 guest 线程号。
    #[must_use]
    pub fn thread(&self) -> u32 {
        self.scheduler.current
    }

    /// 按 Microsoft x64 调用约定开始整数和指针签名的调用。
    pub fn start_call(&mut self, address: u64, args: &[u64], budget: u64) -> Result<(), Error> {
        self.require_idle()?;
        abi::enter(&mut self.cpu, address, args, budget)?;
        self.scheduler.start_main();
        self.phase = Phase::Running;
        let pending = std::mem::take(&mut self.pending_attach);
        let result = self.begin_attach(&pending, None);
        if result.is_err() {
            self.phase = Phase::Exited;
        }
        result
    }

    /// 在脚本停点内部使用当前 guest 线程调用函数，共享整次运行的指令预算。
    pub fn start_nested(
        &mut self,
        address: u64,
        args: &[u64],
        original: bool,
    ) -> Result<(), Error> {
        if !matches!(
            self.phase,
            Phase::Api | Phase::Enter | Phase::Leave | Phase::Breakpoint
        ) {
            return Err(Error::Input("嵌套调用只能从脚本停点开始"));
        }
        if original && (self.phase != Phase::Enter || self.cpu.reg(Register::RIP)? != address) {
            return Err(Error::Input("call_original 只能从该函数的入口回调开始"));
        }
        let saved = self.cpu.snapshot()?;
        let phase = self.phase;
        let top = self.cpu.reg(Register::RSP)?;
        let (_, stack_top) = self.scheduler.layout();
        abi::frame(
            &mut self.cpu,
            abi::FrameArgs {
                address,
                args,
                top,
                limit: stack_top - STACK_SIZE,
                return_address: NESTED_RETURN,
            },
        )?;
        let breakpoint_resume = self.cpu.take_breakpoint_resume();
        if original {
            self.cpu.set_breakpoint_resume(Some(address));
        }
        self.nested
            .entry(self.scheduler.current)
            .or_default()
            .push(NestedCall {
                saved,
                phase,
                breakpoint_resume,
            });
        self.phase = Phase::Running;
        Ok(())
    }

    /// 弹出当前 guest 线程的嵌套执行上下文，恢复回调停点。
    fn nested_return(&mut self) -> Result<Event, Error> {
        let value = self.cpu.reg(Register::RAX)?;
        let saved = self
            .nested
            .get_mut(&self.scheduler.current)
            .and_then(Vec::pop)
            .ok_or(Error::UnknownTrap(NESTED_RETURN))?;
        self.cpu.restore(&saved.saved)?;
        self.cpu.set_breakpoint_resume(saved.breakpoint_resume);
        self.phase = saved.phase;
        Ok(Event::Returned(value))
    }

    /// 执行已经装载的 DLL 的待处理初始化入口。
    pub fn start_initializers(&mut self, budget: u64) -> Result<bool, Error> {
        self.require_idle()?;
        if self.pending_attach.is_empty() {
            return Ok(false);
        }
        self.start_call(RETURN_ADDRESS, &[], budget)?;
        Ok(true)
    }

    /// 从主 EXE 的 PE 入口开始执行，先调用依赖 DLL 的初始化入口。
    pub fn start_exe(&mut self, base: u64, budget: u64) -> Result<(), Error> {
        let module = self
            .modules
            .by_base(base)
            .filter(|module| !module.is_dll)
            .ok_or(Error::Input("运行目标不是已装载的 EXE"))?;
        let entry = module.entry.ok_or(Error::Input("EXE 缺少入口"))?;
        self.start_call(entry, &[], budget)
    }

    /// 执行到脚本回调、断点、函数返回或进程退出。
    pub fn advance(&mut self) -> Result<Event, Error> {
        match self.phase {
            Phase::Idle => return Err(Error::Idle),
            Phase::Api | Phase::Command | Phase::Enter | Phase::Leave | Phase::Syscall { .. } => {
                return Err(Error::PendingCallback);
            }
            Phase::Exited => return Err(Error::Exited),
            Phase::Running | Phase::Breakpoint => self.phase = Phase::Running,
        }
        let result = self.drive();
        if let Err(error) = &result {
            log::error!(target: "winemu.native.runtime", "guest thread {}: {error}", self.thread());
            self.phase = Phase::Exited;
        }
        result
    }

    /// 交给 guest 内核处理系统调用，并记录当前 runtime 的资产与事件。
    fn dispatch_syscall(&mut self, address: u64) -> Result<(), Error> {
        let (Some(table), Some(system32)) = (&self.syscalls, &self.apis.native_system32) else {
            return Err(Error::Syscall(address));
        };
        let has_ready_thread = self.scheduler.can_yield(&self.completions);
        match table.dispatch(
            address,
            &mut self.cpu,
            Environment {
                memory: &mut self.memory,
                registry: &mut self.registry,
                files: &mut self.files,
                nls: &self.nls,
                sections: &mut self.sections,
                directories: &mut self.directories,
                csr: &mut self.csr,
                win32k: &mut self.win32k,
                atoms: &mut self.atoms,
                devices: &mut self.devices,
                processes: &mut self.processes,
                completions: &mut self.completions,
                trace_control: &mut self.trace_control,
                wnf: &mut self.wnf,
                contains_image: &|start, end| self.modules.contains_range(start, end),
                image_mapping: &|address| self.modules.image_mapping(address),
                clock_ms: self.scheduler.clock,
                thread: self.scheduler.current,
                teb: self.scheduler.layout().0,
                has_ready_thread,
                scheduler: &mut self.scheduler,
            },
        )? {
            Dispatch::Completed {
                service,
                mut status,
                action,
            } => {
                let action = match action {
                    Action::WaitForObjects { group, deadline } => {
                        self.pending_syscall_waits
                            .insert(self.scheduler.current, (address, service));
                        return self.suspend(Some(scheduler::Wait {
                            target: Some(scheduler::WaitTarget::Group(group)),
                            deadline,
                            resume: scheduler::WaitResume::Status,
                        }));
                    }
                    action => action,
                };
                let wait = match action {
                    Action::WaitForThreadAlert(deadline) => Some(scheduler::Wait {
                        target: Some(scheduler::WaitTarget::ThreadAlert),
                        deadline,
                        resume: scheduler::WaitResume::Status,
                    }),
                    Action::WaitForIo {
                        port,
                        deadline,
                        through_factory,
                    } => Some(scheduler::Wait {
                        target: Some(scheduler::WaitTarget::IoCompletion(port, through_factory)),
                        deadline,
                        resume: scheduler::WaitResume::IoCompletion,
                    }),
                    Action::WaitForObject { object, deadline } => Some(scheduler::Wait {
                        target: Some(match object {
                            WaitObject::Synchronization(id) => scheduler::WaitTarget::Object(id),
                            WaitObject::Timer(handle) => scheduler::WaitTarget::Timer(handle),
                            WaitObject::Thread(id) => scheduler::WaitTarget::Thread(id),
                            WaitObject::ExitedProcess(_) => unreachable!("退出的进程已满足等待"),
                        }),
                        deadline,
                        resume: scheduler::WaitResume::Status,
                    }),
                    _ => None,
                };
                if let Some(wait) = wait {
                    // 等待完成以后才能记录 syscall 的真实返回码。
                    self.pending_syscall_waits
                        .insert(self.scheduler.current, (address, service));
                    return self.suspend(Some(wait));
                }
                if let Action::LaunchWorkers(launch) = action {
                    status = u64::from(self.launch_factory_workers(launch)?);
                    self.cpu.set_reg(Register::RAX, status)?;
                }
                log::debug!(target: "winemu.native.syscall", "{service} returned {status:#010x}");
                self.record(GuestEvent::Syscall {
                    address,
                    service,
                    status,
                });
                match action {
                    Action::Continue | Action::LaunchWorkers(_) => {}
                    Action::ProviderResult(name) => self.record(GuestEvent::ProviderStatus {
                        name: name.into(),
                        value: status,
                    }),
                    Action::Yield => self.suspend(None)?,
                    Action::WaitUntil(deadline) => self.suspend(Some(scheduler::Wait {
                        target: None,
                        deadline: Some(deadline),
                        resume: scheduler::WaitResume::Continue,
                    }))?,
                    Action::WaitForThreadAlert(_)
                    | Action::WaitForIo { .. }
                    | Action::WaitForObject { .. }
                    | Action::WaitForObjects { .. } => {
                        unreachable!("等待单独记录返回值")
                    }
                }
            }
            Dispatch::Unsupported { number } => {
                return Err(Error::NativeSyscall {
                    pc: address,
                    number,
                    system32: system32.clone(),
                });
            }
        }
        Ok(())
    }

    /// 建立工厂所需的 guest 线程，启动参数和生命周期与 Win32 工作线程共用。
    fn launch_factory_workers(&mut self, launch: WorkerLaunch) -> Result<u32, Error> {
        let mut status = 0;
        if launch.stack_reserve > STACK_SIZE || launch.stack_commit > STACK_SIZE {
            status = 0xc000_00bb; // STATUS_NOT_SUPPORTED
        } else {
            for _ in 0..launch.count {
                let thread = match self.spawn_worker(
                    launch.entry,
                    &[launch.parameter],
                    WorkerStart::Ready,
                ) {
                    Ok(id) => id,
                    Err(Error::AddressSpace) => {
                        status = 0xc000_009a; // STATUS_INSUFFICIENT_RESOURCES
                        break;
                    }
                    Err(error) => return Err(error),
                };
                // 工厂创建线程时不会向调用者发布单独的线程句柄。
                self.scheduler.close(thread);
                self.completions
                    .factory_worker_started(launch.factory, thread);
            }
        }
        self.completions
            .factory_launch_result(launch.factory, launch.minimum, status);
        Ok(status)
    }

    /// 派发机器停点，共享一次根调用的指令预算。
    fn drive(&mut self) -> Result<Event, Error> {
        loop {
            winemu_kernel::syscall::complete_registry_notifications(
                &mut self.cpu,
                &mut self.registry,
                &mut self.completions,
                &mut self.scheduler,
            )?;
            self.completions.expire_timers(self.scheduler.clock);
            self.scheduler.settle_group_waits(&mut self.completions);
            self.shared_data
                .publish_clock(&mut self.cpu, self.scheduler.clock)?;
            let thread = self.scheduler.current;
            if self.thread_start.remove(&thread) {
                let calls = self.notifications(&self.initialized, 2);
                self.begin_notifications(calls, None)?;
            }
            let quantum = if self.scheduler.has_peers() {
                QUANTUM
            } else {
                u64::MAX
            };
            match self.cpu.resume(quantum, thread)? {
                Stop::Return => {
                    let value = self.cpu.reg(Register::RAX)?;
                    if thread == THREAD_ID {
                        self.phase = Phase::Idle;
                        self.scheduler.idle_main();
                        return Ok(Event::Returned(value));
                    }
                    self.request_thread_exit(windows::dword(value))?;
                }
                Stop::Trap(INTERCEPT_RETURN) => return self.intercept_leave(),
                Stop::Trap(NESTED_RETURN) => return self.nested_return(),
                Stop::Trap(ATTACH_RETURN) => self.attach_return(self.cpu.reg(Register::RAX)?)?,
                Stop::Trap(address) => {
                    let target = self
                        .apis
                        .route(address)
                        .ok_or(Error::UnknownTrap(address))?;
                    self.record(GuestEvent::Api {
                        library: target.library,
                        symbol: target.symbol,
                        address,
                    });
                    match target.route {
                        Route::Builtin(api) => match self.builtin(api)? {
                            Effect::Return(value) => self.return_from_api(address, value)?,
                            Effect::Continue => {}
                            Effect::Command => {
                                self.phase = Phase::Command;
                                return Ok(Event::Command);
                            }
                            Effect::ExitThread(code) if thread != THREAD_ID => {
                                self.request_thread_exit(code)?;
                            }
                            Effect::ExitThread(code) | Effect::ExitProcess(code) => {
                                self.phase = Phase::Exited;
                                self.record(GuestEvent::ProcessExited(code));
                                return Ok(Event::Exited(code));
                            }
                        },
                        Route::Script(id) => {
                            self.phase = Phase::Api;
                            return Ok(Event::Api(id));
                        }
                    }
                }
                Stop::Breakpoint(address) => {
                    if let Some(&id) = self.interceptors.get(&address) {
                        self.intercept_enter(id, address)?;
                        return Ok(Event::InterceptorEnter(id));
                    }
                    self.phase = Phase::Breakpoint;
                    self.record(GuestEvent::Breakpoint(address));
                    return Ok(Event::Breakpoint(address));
                }
                Stop::DebugLimit(address) => {
                    self.phase = Phase::Breakpoint;
                    return Ok(Event::DebugLimit(address));
                }
                Stop::Watchpoint(access) => {
                    self.phase = Phase::Breakpoint;
                    return Ok(Event::Watchpoint(access));
                }
                Stop::Timeslice => {
                    self.scheduler.clock += 1;
                    self.suspend(None)?;
                }
                Stop::Budget(address) => return Err(Error::Budget(address)),
                Stop::Syscall(address) => {
                    // 唤醒后的完成端口重试属于同一次 syscall，直接回到内置分派。
                    if self.pending_syscall_waits.remove(&thread).is_none()
                        && !self.syscall_interceptors.is_empty()
                    {
                        let number = windows::dword(self.cpu.reg(Register::RAX)?);
                        if self.syscall_interceptors.contains_key(&number) {
                            self.cpu.set_reg(Register::RIP, address)?;
                            self.phase = Phase::Syscall { address, number };
                            return Ok(Event::SyscallInterceptor(u64::from(number)));
                        }
                    }
                    self.dispatch_syscall(address)?;
                }
                Stop::Interrupt { vector: 0x29, pc } => {
                    // MSVC 的 fast-fail 通过 RCX 传递原因并立即终止当前 guest 进程。
                    let reason = windows::dword(self.cpu.reg(Register::RCX)?);
                    let code = 0xc000_0409;
                    self.phase = Phase::Exited;
                    self.record(GuestEvent::FastFail {
                        address: pc,
                        reason,
                    });
                    self.record(GuestEvent::ProcessExited(code));
                    return Ok(Event::Exited(code));
                }
                Stop::Interrupt { vector, pc } => return Err(Error::Interrupt { vector, pc }),
            }
        }
    }

    /// 按当前停点的函数或 syscall ABI 读取参数。
    pub fn argument(&self, index: usize) -> Result<u64, Error> {
        match self.phase {
            Phase::Api | Phase::Enter => abi::argument(&self.cpu, index),
            Phase::Syscall { .. } => {
                Ok(winemu_kernel::syscall::syscall_argument(&self.cpu, index)?)
            }
            _ => Err(Error::Input("当前停点没有调用参数")),
        }
    }

    /// 完成 API 或 Interceptor 回调。入口替换值会沿同一返回路径触发 `on_leave`。
    pub fn complete_callback(&mut self, value: Option<u64>) -> Result<(), Error> {
        match self.phase {
            Phase::Api => {
                let address = self.cpu.reg(Register::RIP)?;
                let value = value.ok_or(Error::Input("API hook 需要返回整数"))?;
                self.return_from_api(address, value)?;
            }
            Phase::Enter => {
                if let Some(value) = value {
                    abi::return_to_caller(&mut self.cpu, value)?;
                }
            }
            Phase::Leave => {
                if let Some(value) = value {
                    self.cpu.set_reg(Register::RAX, value)?;
                }
            }
            _ => return Err(Error::Input("当前没有待完成的脚本回调")),
        }
        self.phase = Phase::Running;
        Ok(())
    }

    /// 返回同步 Win32 API 的结果，并记录 guest 实际收到的 RAX。
    fn return_from_api(&mut self, address: u64, value: u64) -> Result<(), Error> {
        let target = self
            .apis
            .route(address)
            .ok_or(Error::UnknownTrap(address))?;
        abi::return_to_caller(&mut self.cpu, value)?;
        self.record(GuestEvent::ApiReturned {
            library: target.library,
            symbol: target.symbol,
            address,
            value,
        });
        Ok(())
    }

    /// 回调失败时保留寄存器和内存供检查，并结束执行。
    pub fn cancel(&mut self) {
        if self.phase != Phase::Idle {
            self.phase = Phase::Exited;
        }
    }

    /// 避免在 API 回调中重入当前 Unicorn 运行时。
    fn require_idle(&self) -> Result<(), Error> {
        match self.phase {
            Phase::Idle => Ok(()),
            Phase::Exited => Err(Error::Exited),
            _ => Err(Error::Active),
        }
    }

    /// 保存调用者返回地址，让被拦截函数正常执行后进入返回跳板。
    fn intercept_enter(&mut self, id: u64, address: u64) -> Result<(), Error> {
        let sp = self.cpu.reg(Register::RSP)?;
        let mut bytes = [0; 8];
        self.cpu.read(sp, &mut bytes)?;
        self.cpu.write(sp, &INTERCEPT_RETURN.to_le_bytes())?;
        self.interceptions
            .entry(self.scheduler.current)
            .or_default()
            .push(InterceptFrame {
                id,
                address,
                destination: u64::from_le_bytes(bytes),
            });
        self.phase = Phase::Enter;
        self.record(GuestEvent::Interceptor {
            address,
            entering: true,
        });
        Ok(())
    }

    /// 恢复对应线程的真实返回地址并发布返回回调。
    fn intercept_leave(&mut self) -> Result<Event, Error> {
        let frame = self
            .interceptions
            .get_mut(&self.scheduler.current)
            .and_then(Vec::pop)
            .ok_or(Error::UnknownTrap(INTERCEPT_RETURN))?;
        self.cpu.set_reg(Register::RIP, frame.destination)?;
        self.phase = Phase::Leave;
        self.record(GuestEvent::Interceptor {
            address: frame.address,
            entering: false,
        });
        Ok(Event::InterceptorLeave(frame.id))
    }

    /// 按依赖顺序构造 TLS 回调和 `DllMain` 通知。
    fn notifications(&self, modules: &[Module], reason: u64) -> VecDeque<InitCall> {
        let mut calls = VecDeque::new();
        for index in 0..modules.len() {
            let module = &modules[if reason == 3 {
                modules.len() - 1 - index
            } else {
                index
            }];
            let before = calls.len();
            if let Some(tls) = self.modules.tls(&module.name) {
                for rva in &tls.callbacks {
                    calls.push_back(InitCall {
                        module: module.clone(),
                        address: module.base + u64::from(*rva),
                        dll_main: false,
                        reason,
                        publish: false,
                    });
                }
            }
            if module.is_dll {
                if let Some(address) = module.entry {
                    calls.push_back(InitCall {
                        module: module.clone(),
                        address,
                        dll_main: true,
                        reason,
                        publish: false,
                    });
                }
            }
            if reason == 1 && calls.len() != before {
                calls.back_mut().expect("模块通知队列").publish = true;
            }
        }
        calls
    }

    /// 执行装载或动态链接之后的 `DLL_PROCESS_ATTACH` 和 EXE TLS 回调。
    fn begin_attach(
        &mut self,
        modules: &[Module],
        delay_binding: Option<loader::DelayBinding>,
    ) -> Result<(), Error> {
        let calls = self.notifications(modules, 1);
        self.begin_notifications(calls, delay_binding)
    }

    /// 暂存原上下文，在同一 guest 线程上运行真实的初始化和线程通知。
    fn begin_notifications(
        &mut self,
        mut rest: VecDeque<InitCall>,
        delay_binding: Option<loader::DelayBinding>,
    ) -> Result<(), Error> {
        let Some(current) = rest.pop_front() else {
            if let Some(binding) = delay_binding {
                binding.apply(&mut self.cpu)?;
            }
            return Ok(());
        };
        let saved = self.cpu.snapshot()?;
        let stack_top = self.cpu.reg(Register::RSP)?;
        self.frame_for_attach(&current, stack_top)?;
        self.attaching
            .entry(self.scheduler.current)
            .or_default()
            .push(AttachBatch {
                saved,
                stack_top,
                rest,
                current,
                delay_binding,
            });
        Ok(())
    }

    /// 创建嵌在当前线程栈上的 TLS 回调或 `DllMain` 调用。
    fn frame_for_attach(&mut self, call: &InitCall, top: u64) -> Result<(), Error> {
        let (_, stack_top) = self.scheduler.layout();
        abi::frame(
            &mut self.cpu,
            abi::FrameArgs {
                address: call.address,
                args: &[call.module.base, call.reason, 0],
                top,
                limit: stack_top - STACK_SIZE,
                return_address: ATTACH_RETURN,
            },
        )
    }

    /// 推进当前线程的通知队列，最后恢复被初始化过程暂停的调用者。
    fn attach_return(&mut self, value: u64) -> Result<(), Error> {
        let thread = self.scheduler.current;
        let mut batch = self
            .attaching
            .get_mut(&thread)
            .and_then(Vec::pop)
            .ok_or(Error::UnknownTrap(ATTACH_RETURN))?;
        if batch.current.reason == 1 && batch.current.dll_main && windows::dword(value) == 0 {
            return Err(Error::DllAttach(batch.current.module.name));
        }
        if batch.current.publish {
            let module = &batch.current.module;
            if module.is_dll {
                self.record(GuestEvent::DllAttached(module.name.clone()));
            }
            self.initialized.push(module.clone());
        }
        self.cpu.restore(&batch.saved)?;
        if let Some(current) = batch.rest.pop_front() {
            self.frame_for_attach(&current, batch.stack_top)?;
            batch.current = current;
            self.attaching.entry(thread).or_default().push(batch);
        } else if let Some(binding) = batch.delay_binding {
            binding.apply(&mut self.cpu)?;
        }
        Ok(())
    }

    /// 在工作线程退出前派发静态 TLS 和 `DllMain` 的线程通知。
    fn request_thread_exit(&mut self, code: u32) -> Result<(), Error> {
        let id = self.scheduler.current;
        if let Some(code) = self.thread_end.remove(&id) {
            return self.finish_thread(code);
        }
        let calls = self.notifications(&self.initialized, 3);
        if calls.is_empty() {
            return self.finish_thread(code);
        }
        self.thread_end.insert(id, code);
        self.cpu.set_reg(Register::RAX, u64::from(code))?;
        self.cpu.set_reg(Register::RIP, RETURN_ADDRESS)?;
        self.begin_notifications(calls, None)
    }

    /// 进入等待或让出 CPU，并记录实际切换。
    fn suspend(&mut self, wait: Option<scheduler::Wait>) -> Result<(), Error> {
        let from = self.scheduler.current;
        self.scheduler
            .suspend(&mut self.cpu, wait, &mut self.completions)?;
        self.record_switch(from)
    }

    /// 记录 guest 线程退出并恢复下一条就绪线程。
    fn finish_thread(&mut self, code: u32) -> Result<(), Error> {
        let from = self.scheduler.current;
        self.handle_timer_return(from)?;
        self.completions.factory_worker_exited(from);
        self.record(GuestEvent::ThreadExited { id: from, code });
        let (teb, stack_top) = self.scheduler.layout();
        self.scheduler
            .finish(&mut self.cpu, code, &mut self.completions)?;
        self.apartments.thread_exited(from);
        self.release_thread_tls(from)?;
        self.cpu.unmap(teb, TEB_SIZE)?;
        self.cpu.unmap(stack_top - STACK_SIZE, STACK_SIZE)?;
        self.record_switch(from)
    }

    /// 记录由时间片或同步 API 引发的实际线程切换。
    fn record_switch(&mut self, from: u32) -> Result<(), Error> {
        let to = self.scheduler.current;
        if from != to {
            self.record(GuestEvent::ThreadSwitched { from, to });
        }
        if let Some(&(address, service)) = self.pending_syscall_waits.get(&to)
            && self.cpu.reg(Register::RIP)? != address
        {
            self.pending_syscall_waits.remove(&to);
            let status = self.cpu.reg(Register::RAX)?;
            log::debug!(target: "winemu.native.syscall", "{service} returned {status:#010x}");
            self.record(GuestEvent::Syscall {
                address,
                service,
                status,
            });
        }
        Ok(())
    }
}

impl ProcessMemory for GuestRuntime {
    type Error = Error;

    /// 把 Windows 环境定义的 ABI 结构落到当前实例的机器内存。
    fn write_process(&mut self, address: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        self.write(address, bytes)
    }
}
