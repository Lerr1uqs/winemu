//! `PyO3` 只投影值与停点，Rust runtime 始终拥有 CPU 和 Windows 状态。

#![allow(
    clippy::needless_pass_by_value,
    reason = "PyO3 路径和参数序列提取所有权，错误转换用于 map_err"
)]

use std::{path::PathBuf, sync::Once};

use pyo3::{
    create_exception,
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyModule},
};
use winemu_guest_runtime::{
    CommandOutput, DebugSnapshot, Error, Event, FileProperties, GuestEvent, GuestRuntime,
    MemoryAccess, Module, MountEntry, Protection, Register, RegistryValue, StackFrame, Symbol,
    VirtualProcess,
};

create_exception!(_winemu, WinEmuError, PyRuntimeError);

/// 保留核心层的错误消息供 Python 用户定位缺失的模块、API 或指令。
fn project(error: Error) -> PyErr {
    match error {
        Error::Input(_) | Error::MemoryRequest | Error::MountEntry(_) => {
            PyValueError::new_err(error.to_string())
        }
        _ => WinEmuError::new_err(error.to_string()),
    }
}

#[derive(FromPyObject)]
enum NativeSymbol {
    Number(u16),
    Name(String),
}

impl From<NativeSymbol> for Symbol {
    /// 将 Python 的导出名或序号投影成 PE 符号。
    fn from(symbol: NativeSymbol) -> Self {
        match symbol {
            NativeSymbol::Number(ordinal) => Self::Ordinal(ordinal),
            NativeSymbol::Name(name) => Self::Name(name),
        }
    }
}

#[pyclass(name = "Module", module = "winemu._winemu", frozen, get_all)]
struct PyImage {
    name: String,
    base: u64,
    size: u32,
    entry: Option<u64>,
    is_dll: bool,
    path: Option<PathBuf>,
}

impl From<Module> for PyImage {
    /// 投影已装载 PE 模块的元数据。
    fn from(module: Module) -> Self {
        Self {
            name: module.name,
            base: module.base,
            size: module.size,
            entry: module.entry,
            is_dll: module.is_dll,
            path: module.path,
        }
    }
}

#[pyclass(name = "StopKind", module = "winemu._winemu", eq, eq_int)]
#[derive(Clone, Copy, PartialEq)]
enum StopKind {
    Returned,
    Exited,
    Api,
    Command,
    Breakpoint,
    Enter,
    Leave,
    DebugLimit,
    Watchpoint,
    SyscallInterceptor,
}

#[pyclass(name = "Stop", module = "winemu._winemu", frozen, get_all)]
struct PyStop {
    kind: StopKind,
    value: u64,
    access: Option<PyMemoryAccess>,
}

impl From<Event> for PyStop {
    /// 将 Rust 停点投影成 Python 驱动器可识别的事件。
    fn from(event: Event) -> Self {
        let (kind, value) = match event {
            Event::Returned(value) => (StopKind::Returned, value),
            Event::Exited(value) => (StopKind::Exited, u64::from(value)),
            Event::Api(value) => (StopKind::Api, value),
            Event::Command => (StopKind::Command, 0),
            Event::Breakpoint(value) => (StopKind::Breakpoint, value),
            Event::InterceptorEnter(value) => (StopKind::Enter, value),
            Event::InterceptorLeave(value) => (StopKind::Leave, value),
            Event::SyscallInterceptor(value) => (StopKind::SyscallInterceptor, value),
            Event::DebugLimit(value) => (StopKind::DebugLimit, value),
            Event::Watchpoint(access) => {
                return Self {
                    kind: StopKind::Watchpoint,
                    value: access.pc,
                    access: Some(access.into()),
                };
            }
        };
        Self {
            kind,
            value,
            access: None,
        }
    }
}

#[pyclass(
    name = "NativeMemoryAccess",
    module = "winemu._winemu",
    frozen,
    get_all
)]
#[derive(Clone)]
struct PyMemoryAccess {
    thread: u32,
    pc: u64,
    address: u64,
    size: usize,
    kind: &'static str,
}

impl From<MemoryAccess> for PyMemoryAccess {
    /// 将 CPU 访存记录交给 Python 会话和诊断报告。
    fn from(access: MemoryAccess) -> Self {
        Self {
            thread: access.thread,
            pc: access.pc,
            address: access.address,
            size: access.size,
            kind: access.kind,
        }
    }
}

#[pyclass(name = "NativeStackFrame", module = "winemu._winemu", frozen, get_all)]
#[derive(Clone)]
struct PyStackFrame {
    address: u64,
    stack_pointer: u64,
    module: Option<String>,
    rva: Option<u32>,
    symbol: Option<String>,
}

impl From<StackFrame> for PyStackFrame {
    /// 投影一帧的地址、栈指针及 PE 定位信息。
    fn from(frame: StackFrame) -> Self {
        Self {
            address: frame.address,
            stack_pointer: frame.stack_pointer,
            module: frame.module,
            rva: frame.rva,
            symbol: frame.symbol,
        }
    }
}

#[pyclass(name = "NativeSnapshot", module = "winemu._winemu", frozen, get_all)]
struct PySnapshot {
    thread: u32,
    registers: Vec<(&'static str, u64)>,
    frames: Vec<PyStackFrame>,
    unwind_end: &'static str,
    access: Option<PyMemoryAccess>,
}

impl From<DebugSnapshot> for PySnapshot {
    /// 将 guest 现场投影成只读的 Python 数据。
    fn from(snapshot: DebugSnapshot) -> Self {
        Self {
            thread: snapshot.thread,
            registers: snapshot.registers,
            frames: snapshot
                .frames
                .into_iter()
                .map(PyStackFrame::from)
                .collect(),
            unwind_end: snapshot.unwind_end,
            access: snapshot.access.map(PyMemoryAccess::from),
        }
    }
}

#[pyclass(name = "Instruction", module = "winemu._winemu", frozen, get_all)]
struct PyInstruction {
    thread: u32,
    address: u64,
    size: u32,
}

#[pyclass(name = "EventRecord", module = "winemu._winemu", frozen, get_all)]
struct PyEvent {
    thread: u32,
    kind: &'static str,
    address: Option<u64>,
    name: Option<String>,
    value: Option<u64>,
    data: Option<Vec<u8>>,
}

#[pyclass(name = "NativeRuntime", module = "winemu._winemu", unsendable)]
struct PyRuntime(GuestRuntime);

// Python 已完成 YAML 校验。FFI 只负责把属性和文件字节交给 guest 文件树。
type FileMount = (String, Option<Vec<u8>>, Option<u32>, [u64; 3]);

#[pymethods]
impl PyRuntime {
    /// 创建独立的 Windows guest runtime，并在对脚本公开前引导原生堆。
    #[new]
    fn new(system32: PathBuf, dll_dirs: Vec<PathBuf>) -> PyResult<Self> {
        let mut runtime = GuestRuntime::new().map_err(project)?;
        // 用户提供的 DLL 搜索目录先于常规 System32 路径，底层库仍由原生引导锁定。
        for directory in dll_dirs {
            runtime.add_dll_directory(&directory).map_err(project)?;
        }
        runtime.enable_native_heap(&system32).map_err(project)?;
        Ok(Self(runtime))
    }

    /// 注册 API-set 合约映射。
    fn api_set(&mut self, contract: &str, host: &str) -> PyResult<()> {
        self.0.api_set(contract, host).map_err(project)
    }

    /// 从文件装载 EXE 或 DLL。
    #[pyo3(signature = (path, base=None))]
    fn load(&mut self, path: PathBuf, base: Option<u64>) -> PyResult<PyImage> {
        self.0
            .load_at(&path, base)
            .map(PyImage::from)
            .map_err(project)
    }

    /// 发布 DLL 会话的主映像，复用已有进程。
    fn start_session(&mut self) -> PyResult<PyImage> {
        self.0.start_session().map(PyImage::from).map_err(project)
    }

    /// 在会话内装载 DLL，交给公共初始化队列执行 TLS 和进程通知。
    #[pyo3(signature = (path, base=None))]
    fn dlopen(&mut self, path: PathBuf, base: Option<u64>) -> PyResult<PyImage> {
        self.0
            .dlopen(&path, base)
            .map(PyImage::from)
            .map_err(project)
    }

    /// 枚举真实 PE 模块。
    fn modules(&self) -> Vec<PyImage> {
        self.0.modules().into_iter().map(PyImage::from).collect()
    }

    /// 查找导出函数或数据地址。
    fn resolve(&self, library: &str, symbol: NativeSymbol) -> PyResult<u64> {
        self.0.resolve(library, &symbol.into()).map_err(project)
    }

    /// 把 Win32 API 分发到 Python hook。
    fn register_api(&mut self, library: &str, symbol: NativeSymbol, id: u64) -> PyResult<()> {
        self.0
            .register_api(library, symbol.into(), id)
            .map_err(project)
    }

    /// 注册 guest 指令断点。
    fn breakpoint(&mut self, address: u64) {
        self.0.breakpoint(address);
    }

    /// 移除注册过的脚本地址断点。
    fn remove_breakpoint(&mut self, address: u64) {
        self.0.remove_breakpoint(address);
    }

    /// 注册 guest 内存读写监视并返回其编号。
    fn watchpoint(&mut self, address: u64, size: u64, read: bool, write: bool) -> PyResult<u64> {
        self.0
            .watchpoint(address, size, read, write)
            .map_err(project)
    }

    /// 按编号移除监视。
    fn remove_watchpoint(&mut self, id: u64) -> PyResult<bool> {
        self.0.remove_watchpoint(id).map_err(project)
    }

    /// 读取当前未被恢复的 guest 停点。
    fn debug_snapshot(&self) -> PyResult<PySnapshot> {
        self.0
            .debug_snapshot(None)
            .map(PySnapshot::from)
            .map_err(project)
    }

    /// 注册函数入口和返回拦截。
    fn intercept(&mut self, address: u64, id: u64) -> PyResult<()> {
        self.0.intercept(address, id).map_err(project)
    }

    /// 从选定的系统资产解析服务号。
    fn syscall_number(&self, library: &str, name: &str) -> PyResult<u32> {
        self.0.syscall_number(library, name).map_err(project)
    }

    /// 绑定 guest 实际执行的 syscall 指令停点。
    fn intercept_syscall(&mut self, number: u32) -> PyResult<()> {
        self.0.intercept_syscall(number).map_err(project)
    }

    /// 移除当前实例的 syscall 拦截。
    fn remove_syscall_interceptor(&mut self, number: u32) -> PyResult<()> {
        self.0.remove_syscall_interceptor(number).map_err(project)
    }

    /// 更新当前 syscall 的寄存器或栈参数。
    fn change_syscall_argument(&mut self, index: usize, value: u64) -> PyResult<()> {
        self.0
            .change_syscall_argument(index, value)
            .map_err(project)
    }

    /// 完成替代回复，或将 syscall 交回内置分派。
    fn complete_syscall_interceptor(
        &mut self,
        py: Python<'_>,
        value: Option<u64>,
        service: Option<String>,
    ) -> PyResult<()> {
        let result = self.0.complete_syscall_interceptor(value, service);
        self.project_execution(py, result)
    }

    /// 开始限定地址范围的指令追踪。
    fn start_trace(&mut self, start: u64, end: u64, limit: usize) -> PyResult<()> {
        self.0.start_trace(start..end, limit).map_err(project)
    }

    /// 取出指令记录及丢弃数量。
    fn stop_trace(&mut self) -> (Vec<PyInstruction>, u64) {
        let (records, dropped) = self.0.stop_trace();
        (
            records
                .into_iter()
                .map(|record| PyInstruction {
                    thread: record.thread,
                    address: record.address,
                    size: record.size,
                })
                .collect(),
            dropped,
        )
    }

    /// 投影 runtime 事件和超过上限的事件数量。
    fn take_events(&mut self) -> (Vec<PyEvent>, u64) {
        let (records, dropped) = self.0.take_events();
        let records = records
            .into_iter()
            .map(|record| {
                let mut data = None;
                let (kind, address, name, value) = match record.event {
                    GuestEvent::ModuleLoaded(module) => (
                        "module_loaded",
                        Some(module.base),
                        Some(module.name),
                        Some(u64::from(module.size)),
                    ),
                    GuestEvent::DllAttached(name) => ("dll_attached", None, Some(name), None),
                    GuestEvent::Api {
                        library,
                        symbol,
                        address,
                    } => (
                        "api",
                        Some(address),
                        Some(format!("{library}!{symbol}")),
                        None,
                    ),
                    GuestEvent::ApiReturned {
                        library,
                        symbol,
                        address,
                        value,
                    } => (
                        "api_returned",
                        Some(address),
                        Some(format!("{library}!{symbol}")),
                        Some(value),
                    ),
                    GuestEvent::ProviderStatus { name, value } => {
                        ("provider_status", None, Some(name), Some(value))
                    }
                    GuestEvent::Syscall {
                        address,
                        service,
                        status,
                    } => (
                        "syscall",
                        Some(address),
                        Some(service.to_owned()),
                        Some(status),
                    ),
                    GuestEvent::SyscallIntercepted {
                        address,
                        service,
                        value,
                    } => (
                        "syscall_intercepted",
                        Some(address),
                        Some(service),
                        Some(value),
                    ),
                    GuestEvent::Breakpoint(address) => ("breakpoint", Some(address), None, None),
                    GuestEvent::Interceptor { address, entering } => (
                        if entering {
                            "interceptor_enter"
                        } else {
                            "interceptor_leave"
                        },
                        Some(address),
                        None,
                        None,
                    ),
                    GuestEvent::ThreadCreated(id) => {
                        ("thread_created", None, None, Some(u64::from(id)))
                    }
                    GuestEvent::ThreadSwitched { from, .. } => {
                        ("thread_switched", None, None, Some(u64::from(from)))
                    }
                    GuestEvent::ThreadExited { code, .. } => {
                        ("thread_exited", None, None, Some(u64::from(code)))
                    }
                    GuestEvent::ProcessExited(code) => {
                        ("process_exited", None, None, Some(u64::from(code)))
                    }
                    GuestEvent::FastFail { address, reason } => {
                        ("fast_fail", Some(address), None, Some(u64::from(reason)))
                    }
                    GuestEvent::Output {
                        stream,
                        data: bytes,
                    } => {
                        data = Some(bytes);
                        ("output", None, None, Some(u64::from(stream)))
                    }
                };
                PyEvent {
                    thread: record.thread,
                    kind,
                    address,
                    name,
                    value,
                    data,
                }
            })
            .collect();
        (records, dropped)
    }

    /// 记录脚本提供程序发出的结构化协议状态。
    fn record_provider_status(&mut self, name: &str, value: u64) -> PyResult<()> {
        self.0.record_provider_status(name, value).map_err(project)
    }

    /// 分配用户缓冲区。
    fn allocate(&mut self, size: u64, protection: u32) -> PyResult<u64> {
        let protection = Protection::try_from(protection).map_err(|error| project(error.into()))?;
        self.0.allocate(size, protection).map_err(project)
    }

    /// 修改 guest 缓冲区权限并返回旧权限。
    fn protect(&mut self, address: u64, size: u64, protection: u32) -> PyResult<u32> {
        let protection = Protection::try_from(protection).map_err(|error| project(error.into()))?;
        self.0
            .protect(address, size, protection)
            .map(|old| old as u32)
            .map_err(project)
    }

    /// 释放用户缓冲区。
    fn release(&mut self, address: u64) -> PyResult<()> {
        self.0.release(address).map_err(project)
    }

    /// 读取 guest 字节。
    fn read<'py>(
        &self,
        py: Python<'py>,
        address: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if size > 64 * 1024 * 1024 {
            return Err(PyValueError::new_err("单次内存读取最多 64 MiB"));
        }
        PyBytes::new_with(py, size, |data| self.0.read(address, data).map_err(project))
    }

    /// 将字节写入 guest。
    fn write(&mut self, address: u64, data: &[u8]) -> PyResult<()> {
        self.0.write(address, data).map_err(project)
    }

    /// 读取 x64 寄存器。
    fn register(&self, name: &str) -> PyResult<u64> {
        let register = match name {
            "rax" => Register::RAX,
            "rbx" => Register::RBX,
            "rcx" => Register::RCX,
            "rdx" => Register::RDX,
            "rsi" => Register::RSI,
            "rdi" => Register::RDI,
            "rbp" => Register::RBP,
            "rsp" => Register::RSP,
            "r8" => Register::R8,
            "r9" => Register::R9,
            "r10" => Register::R10,
            "r11" => Register::R11,
            "r12" => Register::R12,
            "r13" => Register::R13,
            "r14" => Register::R14,
            "r15" => Register::R15,
            "rip" => Register::RIP,
            "rflags" => Register::EFLAGS,
            "gs_base" => Register::GS_BASE,
            _ => return Err(PyValueError::new_err("未知 x64 寄存器")),
        };
        self.0.register(register).map_err(project)
    }

    /// 读取当前 guest 线程号。
    fn thread(&self) -> u32 {
        self.0.thread()
    }

    /// 读取和设置当前线程 Win32 错误码。
    fn last_error(&self) -> PyResult<u32> {
        self.0.last_error().map_err(project)
    }

    /// 写入当前线程的 Win32 错误码。
    fn set_last_error(&mut self, value: u32) -> PyResult<()> {
        self.0.set_last_error(value).map_err(project)
    }

    /// 设置虚拟当前目录。
    fn set_directory(&mut self, path: &str) -> PyResult<()> {
        self.0.set_directory(path).map_err(project)
    }

    /// 设置 guest 盘配额，用于挂载和 Win32 空间查询。
    fn configure_volume(&mut self, name: &str, capacity: u64) -> PyResult<()> {
        self.0.configure_volume(name, capacity).map_err(project)
    }

    /// 将 Python 虚拟进程清单投影到 Rust 的进程模型。
    fn configure_processes(&mut self, entries: Vec<(u32, String, u32, Vec<u32>)>) -> PyResult<()> {
        let processes = entries
            .into_iter()
            .map(|(pid, image_path, parent_pid, thread_ids)| VirtualProcess {
                pid,
                image_path,
                parent_pid,
                thread_ids,
            })
            .collect();
        self.0.configure_processes(processes).map_err(project)
    }

    /// 以脚本提供的内容挂载 virtual Windows 文件。
    fn mount_file(&mut self, path: &str, data: &[u8]) -> PyResult<()> {
        self.0.mount_file(path, data).map_err(project)
    }

    /// 一次发布解析后的文件系统配置。
    fn mount_filesystem(&mut self, entries: Vec<FileMount>) -> PyResult<()> {
        let entries: Vec<_> = entries
            .into_iter()
            .map(|(path, data, attributes, times)| MountEntry {
                path,
                data,
                properties: FileProperties { attributes, times },
            })
            .collect();
        self.0.mount_filesystem(&entries).map_err(project)
    }

    /// 设置 guest 环境变量。
    fn set_environment(&mut self, key: &str, value: Option<&str>) -> PyResult<()> {
        self.0.set_environment(key, value).map_err(project)
    }

    /// 设置 guest 命令行。
    fn set_command_line(&mut self, command: &str) -> PyResult<()> {
        self.0.set_command_line(command).map_err(project)
    }

    /// 预置虚拟注册表值。
    fn seed_registry(
        &mut self,
        hive: u32,
        path: &str,
        name: &str,
        kind: u32,
        data: Vec<u8>,
    ) -> PyResult<()> {
        self.0
            .seed_registry(hive, path, name, RegistryValue { kind, data })
            .map_err(project)
    }

    /// 建立 Win64 调用帧。
    fn start_call(&mut self, address: u64, args: Vec<u64>, budget: u64) -> PyResult<()> {
        self.0.start_call(address, &args, budget).map_err(project)
    }

    /// 在脚本停点内暂存外层 CPU 上下文并开始一次嵌套调用。
    fn start_nested(&mut self, address: u64, args: Vec<u64>, original: bool) -> PyResult<()> {
        self.0
            .start_nested(address, &args, original)
            .map_err(project)
    }

    /// 建立 EXE 启动调用帧。
    fn start_exe(&mut self, base: u64, budget: u64) -> PyResult<()> {
        self.0.start_exe(base, budget).map_err(project)
    }

    /// 启动待执行的 DLL 初始化批次。
    fn start_initializers(&mut self, budget: u64) -> PyResult<bool> {
        self.0.start_initializers(budget).map_err(project)
    }

    /// 驱动 guest 到下一个 Python 停点。
    fn advance(&mut self, py: Python<'_>) -> PyResult<PyStop> {
        let result = self.0.advance();
        self.project_execution(py, result.map(PyStop::from))
    }

    /// 驱动调试执行，单步或在有界指令片后返回 Python。
    fn advance_debug(&mut self, py: Python<'_>, step: bool) -> PyResult<PyStop> {
        let result = self.0.advance_debug(step);
        self.project_execution(py, result.map(PyStop::from))
    }

    /// 获取函数入口参数。
    fn argument(&self, index: usize) -> PyResult<u64> {
        self.0.argument(index).map_err(project)
    }

    /// 回写 Python callback 返回值或允许继续原函数。
    fn complete_callback(&mut self, value: Option<u64>) -> PyResult<()> {
        self.0.complete_callback(value).map_err(project)
    }

    /// 读取虚拟命令的应用、命令行和工作目录。
    fn command(&self) -> PyResult<(Option<&str>, Option<&str>, Option<&str>)> {
        let request = self.0.command().map_err(project)?;
        Ok((
            request.application.as_deref(),
            request.command_line.as_deref(),
            request.directory.as_deref(),
        ))
    }

    /// 提交命令的 guest 退出码、标准输出和错误结果。
    fn complete_command(
        &mut self,
        exit_code: u32,
        stdout: &[u8],
        stderr: &[u8],
        error_code: Option<u32>,
    ) -> PyResult<()> {
        self.0
            .complete_command(CommandOutput {
                exit_code,
                stdout,
                stderr,
                error_code,
            })
            .map_err(project)
    }

    /// 在 Python callback 异常时结束本次执行。
    fn cancel(&mut self) {
        self.0.cancel();
    }
}

impl PyRuntime {
    /// 在错误交给 Python 之前采集仍停在故障现场的 guest 状态。
    fn project_execution<T>(&self, py: Python<'_>, result: Result<T, Error>) -> PyResult<T> {
        result.map_err(|error| {
            let snapshot = self.0.debug_snapshot(Some(&error)).ok();
            let error = project(error);
            if let Some(snapshot) = snapshot {
                let _ = error
                    .value(py)
                    .setattr("guest_snapshot", PySnapshot::from(snapshot));
            }
            error
        })
    }
}

/// 发布 Python 扩展模块。
#[pymodule]
fn _winemu(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("WinEmuError", module.py().get_type::<WinEmuError>())?;
    module.add_class::<PyRuntime>()?;
    module.add_class::<PyImage>()?;
    module.add_class::<PyStop>()?;
    module.add_class::<StopKind>()?;
    module.add_class::<PyInstruction>()?;
    module.add_class::<PyEvent>()?;
    module.add_class::<PyMemoryAccess>()?;
    module.add_class::<PyStackFrame>()?;
    module.add_class::<PySnapshot>()?;
    module.add_function(wrap_pyfunction!(configure_native_logging, module)?)?;
    Ok(())
}

/// 给命令设置 Rust 日志阈值，关闭时不构造高频日志消息。
#[pyfunction]
fn configure_native_logging(level: &str) -> PyResult<()> {
    static INSTALL: Once = Once::new();
    let threshold = match level {
        "off" | "fatal" => log::LevelFilter::Off,
        "debug" => log::LevelFilter::Debug,
        "info" => log::LevelFilter::Info,
        "warning" => log::LevelFilter::Warn,
        "error" => log::LevelFilter::Error,
        _ => return Err(PyValueError::new_err("未知日志级别")),
    };
    if threshold != log::LevelFilter::Off {
        INSTALL.call_once(|| {
            let _ = pyo3::Python::with_gil(|py| {
                pyo3_log::Logger::new(py, pyo3_log::Caching::Loggers).map(pyo3_log::Logger::install)
            });
        });
    }
    log::set_max_level(threshold);
    Ok(())
}
