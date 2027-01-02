"""Windows x64 PE 执行、补环境及观测接口。"""

from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import IntEnum
from os import PathLike
from pathlib import Path
from typing import Literal, TypeAlias
from uuid import UUID

from ._debug import DebugSession, DebugStop, GuestSnapshot, MemoryAccess, StackFrame
from ._syscall import BoundSyscall, SyscallContext, SyscallDeclaration, SyscallHook
from ._winemu import EventRecord, Instruction, Module, NativeRuntime, Stop, StopKind, WinEmuError
from .certificates import Certificates
from .com import ComServers, GuidProvider
from .crypto_provider import CryptoProviders
from .dxgi import DxgiInventory
from .eventlog import EventLogEntry, EventLogs
from .filesystem import FileSystem
from .services import Service, ServiceManager
from .setupapi import SetupDevices
from .system_libraries import configured_system_libraries
from .tpm import TpmInventory
from .wininet import WinInet
from .wmi import WmiInventory

PathArg: TypeAlias = str | PathLike[str]
Symbol: TypeAlias = str | int
Register: TypeAlias = Literal[
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10",
    "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "gs_base",
]
RegistryData: TypeAlias = str | int | bytes | tuple[str, ...]
DEFAULT_BUDGET = 10_000_000


class Protection(IntEnum):
    """Windows PAGE_* 保护标志。"""

    NONE = 1
    READ = 2
    READ_WRITE = 4
    EXECUTE = 0x10
    READ_EXECUTE = 0x20
    READ_WRITE_EXECUTE = 0x40


class Hive(IntEnum):
    """虚拟注册表预定义根键。"""

    CLASSES_ROOT = 0x80000000
    CURRENT_USER = 0x80000001
    LOCAL_MACHINE = 0x80000002
    USERS = 0x80000003
    CURRENT_CONFIG = 0x80000005


class RegistryType(IntEnum):
    """支持的 Windows 注册表数据类型。"""

    SZ = 1
    EXPAND_SZ = 2
    BINARY = 3
    DWORD = 4
    MULTI_SZ = 7
    QWORD = 11


@dataclass(frozen=True)
class VirtualProcess:
    """供 Windows 进程及线程查询使用的 guest 元数据。"""

    pid: int
    image_path: str
    parent_pid: int = 0
    thread_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class InventoryConfig:
    """构造 guest 时启用的设备与系统清单提供者。"""

    wmi: bool = False
    tpm: bool = False
    setupapi: bool = False
    dxgi: bool = False


class ProcessExited(WinEmuError):
    """导出函数或 DLL 初始化中发生了进程退出。"""

    def __init__(self, code: int):
        """保留 guest ExitProcess 的 DWORD 退出码。"""
        self.code = code
        super().__init__(f"guest process exited with code {code}")


class CallContext:
    """当前线程的回调视图，在 API、Interceptor 或断点回调内使用。"""

    def __init__(self, native: NativeRuntime, invoke: Callable[[int, tuple[int, ...], bool], int]):
        """绑定当前 Unicorn 停点和 Rust 嵌套执行入口。"""
        self._native = native
        self._invoke = invoke

    def call(self, address: int, *args: int) -> int:
        """在当前 guest 线程内调用函数，返回后继续当前 hook。"""
        return self._invoke(address, args, False)

    def call_original(self, *args: int) -> int:
        """在 Interceptor 入口调用一次原函数，绕过本次入口拦截。"""
        return self._invoke(self.reg("rip"), args, True)

    @property
    def thread(self) -> int:
        """当前 guest 线程号。"""
        return self._native.thread()

    @property
    def last_error(self) -> int:
        """当前线程 TEB 的 LastErrorValue。"""
        return self._native.last_error()

    @last_error.setter
    def last_error(self, value: int) -> None:
        """更新当前线程错误码。"""
        self._native.set_last_error(value)

    @property
    def result(self) -> int:
        """返回回调中的整数结果 RAX。"""
        return self.reg("rax")

    def arg(self, index: int) -> int:
        """从入口调用约定读取指定参数，索引从 0 开始。"""
        return self._native.argument(index)

    def reg(self, register: Register) -> int:
        """读取当前停点的通用寄存器。"""
        return self._native.register(register)

    def snapshot(self) -> GuestSnapshot:
        """读取当前回调的 guest 寄存器与调用栈。"""
        return GuestSnapshot.from_native(self._native.debug_snapshot())

    def read(self, address: int, size: int) -> bytes:
        """读取 guest 字节。"""
        return self._native.read(address, size)

    def write(self, address: int, data: bytes) -> None:
        """将补环境结果写入 guest。"""
        self._native.write(address, data)

    def record_provider_status(self, name: str, value: int) -> None:
        """将回调内的设备或协议状态写入当前 guest 线程的事件流。"""
        self._native.record_provider_status(name, value)


ApiHook: TypeAlias = Callable[[CallContext], int]
BreakHook: TypeAlias = Callable[[CallContext], None]
NativeHook: TypeAlias = Callable[[CallContext], int | None]


@dataclass(frozen=True)
class _Hooks:
    """同一个原生函数的一组入口与返回回调。"""

    enter: NativeHook | None
    leave: NativeHook | None


@dataclass
class Trace:
    """trace 上下文退出后填充记录和丢弃数量。"""

    instructions: list[Instruction] = field(default_factory=list)
    dropped: int = 0


class Interceptor:
    """拦截 x64 函数与原生系统调用。"""

    def __init__(self, native: NativeRuntime):
        """持有原生入口编号及其脚本回调。"""
        self._native = native
        self._hooks: list[_Hooks] = []
        self._syscalls: dict[int, dict[int, BoundSyscall]] = {}
        self._next_syscall = 0

    @staticmethod
    def syscall(
        name: str, *, library: str = "ntdll.dll",
    ) -> Callable[[SyscallHook], SyscallHook]:
        """声明当前 System32 的具名 syscall，回调签名决定参数数量。"""
        if not isinstance(name, str) or not name or "\0" in name:
            raise ValueError("syscall name 必须是非空导出名")
        if library not in ("ntdll.dll", "win32u.dll"):
            raise ValueError("syscall library 必须是 ntdll.dll 或 win32u.dll")
        return SyscallDeclaration.decorator(name, library, None)

    @staticmethod
    def raw_syscall(number: int, argc: int) -> Callable[[SyscallHook], SyscallHook]:
        """按明确的 DWORD 服务号与参数数量声明 syscall。"""
        if type(number) is not int or not 0 <= number <= 0xFFFF_FFFF:
            raise ValueError("raw_syscall number 必须是无符号 32 位整数")
        if type(argc) is not int or argc < 0:
            raise ValueError("raw_syscall argc 必须是非负整数")
        return SyscallDeclaration.decorator(number, "", argc)

    def register(self, callbacks: Sequence[SyscallHook]) -> list[int]:
        """将一批已声明的 syscall 回调绑定到当前 guest，返回可移除的句柄。"""
        pending: list[BoundSyscall] = []
        for callback in callbacks:
            declaration = getattr(callback, "_winemu_syscall", None)
            if not isinstance(declaration, SyscallDeclaration):
                raise TypeError("interceptor.register 需要已声明的 syscall 回调")
            target = declaration.target
            name = target if isinstance(target, str) else None
            number = target if isinstance(target, int) else self._native.syscall_number(
                declaration.library, target,
            )
            pending.append(BoundSyscall(callback, number, name, declaration.argc))
        handles = []
        for hook in pending:
            handle = self._next_syscall
            self._native.intercept_syscall(hook.number)
            self._syscalls.setdefault(hook.number, {})[handle] = hook
            self._next_syscall += 1
            handles.append(handle)
        return handles

    def remove(self, handle_or_callback: int | SyscallHook) -> bool:
        """移除当前 guest 上的 syscall 回调，返回是否找到注册项。"""
        for number, callbacks in self._syscalls.items():
            for handle, hook in callbacks.items():
                if handle == handle_or_callback or hook.callback is handle_or_callback:
                    self._native.remove_syscall_interceptor(number)
                    del callbacks[handle]
                    if not callbacks:
                        del self._syscalls[number]
                    return True
        return False

    def clear(self, number: int | None = None) -> None:
        """移除指定 syscall 号或当前实例的全部 syscall 拦截。"""
        handles = [
            handle for current, callbacks in self._syscalls.items()
            if number is None or number == current
            for handle in callbacks
        ]
        for handle in handles:
            self.remove(handle)

    def _call_syscall(self, number: int) -> None:
        """按注册顺序尝试回调，首个接管结果负责恢复 guest。"""
        for hook in self._syscalls[number].values():
            result = hook.invoke(self._native)
            if result is not None:
                self._native.complete_syscall_interceptor(result, hook.name)
                return
        self._native.complete_syscall_interceptor(None, None)

    def attach(
        self,
        address: int,
        *,
        on_enter: NativeHook | None = None,
        on_leave: NativeHook | None = None,
    ) -> None:
        """入口返回整数时跳过原函数。返回回调返回整数时改写 RAX。"""
        if on_enter is None and on_leave is None:
            raise ValueError("at least one interceptor callback is required")
        self._native.intercept(address, len(self._hooks))
        self._hooks.append(_Hooks(on_enter, on_leave))

    def _call(self, identifier: int, entering: bool, context: CallContext) -> int | None:
        """派发当前停点的 Interceptor 回调。"""
        hooks = self._hooks[identifier]
        callback = hooks.enter if entering else hooks.leave
        return None if callback is None else callback(context)


@dataclass(frozen=True)
class CommandRequest:
    """从 Win32 启动接口取得的 guest 命令请求。"""

    application: str | None
    command_line: str | None
    directory: str | None


@dataclass(frozen=True)
class CommandResult:
    """虚拟进程退出状态。error_code 用于模拟启动失败。"""

    exit_code: int = 0
    stdout: bytes = b""
    stderr: bytes = b""
    error_code: int | None = None


class Emulator:
    """一次独立的 Windows x64 用户态模拟进程。"""

    def __init__(
        self,
        *,
        dll_dirs: Iterable[PathArg] = (),
        system32: PathArg | None = None,
        environment: Mapping[str, str] | None = None,
        command_line: str | None = None,
        current_directory: str | None = None,
        api_sets: Mapping[str, str] | None = None,
        inventory: InventoryConfig = InventoryConfig(),
        native_heap_system32: PathArg | None = None,
    ) -> None:
        """设置 guest 的 DLL 路径、环境和需要在装载前启用的提供者。"""
        explicit = native_heap_system32 if native_heap_system32 is not None else system32
        directory, assets = configured_system_libraries(Path(explicit) if explicit is not None else None)
        self._system32 = directory.resolve()
        self._native_heap_asset = assets.version
        search_paths = [Path(path) for path in dll_dirs]
        if native_heap_system32 is not None and system32 is not None:
            search_paths.append(Path(system32))
        self._native = NativeRuntime(self._system32, search_paths)
        self._apis: list[ApiHook] = []
        self._command: Callable[[CommandRequest], CommandResult] | None = None
        self._com: ComServers | None = None
        self._certificates: Certificates | None = None
        self._dxgi: DxgiInventory | None = None
        self._event_logs: EventLogs | None = None
        self._guids: GuidProvider | None = None
        self._services: ServiceManager | None = None
        self._setup_devices: SetupDevices | None = None
        self._tpm: TpmInventory | None = None
        self._wmi: WmiInventory | None = None
        self._breakpoints: dict[int, BreakHook | None] = {}
        self.interceptor = Interceptor(self._native)
        if environment is not None:
            for key, value in environment.items():
                self.set_environment(key, value)
        if command_line is not None:
            self._native.set_command_line(command_line)
        if current_directory is not None:
            self._native.set_directory(current_directory)
        if api_sets is not None:
            for contract, host in api_sets.items():
                self._native.api_set(contract, host)
        self._crypto = CryptoProviders(self)
        self._wininet = WinInet(self)
        if inventory.wmi:
            self.enable_wmi_inventory()
        if inventory.tpm:
            self.enable_tpm_inventory()
        if inventory.setupapi:
            self.enable_setupapi_inventory()
        if inventory.dxgi:
            self.enable_dxgi_inventory()

    @property
    def modules(self) -> list[Module]:
        """当前已装载的 PE 模块，包括自动解析的真实 DLL。"""
        return self._native.modules()

    def load(
        self, path: PathArg, *, initialize: bool = True, budget: int = DEFAULT_BUDGET, base: int | None = None,
    ) -> Module:
        """装载主 EXE 或 DLL，并可为根映像显式指定 64 KiB 对齐基址。"""
        module = self._native.load(Path(path), base)
        if initialize:
            self.initialize(budget=budget)
        return module

    def start_session(self) -> Module:
        """为 DLL 会话准备内置主映像，返回当前进程使用的主模块。"""
        return self._native.start_session()

    def dlopen(
        self,
        path: PathArg,
        *,
        initialize: bool = True,
        budget: int = DEFAULT_BUDGET,
        base: int | None = None,
    ) -> Module:
        """在当前会话装载 DLL，并在需要时自动建立内置主映像。"""
        module = self._native.dlopen(Path(path), base)
        if initialize:
            self.initialize(budget=budget)
        return module

    def initialize(self, *, budget: int = DEFAULT_BUDGET) -> None:
        """执行当前待处理的 DLL_PROCESS_ATTACH。"""
        if self._native.start_initializers(budget):
            self._drive()

    def resolve(self, module: Module | str, symbol: Symbol) -> int:
        """按导出名称或序号查找 guest 地址。"""
        return self._native.resolve(module if isinstance(module, str) else module.name, symbol)

    def run(self, module: Module, *, budget: int = DEFAULT_BUDGET) -> int:
        """执行主 EXE，返回 ExitProcess 退出码或入口返回的 RAX。"""
        self._native.start_exe(module.base, budget)
        return self._drive(allow_exit=True)

    def call(self, address: int, *args: int, budget: int = DEFAULT_BUDGET) -> int:
        """按 Microsoft x64 ABI 调用整数或指针签名的函数。"""
        self._native.start_call(address, args, budget)
        return self._drive()

    def debug_call(self, address: int, *args: int, budget: int = DEFAULT_BUDGET) -> DebugSession:
        """准备一次暂停在入口的函数调用。"""
        self._native.start_call(address, args, budget)
        return DebugSession(self, self._native)

    def debug_run(self, module: Module, *, budget: int = DEFAULT_BUDGET) -> DebugSession:
        """以可调试会话启动 guest EXE。"""
        self._native.start_exe(module.base, budget)
        return DebugSession(self, self._native)

    def hook_api(self, library: str, symbol: Symbol) -> Callable[[ApiHook], ApiHook]:
        """注册 API 替代实现。真实 DLL 的导入在装载时绑定到已注册 hook。"""
        def register(callback: ApiHook) -> ApiHook:
            """把装饰的函数关联到稳定的 Win32 跳板。"""
            self._native.register_api(library, symbol, len(self._apis))
            self._apis.append(callback)
            return callback

        return register

    def register_com_server(self, clsid: UUID, module: Module | str) -> None:
        """从真实 guest DLL 注册进程内 COM 类。"""
        address = self.resolve(module, "DllGetClassObject")
        if self._com is None:
            self._com = ComServers(self)
        self._com.register(clsid, address)

    def enable_wmi_inventory(self) -> None:
        """启用只读的 ROOT\\CIMV2 guest 清单，装载调用方 DLL 前调用。"""
        if self._wmi is None:
            if self._com is None:
                self._com = ComServers(self)
            self._wmi = WmiInventory(self, self._com)

    def enable_tpm_inventory(self) -> None:
        """装载 DLL 前启用 WinEmu 虚拟 TPM 2.0 的只读设备清单。"""
        if self._tpm is None:
            self._tpm = TpmInventory(self)

    def configure_event_log(self, channel: str, records: Iterable[EventLogEntry]) -> None:
        """为本地虚拟事件日志配置一个通道及其记录。"""
        if self._event_logs is None:
            self._event_logs = EventLogs(self)
        self._event_logs.configure(channel, records)

    def configure_services(self, services: Iterable[Service]) -> None:
        """安装当前 guest 的服务清单和只读服务控制管理器。"""
        if self._services is None:
            self._services = ServiceManager(self)
        self._services.configure(services)

    def configure_certificate_store(self, name: str, certificates: Iterable[bytes]) -> None:
        """配置脱离宿主的 guest 证书存储，内容使用 DER 编码。"""
        self._certificate_environment().configure(name, certificates)

    def configure_authenticode_verifier(self, verifier: PathArg) -> None:
        """提供验证真实 Authenticode 签名的 osslsigncode 路径。"""
        self._certificate_environment().trust.configure(verifier)

    def configure_catalogs(self, members: Mapping[bytes, Iterable[str]]) -> None:
        """配置虚拟证书目录的成员摘要及对应的 guest 路径。"""
        self._certificate_environment().catalogs.configure(members)

    def _certificate_environment(self) -> Certificates:
        """让存储、签名与目录操作共用同一份 guest 环境。"""
        if self._certificates is None:
            self._certificates = Certificates(self)
        return self._certificates

    def enable_setupapi_inventory(self) -> None:
        """通过 Win32 SetupAPI 公开虚拟磁盘设备和设备接口。"""
        if self._setup_devices is None:
            self._setup_devices = SetupDevices(self)

    def enable_dxgi_inventory(self) -> None:
        """通过 DXGI 工厂公开与 User32 共用的只读虚拟适配器清单。"""
        if self._dxgi is None:
            self._dxgi = DxgiInventory(self)

    def enable_native_pointer_codec(self, ntdll: PathArg) -> None:
        """确认旧入口指定的 ntdll 正是当前 guest 用于原生编解码的映像。"""
        module = next(module for module in self.modules if module.name == "ntdll.dll")
        if module.path is None or not Path(ntdll).samefile(module.path):
            raise ValueError("指针编解码使用 Emulator(system32=...) 选中的 ntdll.dll")

    @property
    def system32(self) -> Path:
        """返回当前 guest 启动时使用的系统库目录。"""
        return self._system32

    @property
    def native_heap_asset(self) -> str:
        """返回该实例实际启用的原生堆系统库清单摘要。"""
        return self._native_heap_asset

    def enable_native_heap(self, system32: PathArg) -> str:
        """为仍调用旧入口的脚本返回启动时已选定的系统库清单摘要。"""
        if Path(system32).resolve() != self._system32:
            raise ValueError("请在创建 guest 时通过 Emulator(system32=...) 选择系统库")
        return self._native_heap_asset

    def enable_deterministic_guids(self, namespace: UUID) -> None:
        """在当前 guest 中启用依命名空间重放的 COM GUID 序列。"""
        if self._guids is not None:
            raise ValueError("当前 guest 已经启用确定性 GUID")
        self._guids = GuidProvider(self, namespace)

    def intercept_commands(
        self, callback: Callable[[CommandRequest], CommandResult],
    ) -> Callable[[CommandRequest], CommandResult]:
        """将 guest CreateProcessA/W 和 WinExec 请求交给脚本处理。"""
        self._command = callback
        return callback

    def breakpoint(self, address: int, callback: BreakHook | None = None) -> None:
        """在执行指定 guest 指令前调用脚本。"""
        if address <= 0:
            raise ValueError("breakpoint address must be positive")
        self._native.breakpoint(address)
        self._breakpoints[address] = callback

    def remove_breakpoint(self, address: int) -> bool:
        """移除 SDK 断点并报告是否找到对应地址。"""
        if address not in self._breakpoints:
            return False
        self._native.remove_breakpoint(address)
        del self._breakpoints[address]
        return True

    def watchpoint(
        self, address: int, size: int, *, read: bool = True, write: bool = True,
    ) -> int:
        """监控调试会话中 guest 指令读取或写入的地址范围。"""
        return self._native.watchpoint(address, size, read, write)

    def remove_watchpoint(self, identifier: int) -> bool:
        """注销内存监视并报告是否找到对应编号。"""
        return self._native.remove_watchpoint(identifier)

    def allocate(self, size: int, protection: Protection = Protection.READ_WRITE) -> int:
        """分配 guest 缓冲区并返回基址。"""
        return self._native.allocate(size, protection)

    def protect(self, address: int, size: int, protection: Protection) -> Protection:
        """修改用户缓冲区的页权限并返回原权限。"""
        return Protection(self._native.protect(address, size, protection))

    def free(self, address: int) -> None:
        """释放用户缓冲区。"""
        self._native.release(address)

    def read(self, address: int, size: int) -> bytes:
        """读取 guest 内存。"""
        return self._native.read(address, size)

    def write(self, address: int, data: bytes) -> None:
        """写入 guest 内存。"""
        self._native.write(address, data)

    def configure_volume(self, name: str, capacity: int) -> None:
        """为虚拟盘设置容量和挂载配额。"""
        self._native.configure_volume(name, capacity)

    def configure_http_response(
        self, host: str, path: str, body: bytes, *, method: str = "GET", port: int = 80,
    ) -> None:
        """配置这个 guest 的 WinINet 请求可读取的 HTTP 响应字节。"""
        self._wininet.configure(host, path, body, method=method, port=port)

    def configure_processes(self, processes: Iterable[VirtualProcess]) -> None:
        """在 guest 空闲时替换额外的虚拟进程及线程清单。"""
        self._native.configure_processes([
            (process.pid, process.image_path, process.parent_pid, process.thread_ids)
            for process in processes
        ])

    def mount_file(self, path: str, data: bytes) -> None:
        """将字节挂载到 guest 只读文件系统。"""
        self._native.mount_file(path, data)

    def mount_filesystem(self, config: PathArg | FileSystem) -> None:
        """从 YAML 或预先读取的快照挂载只读文件树。"""
        tree = config if isinstance(config, FileSystem) else FileSystem.from_yaml(Path(config))
        self._native.mount_filesystem(list(tree._entries))

    def set_environment(self, key: str, value: str | None) -> None:
        """修改虚拟环境变量，None 表示删除。"""
        self._native.set_environment(key, value)

    def set_registry(
        self, hive: Hive, path: str, name: str, value: RegistryData, *, kind: RegistryType | None = None,
    ) -> None:
        """添加虚拟注册表初始值，可显式指定 REG_* 数据类型。"""
        if isinstance(value, str):
            kind = RegistryType.SZ if kind is None else kind
            if kind not in (RegistryType.SZ, RegistryType.EXPAND_SZ):
                raise ValueError("string data requires SZ or EXPAND_SZ")
            data = (value + "\0").encode("utf-16-le")
        elif isinstance(value, int):
            kind = (RegistryType.DWORD if value <= 0xFFFFFFFF else RegistryType.QWORD) if kind is None else kind
            if kind not in (RegistryType.DWORD, RegistryType.QWORD):
                raise ValueError("integer data requires DWORD or QWORD")
            data = value.to_bytes(4 if kind == RegistryType.DWORD else 8, "little")
        elif isinstance(value, tuple):
            kind = RegistryType.MULTI_SZ if kind is None else kind
            if kind != RegistryType.MULTI_SZ or any("\0" in item for item in value):
                raise ValueError("MULTI_SZ requires a tuple of NUL-free strings")
            data = ("\0".join(value) + "\0\0").encode("utf-16-le")
        else:
            kind = RegistryType.BINARY if kind is None else kind
            data = value
        self._native.seed_registry(hive, path, name, kind, data)

    @contextmanager
    def trace(self, start: int = 0, end: int = 0xFFFFFFFFFFFFFFFF, *, limit: int = 100_000) -> Generator[Trace, None, None]:
        """采集给定地址范围的指令、线程号和截断数量。"""
        trace = Trace()
        self._native.start_trace(start, end, limit)
        try:
            yield trace
        finally:
            trace.instructions, trace.dropped = self._native.stop_trace()

    def take_events(self) -> tuple[list[EventRecord], int]:
        """取走结构化 guest 事件及被记录上限淘汰的数量。"""
        return self._native.take_events()

    def _invoke_nested(self, address: int, args: tuple[int, ...], original: bool) -> int:
        """在 Unicorn 已停止时建立嵌套 guest 调用并驱动到返回。"""
        self._native.start_nested(address, args, original)
        return self._drive()

    def _drive(self, *, allow_exit: bool = False) -> int:
        """把 Rust 产生的停点路由到 Python，回调结束后恢复 guest。"""
        try:
            while True:
                stop = self._native.advance()
                if stop.kind == StopKind.Returned:
                    return stop.value
                if stop.kind == StopKind.Exited:
                    if allow_exit:
                        return stop.value
                    raise ProcessExited(stop.value)
                self._dispatch_callback(stop)
        except BaseException as error:
            self._capture_callback_failure(error)
            self._native.cancel()
            raise

    def _dispatch_callback(self, stop: Stop) -> None:
        """让普通执行和调试执行共享断点、API 和 Interceptor 回调。"""
        if stop.kind == StopKind.SyscallInterceptor:
            self.interceptor._call_syscall(stop.value)
            return
        context = CallContext(self._native, self._invoke_nested)
        if stop.kind == StopKind.Breakpoint:
            callback = self._breakpoints.get(stop.value)
            if callback is not None:
                callback(context)
        elif stop.kind == StopKind.Api:
            self._native.complete_callback(self._apis[stop.value](context))
        elif stop.kind == StopKind.Command:
            if self._command is None:
                raise WinEmuError("Win32 命令需要显式注册 guest 命令拦截器")
            result = self._command(CommandRequest(*self._native.command()))
            self._native.complete_command(
                result.exit_code, result.stdout, result.stderr, result.error_code,
            )
        else:
            value = self.interceptor._call(stop.value, stop.kind == StopKind.Enter, context)
            self._native.complete_callback(value)

    def _capture_callback_failure(self, error: BaseException) -> None:
        """脚本回调异常也携带当前 guest 现场，并保留原始异常。"""
        if not hasattr(error, "guest_snapshot"):
            try:
                setattr(error, "guest_snapshot", self._native.debug_snapshot())
            except (AttributeError, WinEmuError):
                pass


__all__ = [
    "CallContext", "CommandRequest", "CommandResult", "Emulator", "EventLogEntry", "EventRecord", "Hive", "Instruction",
    "Interceptor", "InventoryConfig", "Module", "ProcessExited", "Protection", "RegistryType", "Service", "Trace",
    "VirtualProcess", "WinEmuError", "FileSystem",
    "DebugSession", "DebugStop", "GuestSnapshot", "MemoryAccess", "StackFrame", "SyscallContext",
]
