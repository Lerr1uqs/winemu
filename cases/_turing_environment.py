"""为 Turing SDK 构造独立 guest 并安装用例使用的 Win32 API。"""

from base64 import b64encode
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
import struct
import time
from typing import Never, TypeAlias
from uuid import UUID

from winemu import (
    ApiHook,
    CallContext,
    Emulator,
    EventLogEntry,
    InventoryConfig,
    Module,
    Service,
    Symbol,
    WinEmuError,
)

Import: TypeAlias = tuple[str, Symbol]

_GUEST_DIRECTORY = r"C:\winemu"
_INVENTORY = InventoryConfig(wmi=True, tpm=True, setupapi=True, dxgi=True)
_GUID_NAMESPACE = UUID("06bd0ed0-f713-4da1-95ac-9fbe45a1908f")


class MissingImport(WinEmuError):
    """实际执行到未实现的 Windows 导入时，带上准确的 IAT 身份。"""

    def __init__(self, library: str, symbol: Symbol, caller: int) -> None:
        """保留供批量验收汇总的导入与调用方。"""
        self.api = f"{library.lower()}!{symbol}"
        super().__init__(f"该用例缺少 {self.api}，调用方 {caller:#x}")


@dataclass(frozen=True)
class _MissingImportHook:
    """将未实现的导入身份保留到实际调用时。"""

    library: str
    symbol: Symbol

    def __call__(self, context: CallContext) -> Never:
        """停止当前回调并报告符号与返回地址。"""
        caller = int.from_bytes(context.read(context.reg("rsp"), 8), "little")
        raise MissingImport(self.library, self.symbol, caller)


def _read_terminated(ctx: CallContext, pointer: int, width: int) -> bytes:
    """读取 Win32 字符串并保留终止字符，供长度查询和字符转换使用。"""
    data = bytearray()
    terminator = bytes(width)
    for offset in range(0, 32768 * width, width):
        char = ctx.read(pointer + offset, width)
        data.extend(char)
        if char == terminator:
            return bytes(data)
    raise ValueError("guest 字符串没有终止符")


class _Win32Startup:
    """SDK 启动所需的模块路径、进程参数和 UTF-8 兼容入口。"""

    def __init__(self, emulator: Emulator, dll_name: str) -> None:
        """保存当前实例与 SDK 的文件名，用于虚拟模块路径。"""
        self._emulator = emulator
        self._dll_name = dll_name

    def register(self) -> None:
        """按 SDK 的 Win32 导入名绑定启动与字符转换方法。"""
        hooks: tuple[tuple[str, ApiHook], ...] = (
            ("LoadLibraryExW", self.load_library_ex),
            ("GetStartupInfoW", self.startup_info),
            ("GetEnvironmentStringsW", self.environment_block),
            ("FreeEnvironmentStringsW", self.free_environment_block),
            ("GetModuleFileNameW", self.module_filename),
            ("GetFileType", self.file_type),
            ("GetACP", self.code_page),
            ("IsValidCodePage", self.valid_code_page),
            ("AreFileApisANSI", self.ansi_file_api),
            ("WideCharToMultiByte", self.utf16_to_utf8),
        )
        for name, callback in hooks:
            self._emulator.hook_api("kernel32.dll", name)(callback)

    def load_library_ex(self, ctx: CallContext) -> int:
        """处理测试进程对虚拟系统库的搜索请求。"""
        if ctx.arg(1) or ctx.arg(2) not in (0, 0x800):
            raise ValueError("该用例只处理默认搜索和 LOAD_LIBRARY_SEARCH_SYSTEM32")
        return ctx.call(self._emulator.resolve("kernel32.dll", "LoadLibraryW"), ctx.arg(0))

    @staticmethod
    def startup_info(ctx: CallContext) -> int:
        """写入使用默认启动选项的 x64 STARTUPINFOW。"""
        ctx.write(ctx.arg(0), struct.pack("<I100x", 104))
        return 0

    def environment_block(self, ctx: CallContext) -> int:
        """返回双 NUL 结尾的空环境块。"""
        pointer = self._emulator.allocate(4)
        ctx.write(pointer, bytes(4))
        return pointer

    def free_environment_block(self, ctx: CallContext) -> int:
        """释放当前进程的环境块。"""
        self._emulator.free(ctx.arg(0))
        return 1

    def module_filename(self, ctx: CallContext) -> int:
        """将当前进程中的模块路径投影到虚拟目录。"""
        base = ctx.arg(0)
        module = next((module for module in self._emulator.modules if module.base == base), None)
        if base and module is None:
            ctx.last_error = 6
            return 0
        filename = Path(module.path).name if module and module.path else self._dll_name
        path = rf"{_GUEST_DIRECTORY}\{filename}".encode("utf-16le")
        capacity = ctx.arg(2)
        if not capacity:
            ctx.last_error = 122
            return 0
        ctx.write(ctx.arg(1), path[: (capacity - 1) * 2] + bytes(2))
        length = len(path) // 2
        if length >= capacity:
            ctx.last_error = 122
            return capacity
        return length

    def file_type(self, ctx: CallContext) -> int:
        """标准输出和错误输出对应 WinEmu 的捕获通道。"""
        std_handle = self._emulator.resolve("kernel32.dll", "GetStdHandle")
        if ctx.arg(0) in (ctx.call(std_handle, 0xFFFFFFF5), ctx.call(std_handle, 0xFFFFFFF4)):
            return 3
        ctx.last_error = 6
        return 0

    @staticmethod
    def code_page(_ctx: CallContext) -> int:
        """返回该案例使用的 UTF-8 ANSI 代码页。"""
        return 65001

    @staticmethod
    def valid_code_page(ctx: CallContext) -> int:
        """检查当前补环境实现支持的代码页。"""
        return int(ctx.arg(0) == 65001)

    @staticmethod
    def ansi_file_api(_ctx: CallContext) -> int:
        """报告进程的文件 API 使用 ANSI 代码页。"""
        return 1

    @staticmethod
    def utf16_to_utf8(ctx: CallContext) -> int:
        """将 UTF-16 转成案例使用的 ANSI 编码。"""
        count = ctx.arg(3) & 0xFFFFFFFF
        if ctx.arg(0) not in (0, 65001) or not count or ctx.arg(6) or ctx.arg(7):
            ctx.last_error = 87
            return 0
        source = (
            _read_terminated(ctx, ctx.arg(2), 2)
            if count == 0xFFFFFFFF
            else ctx.read(ctx.arg(2), count * 2)
        )
        encoded = source.decode("utf-16le").encode("utf-8")
        capacity = ctx.arg(5) & 0xFFFFFFFF
        if capacity:
            if capacity < len(encoded):
                ctx.last_error = 122
                return 0
            ctx.write(ctx.arg(4), encoded)
        return len(encoded)


class _Win32Synchronization:
    """为每个 guest 保存 SDK 所用的 FLS 槽和未命名事件状态。"""

    def __init__(self) -> None:
        """新 guest 的同步对象和线程私有数据从空状态开始。"""
        self._fibers: dict[int, int] = {}
        self._fiber_values: dict[tuple[int, int], int] = {}
        self._events: dict[int, bool] = {}

    def register(self, emulator: Emulator) -> None:
        """登记临界区、FLS 和事件方法，并保留 FLS 的两种 DLL 入口。"""
        hooks: tuple[tuple[str, ApiHook], ...] = (
            ("InitializeSListHead", self.init_list),
            ("InitializeCriticalSectionAndSpinCount", self.init_critical),
            ("InitializeCriticalSectionEx", self.init_critical),
            ("InitializeCriticalSection", self.initialize_default_critical),
            ("DeleteCriticalSection", self.delete_critical),
            ("EnterCriticalSection", self.enter_critical),
            ("LeaveCriticalSection", self.leave_critical),
        )
        for name, callback in hooks:
            emulator.hook_api("kernel32.dll", name)(callback)

        fls_hooks: tuple[tuple[str, ApiHook], ...] = (
            ("FlsAlloc", self.fls_alloc),
            ("FlsGetValue", self.fls_get),
            ("FlsSetValue", self.fls_set),
        )
        for name, callback in fls_hooks:
            for library in ("kernelbase.dll", "kernel32.dll"):
                emulator.hook_api(library, name)(callback)

        emulator.hook_api("kernel32.dll", "CreateEventW")(self.create_event)
        emulator.hook_api("kernel32.dll", "SetEvent")(self.set_event)
        emulator.hook_api("kernel32.dll", "ResetEvent")(self.reset_event)

    @staticmethod
    def init_list(ctx: CallContext) -> int:
        """构造空的 x64 SLIST_HEADER。"""
        ctx.write(ctx.arg(0), bytes(16))
        return 0

    @staticmethod
    def init_critical(ctx: CallContext) -> int:
        """构造该案例使用的 x64 RTL_CRITICAL_SECTION。"""
        ctx.write(ctx.arg(0), struct.pack("<QiiQQQ", 0, -1, 0, 0, 0, ctx.arg(1)))
        return 1

    @staticmethod
    def initialize_default_critical(ctx: CallContext) -> int:
        """建立使用默认自旋计数的临界区。"""
        ctx.write(ctx.arg(0), struct.pack("<QiiQQQ", 0, -1, 0, 0, 0, 0))
        return 0

    @staticmethod
    def delete_critical(ctx: CallContext) -> int:
        """销毁未被任何 guest 线程持有的临界区。"""
        address = ctx.arg(0)
        if ctx.read(address + 12, 4) != bytes(4):
            raise WinEmuError(f"销毁了仍被持有的临界区，地址 {address:#x}")
        ctx.write(address, bytes(40))
        return 0

    @staticmethod
    def enter_critical(ctx: CallContext) -> int:
        """为当前线程取得锁，并维护递归计数。"""
        pointer = ctx.arg(0) + 8
        count, depth, owner = struct.unpack("<iiQ", ctx.read(pointer, 16))
        if depth and owner != ctx.thread:
            raise RuntimeError(f"临界区发生竞争，地址 {ctx.arg(0):#x}")
        ctx.write(pointer, struct.pack("<iiQ", count + 1, depth + 1, ctx.thread))
        return 0

    @staticmethod
    def leave_critical(ctx: CallContext) -> int:
        """释放当前线程持有的一层临界区。"""
        pointer = ctx.arg(0) + 8
        count, depth, owner = struct.unpack("<iiQ", ctx.read(pointer, 16))
        if not depth or owner != ctx.thread:
            raise RuntimeError(f"释放了未被当前线程持有的锁，地址 {ctx.arg(0):#x}")
        ctx.write(pointer, struct.pack("<iiQ", count - 1, depth - 1, 0 if depth == 1 else owner))
        return 0

    def fls_alloc(self, ctx: CallContext) -> int:
        """为 CRT 的 fiber-local 状态登记槽位。"""
        index = len(self._fibers)
        self._fibers[index] = ctx.arg(0)
        return index

    def fls_get(self, ctx: CallContext) -> int:
        """读取当前线程的 FLS 值。"""
        index = ctx.arg(0)
        ctx.last_error = 0 if index in self._fibers else 87
        return self._fiber_values.get((ctx.thread, index), 0)

    def fls_set(self, ctx: CallContext) -> int:
        """更新当前线程的 FLS 值。"""
        index = ctx.arg(0)
        if index not in self._fibers:
            ctx.last_error = 87
            return 0
        self._fiber_values[ctx.thread, index] = ctx.arg(1)
        return 1

    def create_event(self, ctx: CallContext) -> int:
        """创建该案例 CRT 使用的未命名事件。"""
        if ctx.arg(0) or ctx.arg(3):
            raise ValueError("该用例只提供未命名的默认安全属性事件")
        handle = 0x71000000 + len(self._events)
        self._events[handle] = bool(ctx.arg(2))
        return handle

    def _set_event_state(self, ctx: CallContext, signal: bool) -> int:
        """按 guest 句柄更新对应的虚拟事件状态。"""
        handle = ctx.arg(0)
        if handle not in self._events:
            ctx.last_error = 6
            return 0
        self._events[handle] = signal
        return 1

    def set_event(self, ctx: CallContext) -> int:
        """将事件置为已发出信号。"""
        return self._set_event_state(ctx, True)

    def reset_event(self, ctx: CallContext) -> int:
        """清除事件信号。"""
        return self._set_event_state(ctx, False)


class _TuringWin32:
    """组合 Turing 专用的启动、同步和缺失导入诊断。"""

    def __init__(self, emulator: Emulator, dll_name: str) -> None:
        """让同一实例的各个兼容组件使用同一个 Emulator。"""
        self._emulator = emulator
        self._startup = _Win32Startup(emulator, dll_name)
        self._synchronization = _Win32Synchronization()

    def register(self, imports: Iterable[Import]) -> None:
        """在装载 SDK 之前绑定用例依赖的 Win32 入口。"""
        emu = self._emulator
        emu.hook_api("kernel32.dll", "GetSystemTimeAsFileTime")(self.file_time)
        emu.hook_api("kernel32.dll", "QueryPerformanceCounter")(self.perf_counter)
        self._startup.register()
        self._synchronization.register(emu)
        emu.hook_api("crypt32.dll", "CryptBinaryToStringA")(self.binary_to_base64)

        # 允许载入含未覆盖导入的 DLL，只有实际调用到缺失入口时才报错。
        for library, symbol in imports:
            try:
                emu.resolve(library, symbol)
            except WinEmuError:
                emu.hook_api(library, symbol)(_MissingImportHook(library, symbol))

    @staticmethod
    def file_time(ctx: CallContext) -> int:
        """按 Windows 1601 年历元回写 100 ns 单位的 FILETIME。"""
        ticks = 116444736000000000 + time.time_ns() // 100
        ctx.write(ctx.arg(0), ticks.to_bytes(8, "little"))
        return 0

    @staticmethod
    def perf_counter(ctx: CallContext) -> int:
        """写入来自宿主单调时钟的计数。"""
        ctx.write(ctx.arg(0), time.perf_counter_ns().to_bytes(8, "little"))
        return 1

    @staticmethod
    def binary_to_base64(ctx: CallContext) -> int:
        """实现 BASE64 | NOCRLF，以及 Windows 的容量查询和回写。"""
        address, size, flags, output, capacity_slot = (ctx.arg(i) for i in range(5))
        flags &= 0xFFFFFFFF
        if flags != 0x40000001:
            raise WinEmuError(f"案例未实现 CryptBinaryToStringA 格式 {flags:#x}")
        if address == 0 or capacity_slot == 0:
            ctx.last_error = 87
            return 0
        size &= 0xFFFFFFFF
        encoded_size = (size + 2) // 3 * 4
        if output == 0:
            ctx.write(capacity_slot, (encoded_size + 1).to_bytes(4, "little"))
            return 1
        capacity = int.from_bytes(ctx.read(capacity_slot, 4), "little")
        if capacity <= encoded_size:
            ctx.write(capacity_slot, (encoded_size + 1).to_bytes(4, "little"))
            ctx.last_error = 234
            return 0
        encoded = b64encode(ctx.read(address, size))
        ctx.write(output, encoded + bytes(1))
        ctx.write(capacity_slot, encoded_size.to_bytes(4, "little"))
        return 1


@dataclass(frozen=True)
class TuringGuestFactory:
    """为工厂验收和每个 item 创建使用同一份配置的独立 guest。"""

    dll: Path
    imports: tuple[Import, ...]
    occupant: Path | None = None
    system32: Path | None = None
    base: int | None = None
    native_heap: bool = False

    def create(self) -> tuple[Emulator, Module]:
        """准备进程环境并装载 SDK，调用方决定何时执行初始化。"""
        emu = Emulator(
            command_line=rf"{_GUEST_DIRECTORY}\fixture.exe",
            inventory=_INVENTORY,
            native_heap_system32=self.system32 if self.native_heap else None,
        )
        emu.configure_volume("C:", 64 * 1024 * 1024)
        emu.enable_deterministic_guids(_GUID_NAMESPACE)
        emu.configure_event_log(
            "System",
            [
                EventLogEntry(
                    source="WinEmu",
                    event_id=1,
                    timestamp=1704067200,
                    strings=("Virtual test environment",),
                )
            ],
        )
        emu.configure_services(
            [
                Service(
                    "WinEmuFixture",
                    "WinEmu Fixture Service",
                    rf"{_GUEST_DIRECTORY}\fixture-service.exe",
                ),
            ]
        )
        emu.configure_certificate_store("ROOT", ())
        emu.mount_file(rf"{_GUEST_DIRECTORY}\{self.dll.name}", self.dll.read_bytes())
        if self.occupant is not None:
            emu.mount_file(rf"{_GUEST_DIRECTORY}\{self.occupant.name}", self.occupant.read_bytes())
            emu.load(self.occupant)
        if self.system32 is not None and not self.native_heap:
            emu.enable_native_pointer_codec(self.system32 / "ntdll.dll")

        _TuringWin32(emu, self.dll.name).register(self.imports)
        return emu, emu.load(self.dll, initialize=False, base=self.base)
