"""验证 Turing SDK DLL 的初始化、工厂导出及 item 的 Win32 API 依赖。"""

from base64 import b64encode
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import nullcontext
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import struct
import subprocess
import time
from typing import Literal, TypeAlias
from uuid import UUID

import click

from winemu import CallContext, Emulator, EventLogEntry, Module, Service, WinEmuError
from winemu._cli import echo_api, write_json_report
from winemu._native_heap import HeapEvidence, heap_evidence
from winemu.system_libraries import AssetError, configured_system32

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "assets" / "TestcaseCtfTuringSDK.dll"
REPORTS = ROOT / "build" / "reports"
FACTORY_IID = UUID("2aee0867-3819-4edb-b2e6-5c0a429ee887").bytes_le


Import: TypeAlias = tuple[str, str | int]
ITEM_TABLE_RVA = 0x1B1BF8
DEVICE_STATUS_APIS = frozenset((
    "kernel32.dll!GetSystemFirmwareTable",
    "kernelbase.dll!GetSystemFirmwareTable",
    "ole32.dll!CoSetProxyBlanket",
    "combase.dll!CoSetProxyBlanket",
    "winemu.wmi.dll!LOCATOR._connect",
    "winemu.wmi.dll!SERVICES._exec_query",
    "winemu.wmi.dll!ENUMERATOR._next",
    "winemu.wmi.dll!ROW._property",
    "tbs.dll!Tbsi_GetDeviceInfo",
    "tbs.dll!Tbsi_Context_Create",
    "tbs.dll!Tbsip_Submit_Command",
    "user32.dll!EnumDisplayDevicesW",
    "user32.dll!GetKeyboardLayoutList",
    "iphlpapi.dll!GetAdaptersAddresses",
    "advapi32.dll!ReadEventLogW",
    "advapi32.dll!EnumServicesStatusExW",
    "advapi32.dll!GetTokenInformation",
    "setupapi.dll!SetupDiGetDevicePropertyW",
    "winemu.dxgi.dll!_desc",
    "crypt32.dll!CryptQueryObject",
    "crypt32.dll!CryptMsgGetParam",
    "wintrust.dll!WinVerifyTrust",
    "wintrust.dll!CryptCATAdminCalcHashFromFileHandle",
    "wintrust.dll!CryptCATAdminEnumCatalogFromHash",
))


class MissingImport(WinEmuError):
    """实际执行到未实现的 Windows 导入时，带上准确的 IAT 身份。"""

    def __init__(self, library: str, symbol: str | int, caller: int):
        """保留供批量验收汇总的导入与调用方。"""
        self.api = f"{library.lower()}!{symbol}"
        super().__init__(f"该用例缺少 {self.api}，调用方 {caller:#x}")


@dataclass(frozen=True)
class ItemResult:
    """记录一次 callback 的 Win32 依赖和退出状态。"""

    item: int
    status: Literal["returned", "missing_api", "guest_error"]
    apis: list[str]
    device_api_results: dict[str, list[int]]
    missing: str | None = None
    error: str | None = None
    dropped_events: int = 0
    fast_fail_reason: int | None = None
    native_heap: HeapEvidence | None = None


@dataclass(frozen=True)
class FactoryResult:
    """记录一次工厂导出调用的输入分支和实际返回。"""

    label: str
    symbol: str | int
    status: int
    object_address: int


def install_host_timers(emu: Emulator) -> None:
    """把测试进程的时间 API 接到宿主时钟，不修改全局 Windows 模型。"""
    @emu.hook_api("kernel32.dll", "GetSystemTimeAsFileTime")
    def file_time(ctx: CallContext) -> int:
        """按 Windows 1601 年历元回写 100 ns 单位的 FILETIME。"""
        ticks = 116444736000000000 + time.time_ns() // 100
        ctx.write(ctx.arg(0), ticks.to_bytes(8, "little"))
        return 0

    @emu.hook_api("kernel32.dll", "QueryPerformanceCounter")
    def perf_counter(ctx: CallContext) -> int:
        """写入来自宿主单调时钟的计数。"""
        ctx.write(ctx.arg(0), time.perf_counter_ns().to_bytes(8, "little"))
        return 1


def read_terminated(ctx: CallContext, pointer: int, width: int) -> bytes:
    """读取 Win32 字符串并保留终止字符，供长度查询和字符转换使用。"""
    data = bytearray()
    terminator = bytes(width)
    for offset in range(0, 32768 * width, width):
        char = ctx.read(pointer + offset, width)
        data.extend(char)
        if char == terminator:
            return bytes(data)
    raise ValueError("guest 字符串没有终止符")


def install_crt_environment(emu: Emulator, dll: Path) -> None:
    """为该 DLL 的 CRT 启动提供启动参数、加载标志和 UTF-8 环境。"""
    @emu.hook_api("kernel32.dll", "LoadLibraryExW")
    def load_library_ex(ctx: CallContext) -> int:
        """处理测试进程对虚拟系统库的搜索请求。"""
        if ctx.arg(1) or ctx.arg(2) not in (0, 0x800):
            raise ValueError("该用例只处理默认搜索和 LOAD_LIBRARY_SEARCH_SYSTEM32")
        return ctx.call(emu.resolve("kernel32.dll", "LoadLibraryW"), ctx.arg(0))

    @emu.hook_api("kernel32.dll", "GetStartupInfoW")
    def startup_info(ctx: CallContext) -> int:
        """写入使用默认启动选项的 x64 STARTUPINFOW。"""
        ctx.write(ctx.arg(0), struct.pack("<I100x", 104))
        return 0

    @emu.hook_api("kernel32.dll", "GetEnvironmentStringsW")
    def environment_block(ctx: CallContext) -> int:
        """返回双 NUL 结尾的空环境块。"""
        pointer = emu.allocate(4)
        ctx.write(pointer, bytes(4))
        return pointer

    @emu.hook_api("kernel32.dll", "FreeEnvironmentStringsW")
    def free_environment_block(ctx: CallContext) -> int:
        """释放当前进程的环境块。"""
        emu.free(ctx.arg(0))
        return 1

    @emu.hook_api("kernel32.dll", "GetModuleFileNameW")
    def module_filename(ctx: CallContext) -> int:
        """将当前进程中的模块路径投影到虚拟目录。"""
        base = ctx.arg(0)
        module = next((module for module in emu.modules if module.base == base), None)
        if base and module is None:
            ctx.last_error = 6
            return 0
        filename = Path(module.path).name if module and module.path else dll.name
        path = (r"C:\winemu" + "\\" + filename).encode("utf-16le")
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

    @emu.hook_api("kernel32.dll", "GetFileType")
    def file_type(ctx: CallContext) -> int:
        """标准输出和错误输出对应 WinEmu 的捕获通道。"""
        std_handle = emu.resolve("kernel32.dll", "GetStdHandle")
        if ctx.arg(0) in (ctx.call(std_handle, 0xFFFFFFF5), ctx.call(std_handle, 0xFFFFFFF4)):
            return 3
        ctx.last_error = 6
        return 0

    @emu.hook_api("kernel32.dll", "GetACP")
    def code_page(_ctx: CallContext) -> int:
        """返回该案例使用的 UTF-8 ANSI 代码页。"""
        return 65001

    @emu.hook_api("kernel32.dll", "IsValidCodePage")
    def valid_code_page(ctx: CallContext) -> int:
        """检查当前补环境实现支持的代码页。"""
        return int(ctx.arg(0) == 65001)

    @emu.hook_api("kernel32.dll", "AreFileApisANSI")
    def ansi_file_api(_ctx: CallContext) -> int:
        """报告进程的文件 API 使用 ANSI 代码页。"""
        return 1

    @emu.hook_api("kernel32.dll", "WideCharToMultiByte")
    def utf16_to_utf8(ctx: CallContext) -> int:
        """将 UTF-16 转成案例使用的 ANSI 编码。"""
        count = ctx.arg(3) & 0xFFFFFFFF
        if ctx.arg(0) not in (0, 65001) or not count or ctx.arg(6) or ctx.arg(7):
            ctx.last_error = 87
            return 0
        source = (
            read_terminated(ctx, ctx.arg(2), 2)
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


def install_binary_encoding(emu: Emulator) -> None:
    """为用例用到的二进制文本编码提供标准 Base64 实现。"""
    @emu.hook_api("crypt32.dll", "CryptBinaryToStringA")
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



def install_crt_synchronization(emu: Emulator) -> None:
    """提供 DLL 初始化与单例构造使用的临界区、FLS 和事件状态。"""
    fibers: dict[int, int] = {}
    fiber_values: dict[tuple[int, int], int] = {}
    events: dict[int, bool] = {}

    @emu.hook_api("kernel32.dll", "InitializeSListHead")
    def init_list(ctx: CallContext) -> int:
        """构造空的 x64 SLIST_HEADER。"""
        ctx.write(ctx.arg(0), bytes(16))
        return 0

    @emu.hook_api("kernel32.dll", "InitializeCriticalSectionEx")
    @emu.hook_api("kernel32.dll", "InitializeCriticalSectionAndSpinCount")
    def init_critical(ctx: CallContext) -> int:
        """构造该案例使用的 x64 RTL_CRITICAL_SECTION。"""
        ctx.write(ctx.arg(0), struct.pack("<QiiQQQ", 0, -1, 0, 0, 0, ctx.arg(1)))
        return 1

    @emu.hook_api("kernel32.dll", "InitializeCriticalSection")
    def initialize_default_critical(ctx: CallContext) -> int:
        """建立使用默认自旋计数的临界区。"""
        ctx.write(ctx.arg(0), struct.pack("<QiiQQQ", 0, -1, 0, 0, 0, 0))
        return 0

    @emu.hook_api("kernel32.dll", "DeleteCriticalSection")
    def delete_critical(ctx: CallContext) -> int:
        """销毁未被任何 guest 线程持有的临界区。"""
        address = ctx.arg(0)
        if ctx.read(address + 12, 4) != bytes(4):
            raise WinEmuError(f"销毁了仍被持有的临界区，地址 {address:#x}")
        ctx.write(address, bytes(40))
        return 0

    @emu.hook_api("kernel32.dll", "EnterCriticalSection")
    def enter_critical(ctx: CallContext) -> int:
        """为当前线程取得锁，并维护递归计数。"""
        pointer = ctx.arg(0) + 8
        count, depth, owner = struct.unpack("<iiQ", ctx.read(pointer, 16))
        if depth and owner != ctx.thread:
            raise RuntimeError(f"临界区发生竞争，地址 {ctx.arg(0):#x}")
        ctx.write(pointer, struct.pack("<iiQ", count + 1, depth + 1, ctx.thread))
        return 0

    @emu.hook_api("kernel32.dll", "LeaveCriticalSection")
    def leave_critical(ctx: CallContext) -> int:
        """释放当前线程持有的一层临界区。"""
        pointer = ctx.arg(0) + 8
        count, depth, owner = struct.unpack("<iiQ", ctx.read(pointer, 16))
        if not depth or owner != ctx.thread:
            raise RuntimeError(f"释放了未被当前线程持有的锁，地址 {ctx.arg(0):#x}")
        ctx.write(pointer, struct.pack("<iiQ", count - 1, depth - 1, 0 if depth == 1 else owner))
        return 0

    @emu.hook_api("kernel32.dll", "FlsAlloc")
    @emu.hook_api("kernelbase.dll", "FlsAlloc")
    def fls_alloc(ctx: CallContext) -> int:
        """为 CRT 的 fiber-local 状态登记槽位。"""
        index = len(fibers)
        fibers[index] = ctx.arg(0)
        return index

    @emu.hook_api("kernel32.dll", "FlsGetValue")
    @emu.hook_api("kernelbase.dll", "FlsGetValue")
    def fls_get(ctx: CallContext) -> int:
        """读取当前线程的 FLS 值。"""
        index = ctx.arg(0)
        ctx.last_error = 0 if index in fibers else 87
        return fiber_values.get((ctx.thread, index), 0)

    @emu.hook_api("kernel32.dll", "FlsSetValue")
    @emu.hook_api("kernelbase.dll", "FlsSetValue")
    def fls_set(ctx: CallContext) -> int:
        """更新当前线程的 FLS 值。"""
        index = ctx.arg(0)
        if index not in fibers:
            ctx.last_error = 87
            return 0
        fiber_values[ctx.thread, index] = ctx.arg(1)
        return 1

    @emu.hook_api("kernel32.dll", "CreateEventW")
    def create_event(ctx: CallContext) -> int:
        """创建该案例 CRT 使用的未命名事件。"""
        if ctx.arg(0) or ctx.arg(3):
            raise ValueError("该用例只提供未命名的默认安全属性事件")
        handle = 0x71000000 + len(events)
        events[handle] = bool(ctx.arg(2))
        return handle

    def set_event_state(ctx: CallContext, signal: bool) -> int:
        """更新同一个真实 guest 句柄所对应的虚拟事件状态。"""
        handle = ctx.arg(0)
        if handle not in events:
            ctx.last_error = 6
            return 0
        events[handle] = signal
        return 1

    @emu.hook_api("kernel32.dll", "SetEvent")
    def set_event(ctx: CallContext) -> int:
        """将事件置为已发出信号。"""
        return set_event_state(ctx, True)

    @emu.hook_api("kernel32.dll", "ResetEvent")
    def reset_event(ctx: CallContext) -> int:
        """清除事件信号。"""
        return set_event_state(ctx, False)


def pe_imports(path: Path) -> Iterator[Import]:
    """从 LLVM 的 PE 导入视图读取实际导入的 DLL 和符号。"""
    tool = os.environ.get("WINEMU_LLVM_READOBJ", "llvm-readobj")
    data = subprocess.check_output([tool, "--coff-imports", str(path)], text=True)
    library = ""
    for line in data.splitlines():
        line = line.strip()
        if line.startswith("Name: "):
            library = line.removeprefix("Name: ")
        elif (symbol := re.fullmatch(r"Symbol:\s*(.*?)\s*\((\d+)\)", line)) is not None:
            yield library, symbol.group(1) or int(symbol.group(2))


def register_unreached_imports(emu: Emulator, imports: Iterable[Import]) -> None:
    """让未覆盖的其他导入可以绑定，并在被实际调用时报告精确的缺口。"""
    for library, export in imports:
        try:
            emu.resolve(library, export)
        except WinEmuError:
            @emu.hook_api(library, export)
            def unsupported(ctx: CallContext, *, library: str = library, export: str | int = export) -> int:
                """在未实现的导入入口终止当前调用。"""
                caller = int.from_bytes(ctx.read(ctx.reg("rsp"), 8), "little")
                raise MissingImport(library, export, caller)


def verify_factory(emu: Emulator, module: Module) -> list[FactoryResult]:
    """实际调用正常和错误分支，验证导出序号和单例对象返回。"""
    inputs = (
        ("未知接口 ID", "createTSObject", bytes(16), 1),
        ("具名工厂调用", "createTSObject", FACTORY_IID, 0),
        ("序号 1 重复调用", 1, FACTORY_IID, 0),
    )
    pair = emu.allocate(24)
    singleton = 0
    results = []
    for label, symbol, identifier, expected in inputs:
        emu.write(pair, identifier + bytes(8))
        code = emu.call(emu.resolve(module, symbol), pair, pair + 16) & 0xFFFF
        instance = int.from_bytes(emu.read(pair + 16, 8), "little")
        results.append(FactoryResult(label, symbol, code, instance))
        if code != expected or bool(instance) != (expected == 0):
            raise WinEmuError(f"{label} 返回值与接口约定不符")
        if instance:
            vtable = int.from_bytes(emu.read(instance, 8), "little")
            if not module.base <= vtable < module.base + module.size:
                raise WinEmuError(f"返回对象没有有效的 guest vtable，地址 {vtable:#x}")
            if singleton and instance != singleton:
                raise WinEmuError("重复调用没有返回同一实例")
            singleton = instance
    emu.free(pair)
    return results


def guest_pointer(emu: Emulator, address: int) -> int:
    """读取 guest x64 指针。"""
    return int.from_bytes(emu.read(address, 8), "little")


def item_functions(emu: Emulator, module: Module) -> dict[int, tuple[int, int]]:
    """遍历 SDK 的 MSVC 无序映射，读取 item ID、函数对象和调用入口。"""
    table = module.base + ITEM_TABLE_RVA
    sentinel, count = struct.unpack("<QQ", emu.read(table + 8, 16))
    node, tail = struct.unpack("<QQ", emu.read(sentinel, 16))
    previous = sentinel
    items: dict[int, tuple[int, int]] = {}
    for _ in range(count):
        if node == sentinel:
            raise WinEmuError("item 表的链表长度与计数不符")
        following, predecessor, item = struct.unpack("<QQi", emu.read(node, 20))
        if predecessor != previous or item in items:
            raise WinEmuError("item 表的节点链接或 ID 无效")
        # 节点保存 MSVC std::function；其类型擦除对象的虚表第三项负责调用。
        function = guest_pointer(emu, node + 0x50)
        vtable = guest_pointer(emu, function)
        invoke = guest_pointer(emu, vtable + 0x10)
        if not module.base <= invoke < module.base + module.size:
            raise WinEmuError(f"item {item} 的回调不在测试映像内")
        items[item] = (function, invoke)
        previous, node = node, following
    if not items or node != sentinel or previous != tail:
        raise WinEmuError("item 表为空，或首尾节点与计数不一致")
    return items


def prepare(
    dll: Path, imports: Iterable[Import], occupant: Path | None, system32: Path | None = None, base: int | None = None,
    *, native_heap: bool = False,
) -> tuple[Emulator, Module, str | None]:
    """装载一个独立的测试进程，注册明确范围内的 Win32 语义。"""
    emu = Emulator(command_line=r"C:\winemu\fixture.exe")
    asset = emu.enable_native_heap(system32) if native_heap and system32 is not None else None
    emu.configure_volume("C:", 64 * 1024 * 1024)
    emu.enable_wmi_inventory()
    emu.enable_tpm_inventory()
    emu.enable_setupapi_inventory()
    emu.enable_dxgi_inventory()
    emu.enable_deterministic_guids(UUID("06bd0ed0-f713-4da1-95ac-9fbe45a1908f"))
    emu.configure_event_log("System", [EventLogEntry(
        source="WinEmu", event_id=1, timestamp=1704067200, strings=("Virtual test environment",),
    )])
    emu.configure_services([Service("WinEmuFixture", "WinEmu Fixture Service", r"C:\winemu\fixture-service.exe")])
    emu.configure_certificate_store("ROOT", ())
    emu.mount_file(r"C:\winemu" + "\\" + dll.name, dll.read_bytes())
    if occupant:
        emu.mount_file(r"C:\winemu" + "\\" + occupant.name, occupant.read_bytes())
        emu.load(occupant)
    if system32 is not None and not native_heap:
        emu.enable_native_pointer_codec(system32 / "ntdll.dll")
    install_host_timers(emu)
    install_crt_environment(emu, dll)
    install_crt_synchronization(emu)
    install_binary_encoding(emu)
    register_unreached_imports(emu, imports)
    return emu, emu.load(dll, initialize=False, base=base), asset


def audit_item(emu: Emulator, item: int, entry: tuple[int, int], *, heap_asset: str | None = None) -> ItemResult:
    """调用真实 item 回调，保留 API 轨迹和退出状态。"""
    emu.take_events()
    function, invoke = entry
    # x64 MSVC 使用 RDX 指向 32 字节 std::string 的隐藏返回区。
    output = emu.allocate(32)
    status: Literal["returned", "missing_api", "guest_error"] = "returned"
    missing = None
    error = None
    with (emu.trace(limit=200_000) if heap_asset else nullcontext()) as trace:
        try:
            if emu.call(invoke, function, output) != output:
                raise WinEmuError("回调没有返回 std::string 的返回区地址")
        except MissingImport as failure:
            status, missing, error = "missing_api", failure.api, str(failure)
        except WinEmuError as failure:
            status, error = "guest_error", str(failure)
    events, dropped = emu.take_events()
    evidence = None
    if heap_asset is not None and trace is not None:
        evidence = heap_evidence(emu, trace.instructions, events, heap_asset)
        evidence["dropped_instructions"] = trace.dropped
        if item == 3014 and status == "returned" and (trace.dropped or dropped or not evidence["native_heap_executed"]):
            status, error = "guest_error", "item 3014 缺少完整的原生堆分配和释放记录"
    apis = list(dict.fromkeys(event.name for event in events if event.kind == "api" and event.name))
    device_results: dict[str, list[int]] = {}
    fast_fail = next((event.value for event in events if event.kind == "fast_fail"), None)
    for event in events:
        if event.name is None or event.value is None:
            continue
        if (event.kind == "api_returned" and event.name in DEVICE_STATUS_APIS
                or event.kind == "provider_status" and event.name.startswith("tpm2!")):
            device_results.setdefault(event.name, []).append(event.value)
    return ItemResult(
        item=item, status=status, apis=apis, device_api_results=device_results,
        missing=missing, error=error, dropped_events=dropped, fast_fail_reason=fast_fail, native_heap=evidence,
    )


def audit_items(
    dll: Path, imports: tuple[Import, ...], occupant: Path | None, system32: Path | None = None, base: int | None = None,
    *, item: int | None = None, show_progress: bool = True, native_heap: bool = False,
) -> list[ItemResult]:
    """运行指定 item，或用独立 guest 遍历实际注册的全部 item。"""
    initial, reference, asset = prepare(dll, imports, occupant, system32, base, native_heap=native_heap)
    initial.initialize()
    entries = item_functions(initial, reference)
    if item is not None:
        if item not in entries:
            raise click.BadParameter(f"SDK 没有注册 item {item}", param_hint="--item")
        return [audit_item(initial, item, entries[item], heap_asset=asset)]

    results = []
    for identifier in sorted(entries):
        emu, module, asset = prepare(dll, imports, occupant, system32, base, native_heap=native_heap)
        emu.initialize()
        result = audit_item(emu, identifier, item_functions(emu, module)[identifier], heap_asset=asset)
        results.append(result)
        if show_progress:
            echo_item_status(result)
    return results


def echo_item_status(result: ItemResult) -> None:
    """突出正常返回、缺失 API 和 guest 执行错误。"""
    colors = {"returned": "green", "missing_api": "yellow", "guest_error": "red"}
    status = click.style(result.status, fg=colors[result.status])
    click.echo(f"item {result.item}  {status}")
    if result.error:
        click.echo(f"  {result.error}", err=True)


def show_item(result: ItemResult) -> None:
    """在终端列出一次回调实际命中的 API 及已采集的设备返回值。"""
    echo_item_status(result)
    if result.apis:
        click.echo("调用的 API（按首次出现顺序）")
        for api in result.apis:
            values = result.device_api_results.get(api, ())
            echo_api(api, ", ".join(f"{value:#x}" for value in values), indent="  ")
    for name, values in result.device_api_results.items():
        if name not in result.apis:
            echo_api(name, ", ".join(f"{value:#x}" for value in values), indent="  ")
    if result.dropped_events:
        click.secho(f"丢弃事件 {result.dropped_events} 条", fg="yellow")
    if result.native_heap is not None:
        click.echo("原生堆入口")
        for name, binding in result.native_heap["bindings"].items():
            if binding["executed"]:
                echo_api(name, f"{binding['module']} {binding['address']:#x}", indent="  ")


def present_audit(
    results: list[ItemResult], report: Path | None, *, human: bool, native_pointer_codec: bool,
) -> None:
    """把同一份审计结果写入 JSON 文件或显示在终端。"""
    counts = Counter(item.status for item in results)
    missing = Counter(item.missing for item in results if item.missing is not None)
    if report is not None:
        write_json_report(report, {
            "total_items": len(results),
            "returned_validation": "callback ABI",
            "native_pointer_codec": native_pointer_codec,
            "counts": counts,
            "first_missing_apis": missing,
            "items": [{key: value for key, value in asdict(item).items() if key != "native_heap" or value is not None}
                      for item in results],
        }, human=human)
    if not human:
        return

    click.echo(f"共 {len(results)} 项，正常返回 {counts['returned']}，"
               f"缺少 API {counts['missing_api']}，其他执行错误 {counts['guest_error']}")
    for api, occurrences in sorted(missing.items(), key=lambda entry: (-entry[1], entry[0])):
        click.echo(f"  {occurrences:3}  {api}")
    if report is not None:
        click.echo(f"报告 {report}")


@click.command(help=__doc__)
@click.option("--dll", type=click.Path(path_type=Path, dir_okay=False), default=DEFAULT_DLL, show_default=True)
@click.option("--occupy-with", type=click.Path(path_type=Path, dir_okay=False), help="先加载该 DLL，以验证重定位")
@click.option("--base", help="指定 DLL 装载基址，支持十进制和 0x 十六进制")
@click.option("--items", is_flag=True, help="逐项审计 DLL 注册的全部 item")
@click.option("--item", type=int, help="只执行指定的 item 并记录 API 调用")
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False), help="指定 JSON 报告路径")
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False), help="提供 Windows x64 系统库")
@click.option("--native-heap", is_flag=True, help="使用真实 kernel32 和 ntdll 的堆路径")
@click.option("-m", "--human", is_flag=True, help="在终端显示带颜色的结果。默认将 JSON 写入 build/reports")
def main(
    dll: Path, occupy_with: Path | None, base: str | None, items: bool, item: int | None, report: Path | None,
    system32: Path | None, human: bool, native_heap: bool,
) -> None:
    """从 PE 装载运行到工厂返回，可选验证首选基址冲突。"""
    if items and item is not None:
        raise click.UsageError("--items 和 --item 只能选一个")
    try:
        image_base = int(base, 0) if base is not None else None
    except ValueError as error:
        raise click.BadParameter("需要十进制或 0x 十六进制整数", param_hint="--base") from error

    system32 = configured_system32(system32)
    if native_heap and system32 is None:
        raise click.UsageError("--native-heap 需要 Windows x64 系统库")
    if native_heap and not items and item is None:
        raise click.UsageError("--native-heap 需要与 --item 或 --items 一起使用")
    imports = tuple(pe_imports(dll))
    if items or item is not None:
        if report is None and not human:
            stem = "turing-items" if items else f"turing-item-{item}"
            report = REPORTS / (f"{stem}-native-heap.json" if native_heap else f"{stem}.json")
        try:
            results = audit_items(
                dll, imports, occupy_with, system32, image_base, item=item, show_progress=human, native_heap=native_heap,
            )
        except (AssetError, OSError, ValueError, WinEmuError) as error:
            raise click.ClickException(str(error)) from error
        if item is not None and human:
            show_item(results[0])
        present_audit(results, report, human=human, native_pointer_codec=system32 is not None and not native_heap)
        failed = sum(result.status != "returned" for result in results)
        if failed:
            raise click.ClickException(f"{failed} 项回调执行失败")
        return

    emu, module, _ = prepare(dll, imports, occupy_with, system32, image_base)
    with emu.trace(module.base, module.base + module.size, limit=200_000) as trace:
        emu.initialize()
        factory = verify_factory(emu, module)
    if report is None and not human:
        report = REPORTS / "turing-factory.json"
    if report is not None:
        write_json_report(report, {
            "module": module.name, "base": module.base, "initialized": True,
            "native_pointer_codec": system32 is not None, "factory_calls": [asdict(call) for call in factory],
            "guest_instructions": len(trace.instructions), "dropped_instructions": trace.dropped,
        }, human=human)
    if human:
        click.secho(f"{module.name}  base={module.base:#x}  TLS 和 DllMain 初始化成功", fg="green")
        for call in factory:
            echo_api(call.label, f"status={call.status}  object={call.object_address:#x}")
        click.echo(f"guest 指令 {len(trace.instructions)}，超出追踪限额 {trace.dropped}")
        if report is not None:
            click.echo(f"报告 {report}")


if __name__ == "__main__":
    main()
