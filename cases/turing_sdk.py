"""验证 assets/TestcaseCtfTuringSDK.dll 的初始化、工厂导出和重定位。"""

import argparse
from collections.abc import Iterator
import os
from pathlib import Path
import re
import struct
import subprocess
import time
from uuid import UUID

from winemu import CallContext, Emulator, Module, WinEmuError

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "assets" / "TestcaseCtfTuringSDK.dll"
FACTORY_IID = UUID("2aee0867-3819-4edb-b2e6-5c0a429ee887").bytes_le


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
    def fls_alloc(ctx: CallContext) -> int:
        """为 CRT 的 fiber-local 状态登记槽位。"""
        index = len(fibers)
        fibers[index] = ctx.arg(0)
        return index

    @emu.hook_api("kernel32.dll", "FlsGetValue")
    def fls_get(ctx: CallContext) -> int:
        """读取当前线程的 FLS 值。"""
        index = ctx.arg(0)
        ctx.last_error = 0 if index in fibers else 87
        return fiber_values.get((ctx.thread, index), 0)

    @emu.hook_api("kernel32.dll", "FlsSetValue")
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


def pe_imports(path: Path) -> Iterator[tuple[str, str | int]]:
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


def register_unreached_imports(emu: Emulator, dll: Path) -> None:
    """让未覆盖的其他导入可以绑定，并在被实际调用时报告精确的缺口。"""
    for library, export in pe_imports(dll):
        try:
            emu.resolve(library, export)
        except WinEmuError:
            @emu.hook_api(library, export)
            def unsupported(ctx: CallContext, *, library: str = library, export: str | int = export) -> int:
                """在未实现的导入入口终止当前调用。"""
                caller = int.from_bytes(ctx.read(ctx.reg("rsp"), 8), "little")
                raise WinEmuError(f"该用例缺少 {library}!{export}，调用方 {caller:#x}")


def verify_factory(emu: Emulator, module: Module) -> None:
    """实际调用正常和错误分支，验证导出序号和单例对象返回。"""
    inputs = (
        ("未知接口 ID", "createTSObject", bytes(16), 1),
        ("具名工厂调用", "createTSObject", FACTORY_IID, 0),
        ("序号 1 重复调用", 1, FACTORY_IID, 0),
    )
    pair = emu.allocate(24)
    singleton = 0
    for label, symbol, identifier, expected in inputs:
        emu.write(pair, identifier + bytes(8))
        code = emu.call(emu.resolve(module, symbol), pair, pair + 16) & 0xFFFF
        instance = int.from_bytes(emu.read(pair + 16, 8), "little")
        print(f"{label}  status={code}  object={instance:#x}")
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


def main() -> None:
    """从 PE 装载运行到工厂返回，可选验证首选基址冲突。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--occupy-with", type=Path, help="先加载该 DLL，以验证测试库的重定位")
    args = parser.parse_args()
    emu = Emulator(command_line=r"C:\winemu\fixture.exe")
    if args.occupy_with:
        occupied = emu.load(args.occupy_with)
        print(f"先装载 {occupied.name}  base={occupied.base:#x}")
    install_host_timers(emu)
    install_crt_environment(emu, args.dll)
    install_crt_synchronization(emu)
    register_unreached_imports(emu, args.dll)
    module = emu.load(args.dll, initialize=False)
    with emu.trace(module.base, module.base + module.size, limit=200_000) as trace:
        emu.initialize()
        print(f"{module.name}  base={module.base:#x}  TLS 和 DllMain 初始化成功")
        verify_factory(emu, module)
    print(f"guest 指令 {len(trace.instructions)}，超出追踪限额 {trace.dropped}")


if __name__ == "__main__":
    main()
