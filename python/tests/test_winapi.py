"""用实编译的 PE 验证 Python 装配、DLL 依赖和 Windows 进程环境。"""

import os
from pathlib import Path
import subprocess
import sys

import pytest

from winemu import CallContext, Emulator, Hive, Protection, WinEmuError

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def pe_images(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """[TEST] 使用与 Rust 集成测试相同的源码生成真实 PE。"""
    output = tmp_path_factory.mktemp("pe")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_fixtures.py"), "--output", str(output)],
        cwd=ROOT,
        check=True,
    )
    return output


def test_windows_process(pe_images: Path) -> None:
    """[TEST] 验证依赖图、DLL 初始化、线程、虚拟栈及完整观测链路。"""
    emu = Emulator(environment={"MODE": "test"}, command_line="winemu fixture", current_directory=r"C:\assets")
    emu.mount_file(r"c:\ASSETS\DATA.BIN", b"abcde")
    emu.set_registry(Hive.CURRENT_USER, r"Software\WinEmu", "Score", 23)
    api_threads: set[int] = set()
    allocated: list[int] = []

    @emu.hook_api("SCRIPT-SHIM.dll", "Score")
    def score(context: CallContext) -> int:
        """[TEST] 后两个参数在 guest 栈，线程错误码来自当前 TEB。"""
        api_threads.add(context.thread)
        assert context.last_error in (100, 101)
        params = tuple(context.arg(i) for i in range(6))
        sp = context.reg("rsp")
        pointer = context.call(emu.resolve("bridge.dll", "WinFixtureMalloc"), 32)
        assert pointer and pointer not in allocated
        allocated.append(pointer)
        context.write(pointer, b"nested")
        assert context.reg("rsp") == sp
        assert tuple(context.arg(i) for i in range(6)) == params
        assert context.read(pointer, 6) == b"nested"
        return sum(params)

    exe = emu.load(pe_images / "main.exe")
    assert exe.entry is not None
    assert {image.name for image in emu.modules} == {"main.exe", "bridge.dll", "leaf.dll", "tls_fixture.dll"}
    assert emu.resolve("bridge.dll", "Forwarded") == emu.resolve("leaf.dll", 7)

    stop_addresses: list[int] = []

    def before_entry(context: CallContext) -> None:
        """[TEST] 验证地址断点停在入口指令执行之前。"""
        stop_addresses.append(context.reg("rip"))

    emu.breakpoint(exe.entry, before_entry)
    native_calls: list[int] = []

    def observe_enter(context: CallContext) -> None:
        """[TEST] 捕获真实 DLL 导出的入口参数。"""
        native_calls.append(context.arg(0))

    def observe_leave(context: CallContext) -> None:
        """[TEST] 观察经过导入调用和重定位的真实函数返回值。"""
        native_calls.append(context.result)

    emu.interceptor.attach(
        emu.resolve("bridge.dll", "BridgeValue"), on_enter=observe_enter, on_leave=observe_leave,
    )
    with emu.trace(limit=30_000) as trace:
        assert emu.run(exe) == 42

    assert stop_addresses == [exe.entry]
    assert native_calls == [2, 17]
    assert api_threads == {4244, 4245}
    assert len(allocated) == 2
    assert {4243, 4244, 4245} <= {item.thread for item in trace.instructions}
    assert trace.dropped == 0
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [item.name for item in events if item.kind == "dll_attached"] == [
        "leaf.dll", "bridge.dll", "tls_fixture.dll", "dynamic.dll",
    ]
    assert any(event.kind == "thread_switched" for event in events)
    assert [event.value for event in events if event.kind == "process_exited"] == [42]
    assert [(event.value, event.data) for event in events if event.kind == "output"] == [(1, b"guest OK")]


def test_interceptor_replacement_and_guest_memory(pe_images: Path) -> None:
    """[TEST] 替换真实函数，验证返回拦截、页权限、地址复用及 trace 截断。"""
    emu = Emulator()
    leaf = emu.load(pe_images / "leaf.dll")
    function = emu.resolve(leaf, 7)
    assert emu.call(function, 3) == 10

    emu.interceptor.attach(
        function, on_enter=lambda ctx: ctx.call_original(ctx.arg(0)) + 63, on_leave=lambda ctx: ctx.result * 2,
    )
    assert emu.call(function, 3) == 146
    address = emu.allocate(8192)
    emu.write(address + 4095, b"abcdef")
    assert emu.protect(address + 4096, 4096, Protection.READ) == Protection.READ_WRITE
    assert emu.read(address + 4095, 6) == b"abcdef"
    emu.free(address)
    with pytest.raises(WinEmuError, match="Unicorn"):
        emu.read(address, 1)
    assert emu.allocate(8192) == address
    assert emu.read(address + 4095, 6) == bytes(6)


def test_executes_provided_system_dll(pe_images: Path) -> None:
    """[TEST] 真实 Windows 系统 DLL 来自用户授权目录。"""
    directory = os.environ.get("WINEMU_SYSTEM32")
    if directory is None:
        pytest.skip("WINEMU_SYSTEM32 must point to a genuine x64 Windows System32 directory")
    emu = Emulator(system32=directory)
    exe = emu.load(pe_images / "native_system.exe")
    dll = next(image for image in emu.modules if image.name == "ntdll.dll")
    assert dll.path is not None and dll.path.is_file()
    with emu.trace(dll.base, dll.base + dll.size, limit=1) as trace:
        assert emu.run(exe) == 6
    assert len(trace.instructions) == 1
    assert trace.dropped > 0


def test_nested_guest_call_from_dll_attach_breakpoint(pe_images: Path) -> None:
    """[TEST] 嵌套调用恢复 DllMain 停点且只执行一次断点回调。"""
    emu = Emulator()
    leaf = emu.load(pe_images / "leaf.dll", initialize=False)
    assert leaf.entry is not None
    address = emu.resolve("ucrtbase.dll", "malloc")
    buffers: list[int] = []

    def allocate_in_attach(context: CallContext) -> None:
        """[TEST] 在 DLL 初始化尚未返回时，嵌套调用 CRT 补环境函数。"""
        original = context.reg("rsp")
        buffers.append(context.call(address, 64))
        assert context.reg("rsp") == original
        assert context.reg("rip") == leaf.entry

    emu.breakpoint(leaf.entry, allocate_in_attach)
    emu.initialize()
    assert len(buffers) == 1
    assert emu.read(buffers[0], 4) == bytes(4)
    assert emu.call(emu.resolve(leaf, 7), 10) == 17


def test_guest_respects_memory_protection() -> None:
    """[TEST] guest 写指令会触发页保护，脚本仍可以检查故障现场。"""
    emu = Emulator()
    target = emu.allocate(4096, Protection.READ)
    code = emu.allocate(4096, Protection.READ_EXECUTE)
    emu.write(code, bytes.fromhex("c6012ac3"))  # mov byte ptr [rcx], 0x2a; ret
    with pytest.raises(WinEmuError, match="WRITE_PROT"):
        emu.call(code, target)
    assert emu.read(target, 1) == bytes(1)


def test_missing_import_reports_symbol_before_mapping(pe_images: Path) -> None:
    """[TEST] 缺少 Win32 补环境时，装载错误报告具体导入，依赖图没有发布。"""
    emu = Emulator()
    with pytest.raises(WinEmuError, match=r"script-shim\.dll!Score"):
        emu.load(pe_images / "main.exe")
    assert emu.modules == []


def test_rejects_overlapping_trace_without_stopping_capture(pe_images: Path) -> None:
    """[TEST] 不能用第二个 trace 覆盖当前范围或重置已采集的指令。"""
    emu = Emulator()
    lib = emu.load(pe_images / "leaf.dll")
    value = emu.resolve(lib, 7)
    with emu.trace(lib.base, lib.base + lib.size, limit=6) as capture:
        assert emu.call(value, 1) == 8
        with pytest.raises(WinEmuError, match="已有活动"):
            with emu.trace():
                pytest.fail("第二个 trace 不应覆盖活动采集")
        assert emu.call(value, 2) == 9
    assert len(capture.instructions) == 6
    assert capture.dropped > 0


def test_virtual_protect_updates_image_page_and_returns_old_flags(pe_images: Path) -> None:
    """[TEST] DLL 的映像页接受 VirtualProtect，且能恢复原执行权限。"""
    emu = Emulator()
    leaf = emu.load(pe_images / "leaf.dll")
    address = emu.resolve(leaf, 7)
    output = emu.allocate(4)
    protect = emu.resolve("kernel32.dll", "VirtualProtect")

    assert emu.call(protect, address, 1, Protection.READ, output) == 1
    assert int.from_bytes(emu.read(output, 4), "little") == Protection.READ_EXECUTE
    assert emu.call(protect, address, 1, Protection.READ_EXECUTE, output) == 1
    assert int.from_bytes(emu.read(output, 4), "little") == Protection.READ
    assert emu.call(address, 8) == 15


def test_process_pseudohandle_and_com_apartment_aliases() -> None:
    """[TEST] ole32 和 combase 共享同一线程的 COM apartment 引用计数。"""
    emu = Emulator()
    current_process = emu.resolve("kernel32.dll", "GetCurrentProcess")
    ole_init = emu.resolve("ole32.dll", "CoInitializeEx")
    base_init = emu.resolve("combase.dll", "CoInitializeEx")
    base_uninit = emu.resolve("combase.dll", "CoUninitialize")

    assert emu.call(current_process) == 0xFFFFFFFFFFFFFFFF
    assert emu.call(ole_init, 0, 2) == 0
    assert emu.call(base_init, 0, 2) == 1
    assert emu.call(base_init, 0, 0) == 0x80010106
    emu.call(base_uninit)
    assert emu.call(ole_init, 0, 0) == 0x80010106
    emu.call(base_uninit)
    assert emu.call(ole_init, 0, 0) == 0
