"""用实编译的 PE 验证 Python 装配、DLL 依赖和 Windows 进程环境。"""

import os
from pathlib import Path
import subprocess
import sys
from struct import pack, unpack

import pytest

from winemu import CallContext, Emulator, GuestSnapshot, Hive, Interceptor, InventoryConfig, ProcessExited, Protection, SyscallContext, VirtualProcess, WinEmuError
from winemu._native_heap import heap_evidence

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


def test_wmi_executable_uses_shared_guest_inventory(pe_images: Path) -> None:
    """[TEST] 原生 EXE 经 COM vtable 查询，检查 VARIANT、枚举和配置回读。"""
    emu = Emulator(environment={"SYSTEMROOT": r"D:\WinEmu Test"}, inventory=InventoryConfig(wmi=True))
    executable = emu.load(pe_images / "wmi.exe")
    assert emu.run(executable) == 0


def test_virtual_firmware_reports_size_and_bounded_contents() -> None:
    """[TEST] 固件查询按缓冲区协议工作，且虚拟表有正确的记录边界。"""
    emu = Emulator()
    query = emu.resolve("kernel32.dll", "GetSystemFirmwareTable")
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    provider = int.from_bytes(b"RSMB", "big")
    size = emu.call(query, provider, 0, 0, 0)
    assert 8 < size < 4096

    output = emu.allocate(size + 1)
    guard = b"\xa5" * (size + 1)
    emu.write(output, guard)
    assert emu.call(query, provider, 0, output, size - 1) == size
    assert emu.call(last_error) == 122
    assert emu.read(output, size + 1) == guard
    assert emu.call(query, int.from_bytes(b"ACPI", "big"), 0, output, size) == 0
    assert emu.call(last_error) == 50
    assert emu.call(query, provider, 1, output, size) == 0
    assert emu.call(last_error) == 1168

    assert emu.call(query, provider, 0, output, size) == size
    header = emu.read(output, 8)
    assert header[:4] == bytes((0, 2, 8, 0))
    assert int.from_bytes(header[4:], "little") == size - 8
    table = emu.read(output + 8, size - 8)
    assert table[:2] == bytes((0, 24))
    assert table[table[1]:] == b"WinEmu\0Virtual\0\0\x7f\x04\xff\xff\0\0"
    assert emu.read(output + size, 1) == b"\xa5"


def test_tpm_context_capability_and_bounded_responses() -> None:
    """[TEST] 验证 TBS 句柄、长度约定和虚拟 TPM 设备分页协议。"""
    emu = Emulator(inventory=InventoryConfig(tpm=True))
    create = emu.resolve("tbs.dll", "Tbsi_Context_Create")
    submit = emu.resolve("tbs.dll", "Tbsip_Submit_Command")
    close = emu.resolve("tbs.dll", "Tbsip_Context_Close")
    info = emu.resolve("tbs.dll", "Tbsi_GetDeviceInfo")
    buffer = emu.allocate(128)
    length, output = buffer + 32, buffer + 64
    assert emu.call(info, 16, output) == 0
    assert unpack("<IIII", emu.read(output, 16)) == (2, 2, 0, 0)

    emu.write(buffer, pack("<II", 2, 4))
    assert emu.call(create, buffer, output) == 0
    (handle,) = unpack("<Q", emu.read(output, 8))
    emu.write(buffer, pack(">HIIIII", 0x8001, 22, 0x17A, 6, 0x105, 1))
    emu.write(length, pack("<I", 26))
    emu.write(output, b"\xa5" * 28)
    assert emu.call(submit, handle, 0, 200, buffer, 22, output, length) == 0x80284005
    assert unpack("<I", emu.read(length, 4)) == (27,)
    assert emu.read(output, 28) == b"\xa5" * 28

    assert emu.call(submit, handle, 0, 200, buffer, 22, output, length) == 0
    assert unpack(">HIIBIIII", emu.read(output, 27)) == (
        0x8001, 27, 0, 1, 6, 1, 0x105, int.from_bytes(b"WEMU", "big"),
    )
    assert emu.read(output + 27, 1) == b"\xa5"
    emu.write(buffer, pack(">HII", 0x8001, 10, 0x7FFFFFFF))
    assert emu.call(submit, handle, 0, 200, buffer, 10, output, length) == 0
    assert unpack(">HII", emu.read(output, 10)) == (0x8001, 10, 0x143)
    # 未配置的持久对象走 ReadPublic 的句柄失败。
    emu.write(buffer, pack(">HIII", 0x8001, 14, 0x173, 0x81000001))
    assert emu.call(submit, handle, 0, 200, buffer, 14, output, length) == 0
    assert emu.read(length, 4) == pack("<I", 10)
    assert emu.read(output, 10) == pack(">HII", 0x8001, 10, 0x18B)
    assert emu.call(close, handle) == 0
    assert emu.call(submit, handle, 0, 200, buffer, 10, output, length) == 0x80284004
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [(event.name, event.value) for event in events if event.kind == "provider_status"] == [
        ("tpm2!0x17a", 0), ("tpm2!0x7fffffff", 0x143), ("tpm2!0x173", 0x18B),
    ]


def test_guest_display_and_keyboard_inventory() -> None:
    """[TEST] 按设备名称查找虚拟显示器，并检查两种枚举的缓冲区边界。"""
    emu = Emulator()
    displays = emu.resolve("user32.dll", "EnumDisplayDevicesW")
    keyboards = emu.resolve("user32.dll", "GetKeyboardLayoutList")
    output = emu.allocate(1024)
    emu.write(output, pack("<I", 840) + b"\xa5" * 837)
    assert emu.call(displays, 0, 0, output, 0) == 1
    adapter_name = emu.read(output + 4, 64)
    assert adapter_name.decode("utf-16-le").rstrip("\0") == r"\\.\DISPLAY1"
    assert emu.read(output + 840, 1) == b"\xa5"
    query = output + 896
    emu.write(query, adapter_name)
    assert emu.call(displays, query, 0, output, 1) == 1
    assert emu.read(output + 68, 256).decode("utf-16-le").rstrip("\0") == "WinEmu Virtual Monitor"
    assert r"WINEMU#VIRTUAL_MONITOR" in emu.read(output + 328, 256).decode("utf-16-le")
    assert emu.call(displays, query, 1, output, 1) == 0
    assert emu.call(displays, query, 0, output, 2) == 0

    assert emu.call(keyboards, 0, 0) == 1
    emu.write(output, b"\xa5" * 16)
    assert emu.call(keyboards, 2, output) == 1
    assert emu.read(output, 16) == pack("<Q", 0x04090409) + b"\xa5" * 8
    assert emu.call(keyboards, 0xFFFFFFFF, output) == 0


def test_desktop_handles_share_guest_name_and_respect_ownership() -> None:
    """[TEST] 查询桌面短缓冲区，区分线程借用、独立打开和已经关闭的句柄。"""
    emu = Emulator()
    thread_desktop = emu.resolve("user32.dll", "GetThreadDesktop")
    open_desktop = emu.resolve("user32.dll", "OpenInputDesktop")
    close = emu.resolve("user32.dll", "CloseDesktop")
    info = emu.resolve("user32.dll", "GetUserObjectInformationW")
    thread_id = emu.call(emu.resolve("kernel32.dll", "GetCurrentThreadId"))
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    borrowed = emu.call(thread_desktop, thread_id)
    handle = emu.call(open_desktop, 0, 0, 1)
    assert borrowed and handle and borrowed != handle
    assert emu.call(open_desktop, 0, 0, 0x08) == 0
    assert emu.call(last_error) == 5
    assert emu.call(close, borrowed) == 0
    output = emu.allocate(128)
    assert emu.call(info, handle, 2, 0, 0, output) == 0
    assert emu.call(last_error) == 122
    (size,) = unpack("<I", emu.read(output, 4))
    for desktop in (borrowed, handle):
        assert emu.call(info, desktop, 2, output + 4, size, 0) == 1
        assert emu.read(output + 4, size).decode("utf-16-le") == "WinEmu Desktop\0"
    assert emu.call(close, handle) == 1
    assert emu.call(info, handle, 2, output + 4, size, 0) == 0
    assert emu.call(last_error) == 6


def test_ip_helper_returns_guest_relative_adapter_chain() -> None:
    """[TEST] 验证 IP Helper 的双阶段缓冲区及其中的回环地址和前缀链。"""
    emu = Emulator()
    adapters = emu.resolve("iphlpapi.dll", "GetAdaptersAddresses")
    length = emu.allocate(4)
    assert emu.call(adapters, 0, 0x10, 0, 0, length) == 111
    (size,) = unpack("<I", emu.read(length, 4))
    output = emu.allocate(size + 1)
    emu.write(output + size, b"\xa5")
    assert emu.call(adapters, 0, 0x10, 0, output, length) == 0
    assert unpack("<IIQ", emu.read(output, 16)) == (448, 1, 0)
    (address_entry,) = unpack("<Q", emu.read(output + 24, 8))
    (prefix_entry,) = unpack("<Q", emu.read(output + 176, 8))
    for entry, size_of_entry, last_octet in ((address_entry, 64, 1), (prefix_entry, 40, 0)):
        assert output <= entry <= output + size - size_of_entry
        assert unpack("<I4xQ", emu.read(entry, 16)) == (size_of_entry, 0)
        address, sockaddr_size = unpack("<QI", emu.read(entry + 16, 12))
        assert sockaddr_size == 16 and output <= address <= output + size - sockaddr_size
        assert emu.read(address, 8) == bytes((2, 0, 0, 0, 127, 0, 0, last_octet))
    assert emu.read(output + size, 1) == b"\xa5"
    assert emu.call(adapters, 23, 0, 0, output, length) == 232
    assert emu.call(adapters, 2, 0x21, 0, output, length) == 0
    assert emu.read(output + 24, 8) == bytes(8)
    assert emu.read(output + 72, 8) == bytes(8)


def test_dlopen_prepares_main_image_and_shared_session(pe_images: Path) -> None:
    """[TEST] 从单 DLL 建立会话，使用实际 PE 主映像并执行 TLS 和 DllMain。"""
    emu = Emulator()
    with pytest.raises(ValueError, match="dlopen 的 path"):
        emu.dlopen(pe_images / "native_system.exe")
    assert all(image.is_dll for image in emu.modules)
    module = emu.dlopen(pe_images / "tls_fixture.dll")
    host = emu.start_session()
    assert not host.is_dll and host.path is None
    assert emu.read(host.base, 2) == b"MZ"
    emu.take_events()
    assert emu.dlopen(pe_images / "tls_fixture.dll").base == module.base
    events, _ = emu.take_events()
    assert not any(event.kind == "module_loaded" for event in events)
    assert emu.call(emu.resolve(module, "TlsProcessValue")) == 32
    assert emu.call(emu.resolve("kernel32.dll", "GetModuleHandleW"), 0) == host.base
    scratch = emu.allocate(64)
    query = emu.resolve("ntdll.dll", "NtQueryInformationProcess")
    assert emu.call(query, 0xFFFF_FFFF_FFFF_FFFF, 0, scratch, 48, 0) == 0
    peb = unpack("<Q", emu.read(scratch + 8, 8))[0]
    loader = unpack("<Q", emu.read(peb + 0x18, 8))[0]
    first = unpack("<Q", emu.read(loader + 0x10, 8))[0]
    assert unpack("<Q", emu.read(first + 0x30, 8))[0] == host.base
    length, path = unpack("<H6xQ", emu.read(first + 0x48, 16))
    assert emu.read(path, length).decode("utf-16-le").endswith(r"\winemu-host.exe")


def test_native_csr_connect_creates_read_only_session_views() -> None:
    """[TEST] 真实 ntdll 客户端完成 CSR 连接，获得可读取的会话共享地址。"""
    emu = Emulator()
    emu.start_session()
    scratch = emu.allocate(1024)
    emu.write(scratch, r"\Windows".encode("utf-16-le") + bytes(2))
    connect = emu.resolve("ntdll.dll", "CsrClientConnectToServer")
    assert emu.call(connect, scratch, 1, scratch + 48, 8, scratch + 672) == 0
    assert emu.call(connect, scratch, 3, scratch + 64, 584, scratch + 672) == 0
    _, server_info, handle_table, entry_size = unpack("<QQQI", emu.read(scratch + 64, 28))
    assert server_info and handle_table and entry_size == 32
    assert emu.read(handle_table, entry_size) == bytes(entry_size)
    events, dropped = emu.take_events()
    assert dropped == 0
    calls = {event.name: event.value for event in events if event.kind == "syscall"}
    for name in ("NtOpenSection", "NtConnectPort", "NtMapViewOfSection", "NtAlpcSendWaitReceivePort"):
        assert calls[name] == 0


def test_native_user32_registers_session_message_and_clipboard_format() -> None:
    """[TEST] 原版 User32 完成会话初始化，两个名称入口使用同一个窗口站。"""
    emu = Emulator()
    library = emu.system32 / "user32.dll"
    if not library.is_file():
        pytest.skip("需要完整 System32 的原版 user32.dll")
    user32 = emu.dlopen(library)
    message = emu.resolve(user32, "RegisterWindowMessageW")
    clipboard = emu.resolve(user32, "RegisterClipboardFormatW")
    atom = emu.resolve("kernel32.dll", "GlobalFindAtomW")
    data = emu.allocate(128)
    emu.write(data, "WinEmu Clipboard\0".encode("utf-16-le"))
    registered = emu.call(message, data)
    assert 0xC000 <= registered <= 0xFFFF
    emu.write(data, "winemu clipboard\0".encode("utf-16-le"))
    assert emu.call(clipboard, data) == registered
    assert emu.call(atom, data) == 0
    events, _ = emu.take_events()
    native = {event.name for event in events if event.kind == "syscall"}
    assert {"NtAlpcSendWaitReceivePort", "NtGdiInit2", "NtUserRegisterWindowMessage"} <= native


def test_native_setupapi_enumerates_empty_guest_devices() -> None:
    """[TEST] 原版 SetupAPI 从 DeviceApi 获取空设备集，可枚举到正常结束。"""
    emu = Emulator()
    library = emu.system32 / "setupapi.dll"
    if not library.is_file():
        pytest.skip("需要完整 System32 的原版 setupapi.dll")
    setupapi = emu.dlopen(library)
    open_devices = emu.resolve(setupapi, "SetupDiGetClassDevsW")
    enumerate_device = emu.resolve(setupapi, "SetupDiEnumDeviceInfo")
    cleanup = emu.resolve(setupapi, "SetupDiDestroyDeviceInfoList")
    emu.take_events()
    device_set = emu.call(open_devices, 0, 0, 0, 0x06)
    assert 0 < device_set < 0xFFFFFFFFFFFFFFFF
    data = emu.allocate(32)
    emu.write(data, pack("<I", 32))
    assert emu.call(enumerate_device, device_set, 0, data) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 259
    assert emu.call(cleanup, device_set) == 1
    assert any(e.kind == "syscall" and e.name == "NtDeviceIoControlFile" and e.value == 0 for e in emu.take_events()[0])


def test_native_display_queries_without_wddm() -> None:
    """[TEST] 原版 User32 和 D3DKMT 从同一个会话读取无驱动的显示状态。"""
    emu = Emulator()
    library = emu.system32 / "user32.dll"
    if not library.is_file():
        pytest.skip("需要完整 System32 的原版 user32.dll")
    user32 = emu.dlopen(library)
    data = emu.allocate(128)
    sizes = emu.resolve(user32, "GetDisplayConfigBufferSizes")
    assert emu.call(sizes, 2, data, data + 4) == 50
    device = emu.resolve(user32, "DisplayConfigGetDeviceInfo")
    emu.write(data, pack("<IIQI", 1, 84, 0, 0))
    assert emu.call(device, data) == 50

    # 大小探测和正式枚举都返回零项，调用方的数组保持原值。
    enumerate_adapters = emu.resolve("win32u.dll", "NtGdiDdDDIEnumAdapters2")
    emu.write(data, pack("<I4xQ", 4, 0))
    assert emu.call(enumerate_adapters, data) == 0
    assert emu.read(data, 16) == bytes(16)
    emu.write(data, pack("<I4xQ", 4, data + 16) + b"\xa5" * 32)
    assert emu.call(enumerate_adapters, data) == 0
    assert emu.read(data, 48) == pack("<I4xQ", 0, data + 16) + b"\xa5" * 32


def test_windows_process(pe_images: Path) -> None:
    """[TEST] 验证依赖图、DLL 初始化、线程、虚拟栈及完整观测链路。"""
    emu = Emulator(environment={"MODE": "test"}, command_line="winemu fixture", current_directory=r"C:\assets")
    system_modules = {image.name for image in emu.modules}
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
    assert {image.name for image in emu.modules} - system_modules == {
        "main.exe", "bridge.dll", "leaf.dll", "tls_fixture.dll",
    }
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
    score_address = emu.resolve("script-shim.dll", "Score")
    assert {
        event.thread for event in events
        if event.kind == "api_returned" and event.address == score_address
    } == api_threads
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


def test_native_windows_heap_uses_real_code_and_syscalls(pe_images: Path) -> None:
    """[TEST] 验证真实 PE 的堆调用、页分配和未支持服务诊断。"""
    emu = Emulator()
    asset = emu.native_heap_asset
    bootstrap, dropped = emu.take_events()
    assert dropped == 0
    assert any(event.name == "NtFreeVirtualMemory" and event.value == 0 for event in bootstrap)
    exe = emu.load(pe_images / "native_heap.exe")
    with emu.trace(limit=200_000) as trace:
        assert emu.run(exe) == 0
    events, dropped = emu.take_events()
    assert dropped == 0 and trace.dropped == 0
    evidence = heap_evidence(emu, trace.instructions, events, asset)
    assert evidence["native_heap_executed"]
    assert evidence["bindings"]["kernel32.dll!GetProcessHeap"]["executed"]
    assert all(evidence["bindings"][f"kernel32.dll!{name}"]["module"] for name in ("HeapAlloc", "HeapFree"))
    ntdll = next(module for module in emu.modules if module.name == "ntdll.dll")
    assert any(
        service["service"] == "NtAllocateVirtualMemory" and service["status"] == 0
        and ntdll.base <= service["address"] < ntdll.base + ntdll.size
        for service in evidence["syscalls"]
    )
    with pytest.raises(WinEmuError, match=r"未支持的系统服务 .*RIP="):
        emu.call(emu.resolve(ntdll, "NtTestAlert"))


@pytest.fixture
def native_integration(pe_images: Path) -> tuple[Emulator, Path]:
    """[TEST] 为集成 DLL 准备同一版本的真实 dll 和 guest 资源。"""
    emu = Emulator()
    emu.mount_file(r"C:\winemu-integration.bin", b"abcde")
    emu.set_registry(Hive.LOCAL_MACHINE, r"Software\WinEmu\Integration", "Value", 19)
    return emu, pe_images / "native_integration.dll"


def test_native_integration_services(native_integration: tuple[Emulator, Path]) -> None:
    """[TEST] 从真实 DLL 验证跨组件原生服务和 Win32 状态共享。"""
    emu, path = native_integration
    dll = emu.load(path)
    emu.take_events()
    for export in ("TestMemory", "TestSystem", "TestRegistry", "TestFiles", "TestClock", "TestThread"):
        assert emu.call(emu.resolve(dll, export)) == 0, export
    events, dropped = emu.take_events()
    assert dropped == 0
    services = {event.name for event in events if event.kind == "syscall"}
    expected = {
        "NtAllocateVirtualMemory", "NtAllocateVirtualMemoryEx", "NtFreeVirtualMemory",
        "NtProtectVirtualMemory", "NtQuerySystemInformation", "NtQueryInformationProcess",
        "NtOpenKey", "NtQueryValueKey", "NtSetValueKey", "NtOpenFile", "NtCreateFile",
        "NtReadFile", "NtQueryInformationFile", "NtClose", "NtQueryPerformanceCounter",
        "NtDelayExecution", "NtYieldExecution", "NtQueryVolumeInformationFile",
        "NtQueryVirtualMemory", "NtFlushInstructionCache", "NtQueryAttributesFile",
        "NtQueryFullAttributesFile",
    }
    assert services == expected
    assert any(event.kind == "thread_switched" for event in events)
    scratch = emu.allocate(4096)
    emu.write(scratch, b"Software\\WinEmu\\Integration\0")
    emu.write(scratch + 128, b"Value\0")
    open_key = emu.resolve("advapi32.dll", "RegOpenKeyExA")
    query = emu.resolve("advapi32.dll", "RegQueryValueExA")
    assert emu.call(open_key, Hive.LOCAL_MACHINE, scratch, 0, 1, scratch + 256) == 0
    handle = unpack("<Q", emu.read(scratch + 256, 8))[0]
    emu.write(scratch + 272, pack("<I", 4))
    assert emu.call(query, handle, scratch + 128, 0, 0, scratch + 280, scratch + 272) == 0
    assert emu.read(scratch + 280, 4) == pack("<I", 27)


def test_native_multiple_wait_consumes_only_satisfied_objects() -> None:
    """[TEST] WaitAll 无法满足时保留自动事件信号，WaitAny 返回原始索引。"""
    emu = Emulator()
    data = emu.allocate(64)
    event = emu.resolve("kernel32.dll", "CreateEventW")
    set_event = emu.resolve("kernel32.dll", "SetEvent")
    wait = emu.resolve("ntdll.dll", "NtWaitForMultipleObjects")
    first, second = emu.call(event, 0, 0, 1, 0), emu.call(event, 0, 0, 0, 0)
    emu.write(data, pack("<QQq", first, second, 0))
    assert emu.call(wait, 2, data, 0, 0, data + 16) == 0x102
    assert emu.call(wait, 2, data, 1, 0, data + 16) == 0
    assert emu.call(wait, 2, data, 1, 0, data + 16) == 0x102
    assert emu.call(set_event, second) == 1
    assert emu.call(wait, 2, data, 1, 0, data + 16) == 1
    assert emu.call(set_event, first) == emu.call(set_event, second) == 1
    assert emu.call(wait, 2, data, 0, 0, data + 16) == 0
    assert emu.call(wait, 2, data, 1, 0, data + 16) == 0x102


def test_native_semaphore_wait_consumes_counts() -> None:
    """[TEST] 实际 ntdll 和 Win32 等待共享信号量的同一计数。"""
    emu = Emulator()
    data = emu.allocate(64)
    create = emu.resolve("ntdll.dll", "NtCreateSemaphore")
    release = emu.resolve("ntdll.dll", "NtReleaseSemaphore")
    query = emu.resolve("ntdll.dll", "NtQuerySemaphore")
    wait = emu.resolve("ntdll.dll", "NtWaitForSingleObject")
    win_wait = emu.resolve("kernel32.dll", "WaitForSingleObject")
    close = emu.resolve("ntdll.dll", "NtClose")
    assert emu.call(create, data, 0x1F0003, 0, 0, 2) == 0
    handle = unpack("<Q", emu.read(data, 8))[0]
    assert emu.call(wait, handle, 0, data + 8) == 0x102
    emu.write(data + 8, pack("<q", -10_000))
    assert emu.call(wait, handle, 0, data + 8) == 0x102
    assert emu.call(release, handle, 2, data + 16) == 0
    assert unpack("<I", emu.read(data + 16, 4)) == (0,)
    assert emu.call(release, handle, 1, 0) == 0xC0000047
    assert emu.call(wait, handle, 0, 0) == 0
    assert emu.call(query, handle, 0, data + 24, 8, data + 32) == 0
    assert unpack("<III", emu.read(data + 24, 12)) == (1, 2, 8)
    assert emu.call(win_wait, handle, 0) == 0
    assert emu.call(close, handle) == 0
    assert emu.call(wait, handle, 0, data + 8) == 0xC0000008


def test_native_key_name_and_change_notification(native_integration: tuple[Emulator, Path]) -> None:
    """[TEST] 原生键路径可重新打开，Win32 修改能触发一次性 NT 通知。"""
    emu, _ = native_integration
    data = emu.allocate(512)
    path = r"\REGISTRY\MACHINE\SOFTWARE\WINEMU\INTEGRATION".encode("utf-16-le")
    emu.write(data + 32, pack("<H6xQ", len(path), data + 96))
    emu.write(data + 48, pack("<I4xQQI4xQQ", 48, 0, data + 32, 0x40, 0, 0))
    emu.write(data + 96, path)
    open_key = emu.resolve("ntdll.dll", "NtOpenKeyEx")
    query = emu.resolve("ntdll.dll", "NtQueryKey")
    notify = emu.resolve("ntdll.dll", "NtNotifyChangeKey")
    close = emu.resolve("ntdll.dll", "NtClose")
    assert emu.call(open_key, data, 0x13, data + 48, 0) == 0
    handle = unpack("<Q", emu.read(data, 8))[0]
    assert emu.call(query, handle, 3, 0, 0, data + 8) == 0xC0000023
    assert unpack("<I", emu.read(data + 8, 4)) == (len(path) + 4,)
    assert emu.call(query, handle, 3, data + 192, 4, data + 8) == 0x80000005
    assert emu.call(query, handle, 3, data + 192, len(path) + 4, data + 8) == 0
    assert emu.read(data + 192, len(path) + 4) == pack("<I", len(path)) + path

    create_event = emu.resolve("kernel32.dll", "CreateEventW")
    wait = emu.resolve("kernel32.dll", "WaitForSingleObject")
    set_value = emu.resolve("advapi32.dll", "RegSetValueExA")
    event = emu.call(create_event, 0, 0, 1, 0)
    iosb = data + 320
    assert emu.call(notify, handle, event, 0, 0, iosb, 4, 0, 0, 0, 1) == 0x103
    assert emu.call(wait, event, 0) == 0x102
    emu.write(data + 336, b"Value\0")
    emu.write(data + 344, pack("<I", 20))
    assert emu.call(set_value, handle, data + 336, 0, 4, data + 344, 4) == 0
    assert emu.call(wait, event, 0) == 0
    assert emu.read(iosb, 16) == bytes(16)
    assert emu.call(set_value, handle, data + 336, 0, 4, data + 344, 4) == 0
    assert emu.call(wait, event, 0) == 0x102
    assert emu.call(notify, handle, event, 0, 0, iosb, 4, 0, 0, 0, 1) == 0x103
    assert emu.call(close, handle) == emu.call(wait, event, 0) == 0
    assert unpack("<I", emu.read(iosb, 4)) == (0x10B,)
    assert emu.call(close, event) == 0


def test_native_effective_token_projects_current_user() -> None:
    """[TEST] 有效线程令牌回退到主令牌，两个接口返回同一份 SID。"""
    emu = Emulator()
    data = emu.allocate(128)
    native_query = emu.resolve("ntdll.dll", "NtQueryInformationToken")
    native_thread = 0xFFFF_FFFF_FFFF_FFFB
    native_effective = 0xFFFF_FFFF_FFFF_FFFA
    assert emu.call(native_query, native_thread, 1, data, 64, data + 64) == 0xC000007C
    assert emu.call(native_query, native_effective, 1, 0, 0, data + 64) == 0xC0000023
    assert unpack("<I", emu.read(data + 64, 4)) == (44,)
    assert emu.call(native_query, native_effective, 1, data, 44, data + 64) == 0
    assert unpack("<Q", emu.read(data, 8)) == (data + 16,)
    sid = emu.read(data + 16, 28)
    open_token = emu.resolve("advapi32.dll", "OpenProcessToken")
    win_query = emu.resolve("advapi32.dll", "GetTokenInformation")
    assert emu.call(open_token, 0xFFFF_FFFF_FFFF_FFFF, 8, data + 72) == 1
    handle = unpack("<Q", emu.read(data + 72, 8))[0]
    assert emu.call(win_query, handle, 1, data, 44, data + 64) == 1
    assert emu.read(data + 16, 28) == sid
    assert emu.call(emu.resolve("ntdll.dll", "NtClose"), handle) == 0


def test_native_open_section_shares_win32_object() -> None:
    """[TEST] NT 打开 Win32 命名映射，公开句柄可独立关闭。"""
    emu = Emulator()
    data = emu.allocate(512)
    create = emu.resolve("kernel32.dll", "CreateFileMappingW")
    map_view = emu.resolve("kernel32.dll", "MapViewOfFile")
    open_section = emu.resolve("ntdll.dll", "NtOpenSection")
    map_section = emu.resolve("ntdll.dll", "NtMapViewOfSection")
    unmap = emu.resolve("ntdll.dll", "NtUnmapViewOfSection")
    close = emu.resolve("ntdll.dll", "NtClose")
    current_process = 0xFFFF_FFFF_FFFF_FFFF
    win_name = "WinEmuSection\0".encode("utf-16-le")
    name = r"\BaseNamedObjects\WinEmuSection".encode("utf-16-le")
    emu.write(data + 32, win_name)
    emu.write(data + 80, pack("<H6xQ", len(name), data + 160))
    emu.write(data + 96, pack("<I4xQQI4xQQ", 48, 0, data + 80, 0x40, 0, 0))
    emu.write(data + 160, name)
    assert emu.call(open_section, data, 4, data + 96) == 0xC0000034
    handle = emu.call(create, current_process, 0, 4, 0, 4096, data + 32)
    assert handle
    assert emu.call(open_section, data, 4, data + 96) == 0
    other = unpack("<Q", emu.read(data, 8))[0]
    assert other != handle
    write_view = emu.call(map_view, handle, 2, 0, 0, 4096)
    assert emu.call(map_section, other, current_process, data + 8, 0, 0, 0, data + 16, 2, 0, 4) == 0xC0000022
    assert emu.call(map_section, other, current_process, data + 8, 0, 0, 0, data + 16, 2, 0, 2) == 0
    read_view, size = unpack("<QQ", emu.read(data + 8, 16))
    assert size == 4096
    assert write_view and read_view and write_view != read_view
    emu.write(write_view, b"section")
    assert emu.read(read_view, 7) == b"section"
    assert emu.call(close, handle) == emu.call(close, other) == 0
    assert emu.call(unmap, current_process, write_view) == emu.call(unmap, current_process, read_view) == 0
    assert emu.call(open_section, data, 4, data + 96) == 0xC0000034

    # 匿名 section 可用 Win32 建立视图，关闭句柄后仍保留 backing。
    create_section = emu.resolve("ntdll.dll", "NtCreateSection")
    emu.write(data + 24, pack("<Q", 4096))
    assert emu.call(create_section, data, 0xF001F, 0, data + 24, 4, 0x08000000, 0) == 0
    handle = unpack("<Q", emu.read(data, 8))[0]
    address = emu.call(map_view, handle, 4, 0, 0, 0)
    assert address and emu.read(address, 8) == bytes(8)
    assert emu.call(close, handle) == emu.call(unmap, current_process, address) == 0


def test_native_win32_global_atom_reference_counts() -> None:
    """[TEST] 真实 Win32 和 NT atom 入口共享系统表及引用计数。"""
    emu = Emulator()
    data = emu.allocate(128)
    name = "WinEmu Atom".encode("utf-16-le")
    alias = "WINEMU ATOM".encode("utf-16-le")
    emu.write(data, name + bytes(2))
    emu.write(data + 32, alias)
    add = emu.resolve("kernel32.dll", "GlobalAddAtomW")
    find = emu.resolve("ntdll.dll", "NtFindAtom")
    add_ex = emu.resolve("ntdll.dll", "NtAddAtomEx")
    delete = emu.resolve("ntdll.dll", "NtDeleteAtom")
    atom = emu.call(add, data)
    assert 0xC000 <= atom <= 0xFFFF
    assert emu.call(add_ex, data + 32, len(alias), data + 64, 0) == 0
    assert unpack("<H", emu.read(data + 64, 2)) == (atom,)
    assert emu.call(delete, atom) == 0
    assert emu.call(find, data + 32, len(alias), data + 64) == 0
    assert emu.call(delete, atom) == 0
    assert emu.call(find, data + 32, len(alias), data + 64) == 0xC0000034


def test_native_cng_configuration_notification_device() -> None:
    """[TEST] CNG 通知以同一 guest 的事件和设备句柄注册及注销。"""
    emu = Emulator()
    data = emu.allocate(512)
    path = r"\Device\KsecDD".encode("utf-16-le")
    emu.write(data + 32, pack("<H6xQ", len(path), data + 96))
    emu.write(data + 48, pack("<I4xQQI4xQQ", 48, 0, data + 32, 0x40, 0, 0))
    emu.write(data + 96, path)
    open_file = emu.resolve("ntdll.dll", "NtOpenFile")
    control = emu.resolve("ntdll.dll", "NtDeviceIoControlFile")
    close = emu.resolve("ntdll.dll", "NtClose")
    event = emu.call(emu.resolve("kernel32.dll", "CreateEventW"), 0, 0, 0, 0)
    assert emu.call(open_file, data, 0xC0100000, data + 48, data + 8, 3, 0x20) == 0
    device = unpack("<Q", emu.read(data, 8))[0]
    request = data + 160
    descriptors = (0, 2**64 - 1, 0, 2**64 - 1, 2**64 - 1, 2**64 - 1, 0, 2**64 - 1, 2**64 - 1, 0, 2**64 - 1)
    emu.write(request, pack("<II12Q", 0x1A2B3C4D, 0x10500, *descriptors, event))
    assert emu.call(control, device, 0, 0, 0, data + 8, 0x390400, request, 104, data + 272, 8) == 0
    assert emu.read(data + 8, 16) == bytes(16)
    assert emu.call(emu.resolve("kernel32.dll", "WaitForSingleObject"), event, 0) == 0x102
    emu.write(request + 4, pack("<I", 0x10501))
    assert emu.call(control, device, 0, 0, 0, data + 8, 0x390400, request, 104, data + 272, 8) == 0
    assert emu.call(close, device) == emu.call(close, event) == 0
    assert emu.call(control, device, 0, 0, 0, data + 8, 0x390400, request, 104, data + 272, 8) == 0xC0000008


def test_native_tls_and_module_introspection() -> None:
    """[TEST] 已装载的系统映像公开 System32 路径，原版 TLS 读写真实线程槽。"""
    emu = Emulator()
    kernelbase = next(module for module in emu.modules if module.name == "kernelbase.dll")
    data = emu.allocate(512)
    get_path = emu.resolve("kernel32.dll", "GetModuleFileNameW")
    length = emu.call(get_path, kernelbase.base, data, 256)
    assert emu.read(data, length * 2).decode("utf-16-le").lower() == r"c:\windows\system32\kernelbase.dll"
    current_process = 0xFFFF_FFFF_FFFF_FFFF
    query = emu.resolve("ntdll.dll", "NtQueryVirtualMemory")
    read = emu.resolve("ntdll.dll", "NtReadVirtualMemory")
    assert emu.call(query, current_process, kernelbase.base + 128, 6, data, 24, data + 24) == 0
    base, size, flags, written = unpack("<QQI4xQ", emu.read(data, 32))
    assert (base, size, flags, written) == (kernelbase.base, kernelbase.size, 0, 24)
    assert emu.call(read, current_process, base, data, 2, data + 24) == 0
    assert emu.read(data, 2) == b"MZ"
    assert unpack("<Q", emu.read(data + 24, 8)) == (2,)
    assert emu.call(read, current_process, 0, data, 2, data + 24) == 0x8000000D
    assert unpack("<Q", emu.read(data + 24, 8)) == (0,)
    tls_alloc = emu.resolve("kernelbase.dll", "TlsAlloc")
    tls_set = emu.resolve("kernelbase.dll", "TlsSetValue")
    tls_get = emu.resolve("kernelbase.dll", "TlsGetValue")
    first, second = emu.call(tls_alloc), emu.call(tls_alloc)
    assert 0 <= first < second < 64
    assert emu.call(tls_set, first, 0x1234) == 1
    assert emu.call(tls_get, first) == 0x1234
    assert emu.call(tls_get, second) == 0
    tls_free = emu.resolve("kernelbase.dll", "TlsFree")
    assert emu.call(tls_free, first) == 1
    assert emu.call(tls_alloc) == first
    assert emu.call(tls_get, first) == 0


def test_native_rtl_version_matches_win32_system_version() -> None:
    """[TEST] 原版 RtlGetVersion 从 PEB 与共享页读到与 Win32 一致的版本。"""
    emu = Emulator()
    data = emu.allocate(1024)
    native = emu.resolve("ntdll.dll", "RtlGetVersion")
    win32 = emu.resolve("kernel32.dll", "GetVersionExW")
    for address in (data, data + 512):
        emu.write(address, pack("<I", 284))
    assert emu.call(native, data) == 0
    assert emu.call(win32, data + 512) == 1
    assert unpack("<5I", emu.read(data, 20)) == (284, 10, 0, 26100, 2)
    assert emu.read(data, 20) == emu.read(data + 512, 20)
    assert emu.read(data + 282, 1) == emu.read(data + 512 + 282, 1) == b"\x01"


def test_native_threadpool_reads_peb_loader_state() -> None:
    """[TEST] 按 x64 布局检查加载器数据，观察真实 ntdll 读取关闭标志。"""
    emu = Emulator()
    scratch = emu.allocate(64)
    query = emu.resolve("ntdll.dll", "NtQueryInformationProcess")
    assert emu.call(query, 0xFFFF_FFFF_FFFF_FFFF, 0, scratch, 48, 0) == 0
    peb = unpack("<Q", emu.read(scratch + 8, 8))[0]
    loader = unpack("<Q", emu.read(peb + 0x18, 8))[0]
    assert unpack("<IB", emu.read(loader, 5)) == (0x58, 1)
    for offset in (0x10, 0x20, 0x30):
        head = loader + offset
        current, tail = unpack("<QQ", emu.read(head, 16))
        previous = head
        for _ in emu.modules:
            assert current != head
            following, back = unpack("<QQ", emu.read(current, 16))
            assert back == previous
            previous, current = current, following
        assert current == head and previous == tail

    # 在当前样本的线程池读取关闭标志时暂停，直接检查其 guest 访存。
    shutdown = loader + 0x48
    assert emu.read(shutdown, 1) == b"\0"
    watch = emu.watchpoint(shutdown, 1)
    allocate_wait = emu.resolve("ntdll.dll", "TpAllocWait")
    callback = emu.resolve("ntdll.dll", "RtlDllShutdownInProgress")
    session = emu.debug_call(allocate_wait, scratch, callback, 0, 0)
    stop = session.resume()
    assert stop.reason == "watchpoint" and stop.access is not None
    assert (stop.access.kind, stop.access.address, stop.access.size) == ("read", shutdown, 1)
    session.cancel()
    assert emu.remove_watchpoint(watch)


def test_native_query_finds_empty_activation_context_stack() -> None:
    """[TEST] 原版 ntdll 从初始 TEB 查询活动上下文，返回空上下文。"""
    emu = Emulator()
    scratch = emu.allocate(32)
    query = emu.resolve("ntdll.dll", "RtlQueryInformationActivationContext")
    emu.write(scratch, bytes([0xFF]) * 16)
    assert emu.call(query, 1, 0, 0, 1, scratch, 16, scratch + 16) == 0
    # ACTIVATION_CONTEXT_BASIC_INFORMATION 只写句柄与 Flags，尾部是 ABI 对齐空间。
    assert unpack("<QI4x", emu.read(scratch, 16)) == (0, 0)
    assert unpack("<Q", emu.read(scratch + 16, 8)) == (16,)


def test_native_processor_groups_match_shared_data() -> None:
    """[TEST] 用真实 ntdll 比对处理器组、NUMA 节点与共享页的拓扑。"""
    emu = Emulator()
    data = emu.allocate(128)
    emu.write(data, pack("<I", 4))
    query = emu.resolve("ntdll.dll", "NtQuerySystemInformationEx")
    assert emu.call(query, 107, data, 4, 0, 0, data + 4) == 0xC0000004
    size = unpack("<I", emu.read(data + 4, 4))[0]
    assert size == 80
    assert emu.call(query, 107, data, 4, data + 16, size, data + 4) == 0
    group = emu.read(data + 16, size)
    assert unpack("<IIHH", group[:12]) == (4, size, 1, 1)
    assert group[32:34] == b"\1\1"
    assert unpack("<Q", group[72:80]) == (1,)
    assert unpack("<IB", emu.read(0x7FFE03C0, 5)) == (1, 1)

    # NUMA 扩展请求与普通请求返回同一节点，包含活动组的有效掩码。
    numa = pack("<III18xHQH6x", 1, 48, 0, 1, 1, 0)
    for relationship in (1, 6):
        emu.write(data, pack("<I", relationship))
        assert emu.call(query, 107, data, 4, 0, 0, data + 4) == 0xC0000004
        assert emu.read(data + 4, 4) == pack("<I", len(numa))
        assert emu.call(query, 107, data, 4, data + 16, len(numa), data + 4) == 0
        assert emu.read(data + 16, len(numa)) == numa
    query_map = emu.resolve("ntdll.dll", "NtQuerySystemInformation")
    assert emu.call(query_map, 55, 0, 0, data + 4) == 0xC0000004
    assert emu.read(data + 4, 4) == pack("<I", 4)
    emu.write(data + 16, b"\xa5" * 16)
    assert emu.call(query_map, 55, data + 16, 16, data + 4) == 0
    assert emu.read(data + 4, 4) == pack("<I", 4)
    assert emu.read(data + 16, 16) == pack("<I", 0) + b"\xa5" * 12
    assert emu.call(query_map, 55, data + 16, 24, data + 4) == 0
    assert emu.read(data + 4, 4) == pack("<I", 24)
    assert emu.read(data + 16, 24) == pack("<I4xQH6x", 0, 1, 0)


def test_syscall_interceptor_replaces_and_falls_back() -> None:
    """[TEST] 原版 NT thunk 按条件接管或回落，删除后恢复原版行为。"""
    emu = Emulator()
    address = emu.resolve("ntdll.dll", "NtQueryPerformanceCounter")
    data = emu.allocate(16)
    observed: list[int] = []

    @Interceptor.syscall("NtQueryPerformanceCounter")
    def counter(ctx: SyscallContext, output: int, frequency: int) -> bool:
        assert ctx.name == "NtQueryPerformanceCounter"
        assert ctx.reg("r10") == output
        observed.append(frequency)
        if not frequency:
            return False
        ctx.write(output, pack("<Q", 1234))
        ctx.write(frequency, pack("<Q", 5678))
        ctx.set_retval(0)
        return True

    (handle,) = emu.interceptor.register([counter])
    emu.take_events()
    assert emu.call(address, data, data + 8) == 0
    assert unpack("<QQ", emu.read(data, 16)) == (1234, 5678)
    assert emu.call(address, data, 0) == 0
    events, _ = emu.take_events()
    assert [(event.kind, event.value) for event in events if event.name == "NtQueryPerformanceCounter"] == [
        ("syscall_intercepted", 0), ("syscall", 0),
    ]
    assert observed == [data + 8, 0]
    assert emu.interceptor.remove(handle)
    assert not emu.interceptor.remove(counter)
    assert emu.call(address, data, data + 8) == 0
    assert unpack("<Q", emu.read(data + 8, 8)) == (10_000_000,)
    assert observed == [data + 8, 0]


def test_raw_syscall_interceptor_handles_unknown_number_in_debugger() -> None:
    """[TEST] 未内置的编号可接管，栈参数与原版寄存器 ABI 一致。"""
    emu = Emulator()
    number = 0x7FFFFFFE
    code = emu.allocate(4096)
    # mov r10, rcx; xor ecx, ecx; mov eax, number; syscall; ret
    emu.write(code, bytes.fromhex("4c8bd131c9b8") + pack("<I", number) + bytes.fromhex("0f05c3"))
    emu.protect(code, 4096, Protection.READ_EXECUTE)

    @Interceptor.raw_syscall(number, 6)
    def prepare(ctx: SyscallContext, a: int, b: int, c: int, d: int, e: int, f: int) -> bool:
        assert (a, b, c, d, e, f) == (1, 2, 3, 4, 5, 6)
        ctx.set_arg(0, 10)
        ctx.set_arg(5, 60)
        return False

    @Interceptor.raw_syscall(number, 6)
    def raw(ctx: SyscallContext, a: int, b: int, c: int, d: int, e: int, f: int) -> bool:
        assert ctx.number == number and ctx.reg("rcx") == 0
        assert ctx.snapshot().registers["rip"] == code + 10
        assert (a, b, c, d, e, f) == (10, 2, 3, 4, 5, 60)
        ctx.set_retval(0x123456789ABCDEF0)
        return True

    @Interceptor.raw_syscall(number, 0)
    def unreachable(_ctx: SyscallContext) -> bool:
        pytest.fail("首个接管之后不应运行剩余回调")

    emu.interceptor.register([prepare, raw, unreachable])
    assert emu.debug_call(code, 1, 2, 3, 4, 5, 6).resume().result == 0x123456789ABCDEF0
    emu.interceptor.clear(number)
    with pytest.raises(WinEmuError, match="0x7ffffffe"):
        emu.call(code)


def test_syscall_interceptor_resolves_win32u_before_mapping() -> None:
    """[TEST] 按当前 System32 的 win32u 名称提前注册，保留实际映像装载流程。"""
    emu = Emulator()
    window = emu.system32 / "win32u.dll"
    if not window.is_file():
        pytest.skip("需要完整 System32 的原版 win32u.dll")
    assert all(module.name != "win32u.dll" for module in emu.modules)

    @Interceptor.syscall("NtUserGetThreadDesktop", library="win32u.dll")
    def desktop(ctx: SyscallContext, tid: int) -> bool:
        assert ctx.reg("r10") == tid
        ctx.set_retval(0x1234)
        return True

    emu.interceptor.register([desktop])
    library = emu.dlopen(window)
    assert emu.call(emu.resolve(library, "NtUserGetThreadDesktop"), 4243) == 0x1234


def test_syscall_interceptor_requires_replacement_value() -> None:
    """[TEST] 回调声明与接管结果在边界校验，异常保留 syscall 现场。"""
    emu = Emulator()

    with pytest.raises(TypeError, match="2 个 syscall 参数"):
        Interceptor.raw_syscall(10, 2)(lambda _ctx, _param: False)

    @Interceptor.syscall("NtQueryPerformanceCounter")
    def no_value(_ctx: SyscallContext, _output: int, _frequency: int) -> bool:
        return True

    emu.interceptor.register([no_value])
    address = emu.resolve("ntdll.dll", "NtQueryPerformanceCounter")
    with pytest.raises(ValueError, match="set_retval") as failure:
        emu.call(address, 0, 0)
    snapshot = GuestSnapshot.from_error(failure.value)
    assert snapshot and emu.read(snapshot.registers["rip"], 2) == b"\x0f\x05"


def test_native_completion_ports_and_wait_packet_lifetime() -> None:
    """[TEST] 从真实 ntdll 创建完成对象，并验证完成队列和句柄回收。"""
    emu = Emulator()
    scratch = emu.allocate(96)
    create_packet = emu.resolve("ntdll.dll", "NtCreateWaitCompletionPacket")
    create_port = emu.resolve("ntdll.dll", "NtCreateIoCompletion")
    post = emu.resolve("ntdll.dll", "NtSetIoCompletion")
    take = emu.resolve("ntdll.dll", "NtRemoveIoCompletion")
    close = emu.resolve("ntdll.dll", "NtClose")
    assert emu.call(create_packet, scratch, 1, 0) == 0
    assert emu.call(create_port, scratch + 8, 0x1F0003, 0, 4) == 0
    packet, port = unpack("<QQ", emu.read(scratch, 16))
    assert packet and port and packet != port
    assert emu.call(post, packet, 1, 2, 3, 4) == 0xC0000008

    # 队列按入队顺序发布键、上下文和完整的 IO_STATUS_BLOCK。
    assert emu.call(post, port, 11, 12, 0, 13) == 0
    assert emu.call(post, port, 21, 22, 0xC0000001, 23) == 0
    for expected in ((11, 12, 0, 13), (21, 22, 0xC0000001, 23)):
        assert emu.call(take, port, scratch + 16, scratch + 24, scratch + 32, scratch + 48) == 0
        assert unpack("<QQI4xQ", emu.read(scratch + 16, 32)) == expected
    assert emu.call(take, port, scratch + 16, scratch + 24, scratch + 32, scratch + 48) == 0x102
    assert emu.call(close, port) == 0
    assert emu.call(close, packet) == 0
    assert emu.call(close, packet) == 0xC0000008


def test_native_timer2_publishes_wait_completion() -> None:
    """[TEST] 原生 Timer2 可等待，完成包经过通知、取消和重用。"""
    emu = Emulator()
    data = emu.allocate(128)
    create = emu.resolve("ntdll.dll", "NtCreateTimer2")
    arm = emu.resolve("ntdll.dll", "NtSetTimer2")
    cancel = emu.resolve("ntdll.dll", "NtCancelTimer2")
    port_create = emu.resolve("ntdll.dll", "NtCreateIoCompletion")
    packet_create = emu.resolve("ntdll.dll", "NtCreateWaitCompletionPacket")
    associate = emu.resolve("ntdll.dll", "NtAssociateWaitCompletionPacket")
    cancel_packet = emu.resolve("ntdll.dll", "NtCancelWaitCompletionPacket")
    remove = emu.resolve("ntdll.dll", "NtRemoveIoCompletion")
    wait = emu.resolve("kernel32.dll", "WaitForSingleObject")
    sleep = emu.resolve("kernel32.dll", "Sleep")
    close = emu.resolve("ntdll.dll", "NtClose")
    assert emu.call(create, data, 0, 0, 8, 0x100002) == 0
    assert emu.call(port_create, data + 8, 0x1F0003, 0, 1) == 0
    assert emu.call(packet_create, data + 16, 1, 0) == 0
    timer, port, packet = unpack("<QQQ", emu.read(data, 24))
    due, period = data + 24, data + 32
    emu.write(due, pack("<qq", -100_000, 100_000))
    assert emu.call(wait, timer, 0) == 258
    assert emu.call(arm, timer, due, period, 0) == 0
    assert emu.call(wait, timer, 30) == 0
    assert emu.call(wait, timer, 0) == 258

    key, context, result, poll, already = (data + 40, data + 48, data + 56, data + 72, data + 80)
    assert emu.call(associate, packet, port, timer, 13, 14, 0, 15, already) == 0
    assert emu.read(already, 1) == b"\0"
    assert emu.call(remove, port, key, context, result, poll) == 0x102
    emu.call(sleep, 10)
    assert emu.call(cancel_packet, packet, 0) == 0x103
    assert emu.call(remove, port, key, context, result, poll) == 0
    assert unpack("<QQI4xQ", emu.read(key, 32)) == (13, 14, 0, 15)

    # 完成端口的阻塞等待也能让时钟直接前进到关联定时器的下一次到期。
    timeout = data + 88
    emu.write(timeout, pack("<q", -300_000))
    assert emu.call(associate, packet, port, timer, 21, 22, 0, 23, already) == 0
    observed_timeouts: list[int] = []

    @Interceptor.syscall("NtRemoveIoCompletion")
    def observe(
        ctx: SyscallContext, _port: int, _key: int, _context: int, _status: int, deadline: int,
    ) -> bool:
        observed_timeouts.append(unpack("<q", ctx.read(deadline, 8))[0])
        return False

    emu.interceptor.register([observe])
    assert emu.call(remove, port, key, context, result, timeout) == 0
    assert observed_timeouts == [-300_000]
    assert emu.interceptor.remove(observe)
    assert unpack("<QQI4xQ", emu.read(key, 32)) == (21, 22, 0, 23)

    # 取消待处理的绑定及周期定时器后，等待不会向端口投递。
    assert emu.call(associate, packet, port, timer, 1, 2, 0, 3, already) == 0
    assert emu.call(cancel_packet, packet, 1) == 0
    assert emu.call(cancel, timer, 0) == 0
    assert emu.call(cancel_packet, packet, 1) == 0xC0000120
    assert emu.call(wait, timer, 20) == 258
    assert emu.call(remove, port, key, context, result, poll) == 0x102
    assert emu.call(remove, port, key, context, result, timeout) == 0x102
    assert all(emu.call(close, handle) == 0 for handle in (timer, packet, port))


def test_native_wait_completion_observes_event_state() -> None:
    """[TEST] 置位事件会向关联端口投递，手动复位事件可立即再次关联。"""
    emu = Emulator()
    data = emu.allocate(96)
    create = emu.resolve("kernel32.dll", "CreateEventW")
    signal = emu.resolve("ntdll.dll", "NtSetEvent")
    reset = emu.resolve("ntdll.dll", "NtResetEvent")
    port_create = emu.resolve("ntdll.dll", "NtCreateIoCompletion")
    packet_create = emu.resolve("ntdll.dll", "NtCreateWaitCompletionPacket")
    associate = emu.resolve("ntdll.dll", "NtAssociateWaitCompletionPacket")
    remove = emu.resolve("ntdll.dll", "NtRemoveIoCompletion")
    event = emu.call(create, 0, 1, 0, 0)
    assert emu.call(port_create, data, 0x1F0003, 0, 1) == 0
    assert emu.call(packet_create, data + 8, 1, 0) == 0
    port, packet = unpack("<QQ", emu.read(data, 16))
    assert emu.call(associate, packet, port, event, 7, 8, 0, 9, data + 64) == 0
    assert emu.read(data + 64, 1) == b"\0"
    assert emu.call(signal, event, 0) == 0
    assert emu.call(remove, port, data + 16, data + 24, data + 32, data + 48) == 0
    assert unpack("<QQI4xQ", emu.read(data + 16, 32)) == (7, 8, 0, 9)
    assert emu.call(associate, packet, port, event, 7, 8, 0, 9, data + 64) == 0
    assert emu.read(data + 64, 1) == b"\1"
    assert emu.call(reset, event, data + 68) == 0
    assert unpack("<I", emu.read(data + 68, 4)) == (1,)


def test_native_etw_registers_notification_event_and_provider() -> None:
    """[TEST] 原生 ETW 通知事件和 provider 句柄使用 guest 对象生命周期。"""
    emu = Emulator()
    data = emu.allocate(512)
    trace = emu.resolve("ntdll.dll", "NtTraceControl")
    create = emu.resolve("kernel32.dll", "CreateEventW")
    close = emu.resolve("ntdll.dll", "NtClose")
    event = emu.call(create, 0, 0, 0, 0)
    size = data + 8
    emu.write(data, pack("<I", event))
    assert emu.call(trace, 0x1B, data, 4, 0, 0, size) == 0
    assert emu.call(trace, 0x1B, data, 4, 0, 0, size) == 0xC0000001

    registration = data + 16
    guid = bytes(range(16))
    emu.write(registration, guid + pack("<IHH", 3, 1, 0))
    assert emu.call(trace, 0x0F, registration, 160, registration, 160, size) == 0
    handle = unpack("<Q", emu.read(registration + 24, 8))[0]
    assert handle and emu.read(registration, 16) == guid
    assert unpack("<I", emu.read(size, 4)) == (160,)
    assert emu.call(trace, 0x10, 0, 0, registration, 160, size) == 0x8000001A
    assert emu.call(close, handle) == 0
    assert emu.call(close, handle) == 0xC0000008


def test_native_worker_factory_launches_guest_threads(native_integration: tuple[Emulator, Path]) -> None:
    """[TEST] 原生 worker factory 关联端口并通过调度器执行真实 guest 入口。"""
    emu, path = native_integration
    dll = emu.load(path)
    entry = emu.resolve(dll, "DebugLeaf")
    scratch = emu.allocate(256)
    create_port = emu.resolve("ntdll.dll", "NtCreateIoCompletion")
    create = emu.resolve("ntdll.dll", "NtCreateWorkerFactory")
    query = emu.resolve("ntdll.dll", "NtQueryInformationWorkerFactory")
    configure = emu.resolve("ntdll.dll", "NtSetInformationWorkerFactory")
    close = emu.resolve("ntdll.dll", "NtClose")
    yield_thread = emu.resolve("ntdll.dll", "NtYieldExecution")
    post = emu.resolve("ntdll.dll", "NtSetIoCompletion")
    take_work = emu.resolve("ntdll.dll", "NtWaitForWorkViaWorkerFactory")
    release_worker = emu.resolve("ntdll.dll", "NtReleaseWorkerFactoryWorker")
    current_process = 0xFFFF_FFFF_FFFF_FFFF
    assert emu.call(create_port, scratch, 0x1F0003, 0, 1) == 0
    port = unpack("<Q", emu.read(scratch, 8))[0]
    worker = (current_process, entry, scratch + 16, 2, 0x100000, 0x1000)
    assert emu.call(create, scratch + 8, 0xF00FF, 0, 0, *worker) == 0xC0000008
    assert emu.call(create, scratch + 8, 0xF00FF, 0, port, *worker) == 0
    handle = unpack("<Q", emu.read(scratch + 8, 8))[0]
    assert handle and handle != port
    # 批量等待从工厂持有的同一个端口按 FIFO 取包，公开句柄可提前关闭。
    assert emu.call(post, port, 1, 2, 0, 9) == 0
    assert emu.call(post, port, 3, 4, 0xC000000D, 0) == 0
    assert emu.call(close, port) == 0
    assert emu.call(take_work, handle, scratch + 64, 2, scratch + 48, 0) == 0
    assert unpack("<I", emu.read(scratch + 48, 4)) == (2,)
    assert unpack("<QQI4xQQQI4xQ", emu.read(scratch + 64, 64)) == (1, 2, 0, 9, 3, 4, 0xC000000D, 0)
    info = scratch + 64
    assert emu.call(query, handle, 7, info, 120, scratch + 192) == 0
    assert unpack("<I", emu.read(scratch + 192, 4)) == (120,)
    assert unpack("<7I", emu.read(info + 32, 28)) == (0, 0, 2, 0, 0, 0, 0)
    assert unpack("<QQ", emu.read(info + 72, 16)) == (entry, scratch + 16)
    assert unpack("<QQ", emu.read(info + 96, 16)) == (0x100000, 0x1000)

    # 提高最低线程数只会排入 guest 线程，真正的代码由调度器执行。
    emu.write(scratch + 24, pack("<I", 3))
    assert emu.call(configure, handle, 4, scratch + 24, 4) == 0xC000000D
    emu.write(scratch + 24, pack("<I", 1))
    assert emu.call(configure, handle, 4, scratch + 24, 4) == 0
    assert emu.call(yield_thread) == 0
    assert unpack("<Q", emu.read(scratch + 16, 8)) == (1,)
    assert emu.call(query, handle, 7, info, 120, 0) == 0
    assert unpack("<7I", emu.read(info + 32, 28)) == (0, 1, 2, 0, 0, 0, 0)

    # 唤醒包通过工厂保留的端口传递，取包后扣减挂起计数。
    assert emu.call(release_worker, handle) == 0
    assert emu.call(query, handle, 7, info, 120, 0) == 0
    assert unpack("<I", emu.read(info + 56, 4)) == (1,)
    assert emu.call(take_work, handle, info, 1, scratch + 48, 0) == 0
    assert unpack("<I", emu.read(scratch + 48, 4)) == (1,)
    assert emu.read(info, 32) == bytes(32)
    assert emu.call(query, handle, 7, info, 120, 0) == 0
    assert unpack("<I", emu.read(info + 56, 4)) == (0,)
    assert emu.call(close, handle) == 0
    assert emu.call(query, handle, 7, info, 120, 0) == 0xC0000008


def test_native_threadpool_submits_and_runs_work() -> None:
    """[TEST] 由原版 ntdll 入队、启动 guest worker、等待回调并释放工作项。"""
    emu = Emulator()
    emu.start_session()
    data = emu.allocate(32)
    callback = emu.allocate(4096)
    # 回调从 RDX 取上下文，递增执行计数并把 TEB.ClientId.UniqueThread 写回。
    emu.write(callback, bytes.fromhex("ff 02 65 48 8b 04 25 48 00 00 00 48 89 42 08 c3"))
    emu.protect(callback, 4096, Protection.READ_EXECUTE)
    allocate = emu.resolve("ntdll.dll", "TpAllocWork")
    post = emu.resolve("ntdll.dll", "TpPostWork")
    wait = emu.resolve("ntdll.dll", "TpWaitForWork")
    release = emu.resolve("ntdll.dll", "TpReleaseWork")
    main_thread = emu.call(emu.resolve("kernel32.dll", "GetCurrentThreadId"))

    assert emu.call(allocate, data, callback, data + 8, 0) == 0
    (work,) = unpack("<Q", emu.read(data, 8))
    emu.take_events()
    for batch, expected in ((1, 1), (2, 3)):
        for _ in range(batch):
            emu.call(post, work)
        emu.call(wait, work, 0)
        count, thread = unpack("<I4xQ", emu.read(data + 8, 16))
        assert count == expected and thread not in (0, main_thread)
    emu.call(release, work)
    events, dropped = emu.take_events()
    assert dropped == 0
    observed = {event.name for event in events if event.kind == "syscall" and event.value == 0}
    assert {"NtReleaseWorkerFactoryWorker", "NtWorkerFactoryWorkerReady", "NtWaitForWorkViaWorkerFactory"} <= observed


def test_native_create_event_shares_win32_event_handles() -> None:
    """[TEST] 执行真实 ntdll，检查事件句柄及两种复位方式。"""
    emu = Emulator()
    output = emu.allocate(8)
    nt_create = emu.resolve("ntdll.dll", "NtCreateEvent")
    nt_close = emu.resolve("ntdll.dll", "NtClose")
    create = emu.resolve("kernel32.dll", "CreateEventW")
    signal = emu.resolve("kernel32.dll", "SetEvent")
    reset = emu.resolve("kernel32.dll", "ResetEvent")
    wait = emu.resolve("kernel32.dll", "WaitForSingleObject")
    close = emu.resolve("kernel32.dll", "CloseHandle")
    emu.take_events()

    # 初始有信号的自动复位事件只满足一次等待。
    assert emu.call(nt_create, output, 0x1F0003, 0, 1, 1) == 0
    auto = unpack("<Q", emu.read(output, 8))[0]
    assert emu.call(wait, auto, 0) == 0
    assert emu.call(wait, auto, 0) == 258
    assert emu.call(signal, auto) == 1
    assert emu.call(wait, auto, 0) == 0
    assert emu.call(close, auto) == 1
    assert emu.call(nt_close, auto) == 0xC0000008

    # BOOLEAN 参数只取低位字节，手动复位事件的信号保留到 ResetEvent。
    assert emu.call(nt_create, output, 0x1F0003, 0, 0, 0x100) == 0
    manual = unpack("<Q", emu.read(output, 8))[0]
    assert emu.call(wait, manual, 0) == 258
    assert emu.call(signal, manual) == 1
    assert emu.call(wait, manual, 0) == 0
    assert emu.call(wait, manual, 0) == 0
    assert emu.call(reset, manual) == 1
    assert emu.call(wait, manual, 0) == 258
    assert emu.call(nt_close, manual) == 0
    assert emu.call(close, manual) == 0

    # 原生句柄保留请求的访问权，也可以通过 NtClose 关闭 Win32 创建的事件。
    assert emu.call(nt_create, output, 0x100000, 0, 1, 0) == 0
    wait_only = unpack("<Q", emu.read(output, 8))[0]
    assert emu.call(signal, wait_only) == 0
    assert emu.call(wait, wait_only, 0) == 258
    assert emu.call(nt_close, wait_only) == 0
    win32_event = emu.call(create, 0, 0, 0, 0)
    assert win32_event and emu.call(nt_close, win32_event) == 0
    assert emu.call(close, win32_event) == 0

    # 无效参数返回 NTSTATUS，保留输出缓冲区的原值。
    sentinel = emu.read(output, 8)
    assert emu.call(nt_create, output, 0x1F0003, 0, 2, 0) == 0xC000000D
    assert emu.call(nt_create, output, 0x1F0003, output, 0, 0) == 0xC00000BB
    assert emu.call(nt_create, output, 0x02000000, 0, 0, 0) == 0xC00000BB
    assert emu.call(nt_create, 0, 0x1F0003, 0, 0, 0) == 0xC0000005
    assert emu.read(output, 8) == sentinel
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [event.value for event in events if event.name == "NtCreateEvent"] == [
        0, 0, 0, 0xC000000D, 0xC00000BB, 0xC00000BB, 0xC0000005,
    ]


def test_native_wait_by_thread_id_returns_the_wakeup_status(
    native_integration: tuple[Emulator, Path],
) -> None:
    """[TEST] 执行真实 ntdll thunk，检查线程唤醒、挂起之前的信号和超时。"""
    emu, _ = native_integration
    emu.take_events()
    alert = emu.resolve("ntdll.dll", "NtAlertThreadByThreadId")
    alert_ex = emu.resolve("ntdll.dll", "NtAlertThreadByThreadIdEx")
    wait = emu.resolve("ntdll.dll", "NtWaitForAlertByThreadId")
    thread = emu.call(emu.resolve("kernel32.dll", "GetCurrentThreadId"))
    create = emu.resolve("kernel32.dll", "CreateThread")
    assert emu.call(create, 0, 0, alert, thread, 0, 0)
    assert emu.call(wait, 0, 0) == 0x101
    deadline = emu.allocate(8)
    emu.write(deadline, pack("<q", -20_000))
    assert emu.call(alert_ex, thread, 0) == 0
    assert emu.call(wait, 0, deadline) == 0x101
    assert emu.call(wait, 0, deadline) == 0x102
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [event.value for event in events if event.name == "NtWaitForAlertByThreadId"] == [
        0x101, 0x101, 0x102,
    ]


def test_guest_debug_control_and_unwind(native_integration: tuple[Emulator, Path]) -> None:
    """[TEST] 断点、单步、watchpoint 与访问异常使用同一个调试现场。"""
    emu, path = native_integration
    dll = emu.load(path)
    entry, leaf = (emu.resolve(dll, symbol) for symbol in ("DebugEntry", "DebugLeaf"))
    address = emu.allocate(4096)
    callback_frames: list[str | None] = []

    def at_leaf(context: CallContext) -> None:
        """记录断点回调观察到的真实 Windows x64 调用帧。"""
        callback_frames.extend(frame.symbol for frame in context.snapshot().frames)

    emu.breakpoint(leaf, at_leaf)
    watch = emu.watchpoint(address, 8)
    session = emu.debug_call(entry, address)
    assert session.stop.reason == "entry"
    assert session.stop.snapshot is not None and session.stop.snapshot.registers["rip"] == entry
    session.request_pause()
    assert session.resume().reason == "pause"
    stepped = session.step()
    assert stepped.reason == "step"
    assert stepped.snapshot is not None and stepped.snapshot.registers["rip"] > entry
    assert session.resume().reason == "breakpoint"
    assert callback_frames == ["DebugLeaf", "DebugEntry"]
    assert emu.remove_breakpoint(leaf)
    assert not emu.remove_breakpoint(leaf)
    read = session.resume()
    assert read.reason == "watchpoint" and read.access is not None
    assert (read.access.kind, read.access.address, read.access.pc, read.access.size) == (
        "read", address, leaf, 8,
    )
    write = session.resume()
    assert write.reason == "watchpoint" and write.access is not None
    assert (write.access.kind, write.access.address, write.access.size) == ("write", address, 8)
    assert emu.read(address, 8) == pack("<Q", 1)
    assert emu.remove_watchpoint(watch)
    assert not emu.remove_watchpoint(watch)
    assert session.resume().result == 7
    # 旧脚本使用的入口也能恢复同一类调用。
    assert emu.debug_call(entry, address).continue_().result == 8

    with pytest.raises(WinEmuError, match="READ_UNMAPPED") as caught:
        emu.call(entry, 0)
    snapshot = GuestSnapshot.from_error(caught.value)
    assert snapshot is not None and snapshot.access is not None
    assert snapshot.access.address == 0 and snapshot.access.kind == "read"
    assert snapshot.registers["rip"] == leaf and snapshot.thread == 4243
    assert [frame.symbol for frame in snapshot.frames] == ["DebugLeaf", "DebugEntry"]
    assert snapshot.unwind_end == "guest_entry"


def test_init_once_parks_worker_and_retries_failed_owner(pe_images: Path) -> None:
    """[TEST] 通过真实 x64 EXE 验证同步等待、失败重试与完成值共享。"""
    emu = Emulator()
    module = emu.load(pe_images / "init_once.exe")
    assert emu.run(module) == 0


def test_explicit_pe_base_relocates_without_extra_module(pe_images: Path) -> None:
    """[TEST] 显式基址触发 DIR64 重定位，加载前验证对齐。"""
    emu = Emulator()
    system_modules = {image.name for image in emu.modules}
    with pytest.raises(ValueError, match="64 KiB"):
        emu.load(pe_images / "leaf.dll", base=0x230000001)
    assert {image.name for image in emu.modules} == system_modules
    leaf = emu.load(pe_images / "leaf.dll", base=0x230000000)
    assert leaf.base == 0x230000000
    assert {image.name for image in emu.modules} - system_modules == {"leaf.dll"}
    assert emu.call(emu.resolve(leaf, 7), 9) == 16


def test_ntdll_pc_to_file_header_uses_relocated_guest_image(pe_images: Path) -> None:
    """原生 CRT 通过 ntdll 查找 x64 异常元数据所在的实际映像基址。"""
    emu = Emulator()
    module = emu.load(pe_images / "leaf.dll", base=0x230000000)
    address = emu.resolve("ntdll.dll", "RtlPcToFileHeader")
    output = emu.allocate(8)
    assert emu.call(address, emu.resolve(module, 7), output) == module.base
    assert emu.read(output, 8) == pack("<Q", module.base)
    assert emu.call(address, 0x94638, output) == 0
    assert emu.read(output, 8) == bytes(8)


def test_shared_user_data_is_ready_before_loading_a_pe() -> None:
    """[TEST] 普通堆 guest 启动时即可读取共享页，时间随调度更新而页对 guest 只读。"""
    emu = Emulator()
    system_time = 0x7FFE0014
    code = emu.allocate(4096)
    # 从 RCX 读取 64 位值，以及尝试将 RDX 写入 RCX 指向的内存。
    emu.write(code, b"\x48\x8b\x01\xc3\x48\x89\x11\xc3")
    emu.protect(code, 4096, Protection.READ_EXECUTE)

    output = emu.allocate(8)
    emu.call(emu.resolve("kernel32.dll", "GetSystemTimeAsFileTime"), output)
    initial = emu.call(code, system_time)
    assert initial == unpack("<Q", emu.read(output, 8))[0]
    assert len(emu.read(0x7FFE0382, 1)) == 1

    emu.call(emu.resolve("kernel32.dll", "Sleep"), 25)
    now = emu.call(code, system_time)
    assert now - initial == 250_000
    assert emu.read(system_time + 4, 4) == emu.read(system_time + 8, 4)
    with pytest.raises(WinEmuError, match="WRITE_PROT"):
        emu.call(code + 4, system_time, 0)


@pytest.mark.parametrize(
    ("fixture", "resolver"),
    [
        ("delay_import.dll", "ResolveDelayLoadedAPI"),
        ("delay_guest_helper.dll", "GetProcAddress"),
    ],
)
def test_pe_delay_imports_bind_after_initialization(
    pe_images: Path, fixture: str, resolver: str,
) -> None:
    """[TEST] 使用 LLD 的真实跳板，在重定位后验证按需装载和 IAT 缓存。"""
    emu = Emulator(dll_dirs=[pe_images])
    system_modules = {image.name for image in emu.modules}
    dll = emu.load(pe_images / fixture, base=0x230000000)
    assert emu.call(emu.resolve(dll, "Ready")) == 7
    assert {image.name for image in emu.modules} - system_modules == {fixture}
    emu.take_events()

    named = emu.resolve(dll, "CallLazy")
    assert emu.call(named, 9) == 10
    assert emu.call(named, 16) == 17
    assert {image.name for image in emu.modules} - system_modules == {fixture, "delay_target.dll"}
    forward = emu.resolve(dll, "CallForward")
    assert emu.call(forward) == emu.call(forward) == 9
    ordinal = emu.resolve(dll, "CallOrdinal")
    assert emu.call(ordinal, 11) == 18
    assert emu.call(ordinal, 12) == 19

    events, dropped = emu.take_events()
    assert dropped == 0
    assert [event.name for event in events if event.kind == "dll_attached"] == [
        "delay_target.dll", "dynamic.dll", "leaf.dll",
    ]
    assert sum(
        event.kind == "api" and event.name == f"kernel32.dll!{resolver}" for event in events
    ) == 3


@pytest.mark.parametrize("wrong_target", [False, True], ids=["missing-dll", "missing-symbol"])
def test_pe_delay_imports_report_requested_symbol(
    pe_images: Path, tmp_path: Path, wrong_target: bool,
) -> None:
    """[TEST] 仅首次调用缺失的延迟目标才报错，失败前不发布目标映像。"""
    path = tmp_path / "delay_import.dll"
    path.write_bytes((pe_images / path.name).read_bytes())
    if wrong_target:
        (tmp_path / "delay_target.dll").write_bytes((pe_images / "dynamic.dll").read_bytes())
    emu = Emulator()
    system_modules = {image.name for image in emu.modules}
    dll = emu.load(path)
    assert emu.call(emu.resolve(dll, "Ready")) == 7
    with pytest.raises(WinEmuError, match=r"delay_import\.dll 延迟导入 delay_target\.dll!LazyValue"):
        emu.call(emu.resolve(dll, "CallLazy"), 9)
    assert {image.name for image in emu.modules} - system_modules == {"delay_import.dll"}


def test_fast_fail_exits_guest_with_original_reason() -> None:
    """[TEST] 处理 MSVC INT 29h 并记录失败原因及实际退出码。"""
    emu = Emulator()
    feature = emu.resolve("kernel32.dll", "IsProcessorFeaturePresent")
    assert emu.call(feature, 23) == 1
    address = emu.allocate(16)
    emu.write(address, b"\xb9\x07\x00\x00\x00\xcd\x29\xc3")  # mov ecx, 7; int 29h; ret
    emu.protect(address, 4096, Protection.READ_EXECUTE)
    with pytest.raises(ProcessExited):
        emu.call(address)
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [(event.kind, event.value) for event in events[-2:]] == [
        ("fast_fail", 7), ("process_exited", 0xC0000409),
    ]


def test_native_pointer_codec_round_trip() -> None:
    """[TEST] 启动时映射的 ntdll 在同一个 guest 中完成指针编解码。"""
    emu = Emulator()
    ntdll = next(module for module in emu.modules if module.name == "ntdll.dll")
    assert ntdll.path is not None
    emu.enable_native_pointer_codec(ntdll.path)
    encode = emu.resolve("kernel32.dll", "EncodePointer")
    decode = emu.resolve("kernelbase.dll", "DecodePointer")
    pointer = emu.allocate(16)
    encoded = emu.call(encode, pointer)
    assert emu.call(encode, pointer) == encoded
    assert emu.call(decode, encoded) == pointer
    assert emu.call(decode, emu.call(encode, 0)) == 0


def test_nested_guest_call_from_dll_attach_breakpoint(pe_images: Path) -> None:
    """[TEST] 嵌套调用恢复 DllMain 停点且只执行一次断点回调。"""
    emu = Emulator()
    heap = emu.call(emu.resolve("kernel32.dll", "GetProcessHeap"))
    address = emu.resolve("kernel32.dll", "HeapAlloc")
    leaf = emu.load(pe_images / "leaf.dll", initialize=False)
    assert leaf.entry is not None
    buffers: list[int] = []

    def allocate_in_attach(context: CallContext) -> None:
        """[TEST] 在 DLL 初始化尚未返回时，嵌套调用原生堆。"""
        original = context.reg("rsp")
        buffers.append(context.call(address, heap, 8, 64))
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
    system_modules = {image.name for image in emu.modules}
    with pytest.raises(WinEmuError, match=r"script-shim\.dll!Score"):
        emu.load(pe_images / "main.exe")
    assert {image.name for image in emu.modules} == system_modules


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


def test_virtual_command_uses_guest_process_and_pipe_handles(pe_images: Path) -> None:
    """[TEST] 用真实 PE 的 A/W Win32 入口验证命令、退出码和重定向。"""
    from winemu import CommandRequest, CommandResult

    emu = Emulator()
    requests: list[CommandRequest] = []

    @emu.intercept_commands
    def command(request: CommandRequest) -> CommandResult:
        """[TEST] 提供两个普通测试命令的结果。"""
        requests.append(request)
        if request.application == "fixture-tool.exe":
            return CommandResult(exit_code=23, stdout=b"ok", stderr=b"er")
        if request.command_line == "fixture-legacy":
            return CommandResult(stdout=b"legacy")
        return CommandResult(error_code=2)

    executable = emu.load(pe_images / "commands.exe")
    assert emu.run(executable) == 42
    assert requests == [
        CommandRequest("fixture-tool.exe", "fixture-tool --check", r"C:\fixture"),
        CommandRequest(None, "missing-tool", None),
        CommandRequest(None, "fixture-legacy", None),
    ]
    events, dropped = emu.take_events()
    assert dropped == 0
    assert [event.data for event in events if event.kind == "output"] == [b"legacy"]


def test_unhandled_guest_command_stops_at_interceptor(pe_images: Path) -> None:
    """[TEST] 未注册命令时在 CreateProcess 停点返回明确缺口。"""
    emu = Emulator()
    executable = emu.load(pe_images / "commands.exe")
    with pytest.raises(WinEmuError, match="命令拦截器"):
        emu.run(executable)


def test_com_activates_a_real_guest_class_factory(pe_images: Path) -> None:
    """[TEST] CoCreateInstance 使用 guest DLL 的类工厂、接口和引用释放。"""
    from uuid import UUID

    emu = Emulator()
    server = emu.load(pe_images / "com_server.dll")
    clsid = UUID("88e3d532-dc4e-478f-b6e1-820304050607")
    iid = UUID("1a82ce47-e2f3-4f71-a981-a20304050607")
    emu.register_com_server(clsid, server)
    block = emu.allocate(40)
    emu.write(block, clsid.bytes_le + iid.bytes_le)
    activate = emu.resolve("ole32.dll", "CoCreateInstance")

    assert emu.call(activate, block, 0, 1, block + 16, block + 32) == 0
    instance = int.from_bytes(emu.read(block + 32, 8), "little")
    table = int.from_bytes(emu.read(instance, 8), "little")
    getter = int.from_bytes(emu.read(table + 24, 8), "little")
    assert emu.call(getter, instance) == 73
    assert emu.call(emu.resolve(server, "ReleasedFactories")) == 1
    emu.write(block + 16, bytes(16))
    assert emu.call(activate, block, 0, 1, block + 16, block + 32) == 0x80004002
    assert emu.read(block + 32, 8) == bytes(8)
    assert emu.call(emu.resolve(server, "ReleasedFactories")) == 2


def test_known_folders_use_the_guest_profile() -> None:
    """[TEST] 新旧 Shell API 共享脚本配置，默认路径选项保留独立语义。"""
    from uuid import UUID

    path = r"C:\guest\profile"
    emu = Emulator(environment={"USERPROFILE": path})
    block = emu.allocate(320)
    emu.write(block, UUID("5e6c858f-0e22-4760-9afe-ea3317b67173").bytes_le)
    known = emu.resolve("shell32.dll", "SHGetKnownFolderPath")
    legacy = emu.resolve("shell32.dll", "SHGetFolderPathA")
    release = emu.resolve("ole32.dll", "CoTaskMemFree")
    for flags, expected in ((0, path), (0x400, r"C:\Users\WinEmu")):
        assert emu.call(known, block, flags, 0, block + 16) == 0
        result = int.from_bytes(emu.read(block + 16, 8), "little")
        text = (expected + "\0").encode("utf-16le")
        assert emu.read(result, len(text)) == text
        emu.call(release, result)
    assert emu.call(legacy, 0, 0x28, 0, 0, block + 32) == 0
    assert emu.read(block + 32, len(path) + 1) == path.encode() + bytes(1)


def test_find_file_reads_mounted_guest_directory() -> None:
    """[TEST] 虚拟目录搜索返回 UTF-16 名称、文件大小和正确的末尾状态。"""
    emu = Emulator()
    emu.mount_file(r"C:\data\alpha.txt", b"abcd")
    emu.mount_file(r"C:\data\测试.TXT", b"xyz")
    emu.mount_file(r"C:\data\nested\child.txt", b"other")
    emu.mount_file(r"C:\data2\outside.txt", b"other")
    memory = emu.allocate(4096)
    output = memory + 512
    emu.write(memory, (r"c:\DATA\*.txt" + "\0").encode("utf-16le"))

    def entry() -> tuple[str, int]:
        """[TEST] 从 WIN32_FIND_DATAW 读取有效的文件名和长度。"""
        data = emu.read(output, 592)
        name = data[44:564].decode("utf-16le").split("\0", 1)[0]
        return name, int.from_bytes(data[32:36], "little")

    first = emu.resolve("kernel32.dll", "FindFirstFileExW")
    next_file = emu.resolve("kernel32.dll", "FindNextFileW")
    close = emu.resolve("kernel32.dll", "FindClose")
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    search = emu.call(first, memory, 1, output, 0, 0, 2)
    assert search != 0xFFFFFFFFFFFFFFFF
    assert entry() == ("alpha.txt", 4)
    assert emu.call(next_file, search, output) == 1
    assert entry() == ("测试.TXT", 3)
    assert emu.call(next_file, search, output) == 0
    assert emu.call(last_error) == 18
    assert emu.call(close, search) == 1


def test_system_info_describes_the_guest_cpu() -> None:
    """[TEST] SYSTEM_INFO 使用模拟地址空间和单虚拟 CPU 的参数。"""
    emu = Emulator()
    out = emu.allocate(48)
    emu.call(emu.resolve("kernel32.dll", "GetNativeSystemInfo"), out)
    assert int.from_bytes(emu.read(out, 2), "little") == 9
    assert int.from_bytes(emu.read(out + 4, 4), "little") == 4096
    assert int.from_bytes(emu.read(out + 24, 8), "little") == 1
    assert int.from_bytes(emu.read(out + 32, 4), "little") == 1
    assert int.from_bytes(emu.read(out + 40, 4), "little") == 65536


def test_path_combining_and_attributes_share_virtual_files() -> None:
    """[TEST] Shell 路径组合和文件属性查询读取同一份 guest 挂载数据。"""
    emu = Emulator()
    emu.mount_file(r"C:\guest\data\data.bin", b"abcde")
    memory = emu.allocate(4096)
    emu.write(memory, b"C:\\guest\\profiles\0")
    emu.write(memory + 64, b"..\\data\\data.bin\0")
    combine = emu.resolve("shlwapi.dll", "PathCombineA")
    exists = emu.resolve("shlwapi.dll", "PathFileExistsA")
    attributes = emu.resolve("kernel32.dll", "GetFileAttributesExA")
    result = memory + 128
    ptr = emu.call(combine, result, memory, memory + 64)
    expected = b"C:\\guest\\data\\data.bin\0"
    assert ptr == result
    assert emu.read(result, len(expected)) == expected
    assert emu.call(exists, result) == 1
    assert emu.call(attributes, result, 0, memory + 512) == 1
    metadata = emu.read(memory + 512, 36)
    assert int.from_bytes(metadata[:4], "little") == 0x80
    assert int.from_bytes(metadata[32:], "little") == 5


def test_module_enumeration_reports_full_size_when_truncated(pe_images: Path) -> None:
    """[TEST] 当前进程只枚举实际 guest PE，返回完整缓冲区大小。"""
    emu = Emulator()
    emu.load(pe_images / "leaf.dll")
    emu.load(pe_images / "dynamic.dll")
    expected = sorted(image.base for image in emu.modules)
    base = emu.allocate(8 * len(expected) + 8)
    needed = base + 8 * len(expected)
    emu.write(base, b"\xff" * 24)
    enum_modules = emu.resolve("kernel32.dll", "K32EnumProcessModules")
    assert emu.call(enum_modules, 0xFFFFFFFFFFFFFFFF, base, 8, needed) == 1
    assert int.from_bytes(emu.read(base, 8), "little") == expected[0]
    assert emu.read(base + 8, 8) == b"\xff" * 8
    assert emu.read(needed, 4) == pack("<I", 8 * len(expected))
    assert emu.call(enum_modules, 0xFFFFFFFFFFFFFFFF, base, 8 * len(expected), needed) == 1
    assert emu.read(base, 8 * len(expected)) == pack(f"<{len(expected)}Q", *expected)


def test_create_directory_validates_virtual_parent() -> None:
    """[TEST] 虚拟目录按已存在的 Known Folder 创建，缺失父目录会失败。"""
    from uuid import UUID

    emu = Emulator(environment={"USERPROFILE": r"C:\guest\profile"})
    block = emu.allocate(512)
    emu.write(block, UUID("5e6c858f-0e22-4760-9afe-ea3317b67173").bytes_le)
    assert emu.call(emu.resolve("shell32.dll", "SHGetKnownFolderPath"), block, 0, 0, block + 16) == 0
    create = emu.resolve("kernel32.dll", "CreateDirectoryA")
    attrs = emu.resolve("kernel32.dll", "GetFileAttributesA")
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    path = block + 64
    emu.write(path, b"C:\\guest\\profile\\missing\\folder\0")
    assert emu.call(create, path, 0) == 0
    assert emu.call(last_error) == 3
    emu.write(path, b"C:\\guest\\profile\\folder\0")
    assert emu.call(create, path, 0) == 1
    assert emu.call(attrs, path) == 0x10
    assert emu.call(create, path, 0) == 0
    assert emu.call(last_error) == 183


def test_guest_self_process_access_and_read_permissions() -> None:
    """[TEST] 自身进程句柄受权限与 guest 页保护约束，并回写读取长度。"""
    emu = Emulator(command_line=r'"C:\WinEmu Test\sample.exe" --option')
    source = emu.allocate(32)
    output = emu.allocate(512)
    emu.write(source, b"guest-owned")
    process_id = emu.call(emu.resolve("kernel32.dll", "GetCurrentProcessId"))
    open_process = emu.resolve("kernel32.dll", "OpenProcess")
    read = emu.resolve("kernel32.dll", "ReadProcessMemory")
    close = emu.resolve("kernel32.dll", "CloseHandle")
    image = emu.resolve("kernel32.dll", "K32GetModuleFileNameExW")
    last_error = emu.resolve("kernel32.dll", "GetLastError")

    query = emu.call(open_process, 0x400, 0, process_id)
    access = emu.call(open_process, 0x410, 0, process_id)
    assert query and access and access != query
    assert emu.call(open_process, 0x1FFFFF, 0, process_id + 99) == 0
    assert emu.call(last_error) == 87
    assert emu.call(read, query, source, output, 11, output + 64) == 0
    assert emu.call(last_error) == 5
    assert emu.call(read, access, source, output, 11, output + 64) == 1
    assert emu.read(output, 11) == b"guest-owned"
    assert int.from_bytes(emu.read(output + 64, 8), "little") == 11

    assert emu.protect(source, 4096, Protection.NONE) == Protection.READ_WRITE
    assert emu.call(read, access, source, output, 11, output + 64) == 0
    assert emu.call(last_error) == 299
    assert emu.read(output + 64, 8) == bytes(8)
    length = emu.call(image, query, 0, output, 256)
    assert emu.read(output, (length + 1) * 2).decode("utf-16le") == "C:\\WinEmu Test\\sample.exe\0"
    assert emu.call(close, query) == 1
    assert emu.call(image, query, 0, output, 256) == 0
    assert emu.call(last_error) == 6


def test_module_queries_share_the_loaded_image_and_guest_path(pe_images: Path) -> None:
    """[TEST] 按映像内地址或名称查 HMODULE，并检查路径截断与缓冲区边界。"""
    emu = Emulator(command_line=r'"C:\WinEmu Test\host.exe" --fixture')
    leaf = emu.load(pe_images / "leaf.dll", base=0x230000000)
    output = emu.allocate(512)
    query = emu.resolve("kernel32.dll", "GetModuleHandleExA")
    filename = emu.resolve("kernel32.dll", "GetModuleFileNameW")
    error = emu.resolve("kernel32.dll", "GetLastError")
    assert emu.call(query, 4, emu.resolve(leaf, 7), output) == 1
    assert emu.read(output, 8) == pack("<Q", leaf.base)
    emu.write(output + 64, b"LEAF\0")
    assert emu.call(query, 2, output + 64, output) == 1
    assert emu.read(output, 8) == pack("<Q", leaf.base)
    assert emu.call(query, 4, leaf.base + leaf.size, output) == 0
    assert emu.call(error) == 126
    assert emu.read(output, 8) == bytes(8)
    assert emu.call(query, 3, output + 64, output) == 0
    assert emu.call(error) == 87

    emu.write(output, b"\xa5" * 10)
    assert emu.call(filename, leaf.base, output, 4) == 4
    assert emu.call(error) == 122
    assert emu.read(output, 10) == "C:\\\0".encode("utf-16le") + b"\xa5\xa5"
    length = emu.call(filename, leaf.base, output, 256)
    assert emu.read(output, 2 * (length + 1)).decode("utf-16le") == "C:\\winemu\\leaf.dll\0"
    length = emu.call(filename, 0, output, 256)
    assert emu.read(output, 2 * (length + 1)).decode("utf-16le") == "C:\\WinEmu Test\\host.exe\0"


def test_guest_clock_uses_same_utc_for_filetime_and_calendar() -> None:
    """[TEST] 三种时间查询共享确定性时钟，并按 Windows SYSTEMTIME 回写字段。"""
    emu = Emulator()
    output = emu.allocate(64)
    local_time = emu.resolve("kernel32.dll", "GetLocalTime")
    utc_time = emu.resolve("kernel32.dll", "GetSystemTime")
    filetime = emu.resolve("kernel32.dll", "GetSystemTimeAsFileTime")
    sleep = emu.resolve("kernel32.dll", "Sleep")
    emu.call(local_time, output)
    assert unpack("<8H", emu.read(output, 16)) == (2020, 1, 3, 1, 0, 0, 0, 0)
    elapsed = (31 + 28) * 86_400_000 + 3_723_456
    emu.call(sleep, elapsed // 2)
    emu.call(sleep, elapsed - elapsed // 2)
    emu.call(utc_time, output)
    assert unpack("<8H", emu.read(output, 16)) == (2020, 2, 6, 29, 1, 2, 3, 456)
    emu.call(local_time, output + 16)
    assert emu.read(output, 16) == emu.read(output + 16, 16)
    emu.call(filetime, output)
    assert unpack("<Q", emu.read(output, 8)) == (132_223_104_000_000_000 + elapsed * 10_000,)
    assert emu.call(emu.resolve("kernel32.dll", "GetTickCount")) == elapsed & 0xFFFFFFFF
    assert emu.call(emu.resolve("kernel32.dll", "QueryPerformanceCounter"), output) == 1
    assert unpack("<Q", emu.read(output, 8)) == (elapsed * 10_000,)


def test_native_heap_size_and_realloc_preserve_requested_bytes() -> None:
    """[TEST] 原生堆返回请求长度、扩容后的数据与清零尾部。"""
    emu = Emulator()
    heap = emu.call(emu.resolve("kernel32.dll", "GetProcessHeap"))
    new = emu.resolve("kernel32.dll", "HeapAlloc")
    resize = emu.resolve("kernel32.dll", "HeapReAlloc")
    size = emu.resolve("kernel32.dll", "HeapSize")
    free = emu.resolve("kernel32.dll", "HeapFree")
    block = emu.call(new, heap, 0, 11)
    emu.write(block, b"fixturedata")
    assert emu.call(size, heap, 0, block) == 11
    shrunk = emu.call(resize, heap, 0, block, 7)
    assert shrunk and emu.read(shrunk, 7) == b"fixture"
    grown = emu.call(resize, heap, 8, shrunk, 4097)
    assert grown
    assert emu.read(grown, 11) == b"fixture" + bytes(4)
    assert emu.call(size, heap, 0, grown) == 4097
    assert emu.call(free, heap, 0, grown) == 1


def test_shell_paths_and_utf8_conversion_share_the_guest_file_view() -> None:
    """[TEST] 特殊目录、路径拼接和多字节转换共享虚拟路径与 WCHAR 长度语义。"""
    emu = Emulator(environment={"PROGRAMDATA": "C:\\ProgramData\\目录"})
    space = emu.allocate(4096)
    wide, suffix = space + 264, space + 800
    error = emu.resolve("kernel32.dll", "GetLastError")
    folder = emu.resolve("shell32.dll", "SHGetSpecialFolderPathA")
    directory = emu.resolve("shlwapi.dll", "PathIsDirectoryA")
    append = emu.resolve("shlwapi.dll", "PathAppendW")
    convert = emu.resolve("kernel32.dll", "MultiByteToWideChar")
    path = "C:\\ProgramData\\目录"
    assert emu.call(folder, 0, space, 0x23, 0) == 0
    assert emu.call(folder, 0, space, 0x23, 1) == 1
    assert emu.call(directory, space) == 1
    length = emu.call(convert, 0, 9, space, 0xFFFFFFFF, 0, 0)
    assert length == len(path) + 1
    assert emu.call(convert, 0, 9, space, 0xFFFFFFFF, wide, length - 1) == 0
    assert emu.call(error) == 122
    assert emu.call(convert, 0, 9, space, 0xFFFFFFFF, wide, length) == length
    emu.write(suffix, "case.ini\0".encode("utf-16le"))
    assert emu.call(append, wide, suffix) == 1
    expected = (path + "\\case.ini\0").encode("utf-16le")
    assert emu.read(wide, len(expected)) == expected


def test_profile_reads_mounted_ini_and_preserves_win32_buffer_contracts() -> None:
    """[TEST] INI 查询读虚拟 Windows 目录，并区分默认值、枚举和截断。"""
    emu = Emulator()
    emu.mount_file(r"C:\Windows\fixture.ini", b"[General]\r\nCount=0x2a\r\nName='test name'\r\n")
    block = emu.allocate(4096)
    section, key, path, default, output = (block + 32 * index for index in range(5))
    for address, text in (
        (section, b"general\0"), (key, b"COUNT\0"), (path, b"fixture.ini\0"), (default, b"fallback  \0"),
    ):
        emu.write(address, text)
    query = emu.resolve("kernel32.dll", "GetPrivateProfileStringA")
    integer = emu.resolve("kernel32.dll", "GetPrivateProfileIntA")
    error = emu.resolve("kernel32.dll", "GetLastError")
    assert emu.call(integer, section, key, 8, path) == 42
    assert emu.call(query, section, 0, default, output, 32, path) == 11
    assert emu.read(output, 12) == b"Count\0Name\0\0"
    assert emu.call(query, section, 0, default, output, 6, path) == 4
    assert emu.read(output, 6) == b"Coun\0\0"
    emu.write(key, b"name\0")
    assert emu.call(query, section, key, default, output, 5, path) == 4
    assert emu.read(output, 5) == b"test\0"
    emu.write(path, b"absent.ini\0")
    assert emu.call(query, section, key, default, output, 32, path) == 8
    assert emu.read(output, 9) == b"fallback\0"
    assert emu.call(error) == 2


def test_named_mappings_share_backing_after_handles_close() -> None:
    """[TEST] 独立视图共享写入，关闭句柄和解除视图有不同的生命周期。"""
    emu = Emulator()
    name = emu.allocate(64)
    emu.write(name, b"Local\\WinEmuMapping\0")
    emu.write(name + 32, b"WinEmuMapping\0")
    kernel = "kernel32.dll"
    create = emu.resolve(kernel, "CreateFileMappingA")
    open_mapping = emu.resolve(kernel, "OpenFileMappingA")
    map_view = emu.resolve(kernel, "MapViewOfFile")
    unmap_view = emu.resolve(kernel, "UnmapViewOfFile")
    close = emu.resolve(kernel, "CloseHandle")
    error = emu.resolve(kernel, "GetLastError")

    assert emu.call(open_mapping, 4, 0, name) == 0
    assert emu.call(error) == 2
    first = emu.call(create, (1 << 64) - 1, 0, 4, 0, 0x10008, name)
    reader = emu.call(open_mapping, 4, 0, name + 32)
    assert first and reader and first != reader
    assert emu.call(map_view, reader, 2, 0, 0, 8) == 0
    assert emu.call(error) == 5
    view = emu.call(map_view, first, 6, 0, 0, 0)
    tail = emu.call(map_view, reader, 4, 0, 0x10000, 8)
    assert view and tail and view != tail
    assert view % 0x10000 == tail % 0x10000 == 0
    assert emu.read(tail, 8) == bytes(8)
    assert emu.call(close, first) == emu.call(close, reader) == 1
    emu.write(view + 0x10000, b"shared!!")
    assert emu.read(tail, 8) == b"shared!!"
    assert emu.call(unmap_view, view) == 1
    assert emu.read(tail, 8) == b"shared!!"
    assert emu.call(unmap_view, tail) == 1
    assert emu.call(open_mapping, 4, 0, name) == 0
    assert emu.call(error) == 2


def test_named_event_wait_consumes_auto_reset_signal() -> None:
    """[TEST] 工作线程唤醒等待者，同一命名事件的句柄共享信号。"""
    emu = Emulator()
    name = emu.allocate(64)
    emu.write(name, b"Local\\WinEmuEvent\0")
    emu.write(name + 32, "WinEmuEvent\0".encode("utf-16le"))
    kernel = "kernel32.dll"
    create = emu.resolve(kernel, "CreateEventA")
    open_event = emu.resolve(kernel, "OpenEventW")
    set_event = emu.resolve(kernel, "SetEvent")
    wait = emu.resolve(kernel, "WaitForSingleObject")
    create_thread = emu.resolve(kernel, "CreateThread")
    close = emu.resolve(kernel, "CloseHandle")
    last_error = emu.resolve(kernel, "GetLastError")

    event = emu.call(create, 0, 0, 0, name)
    reader = emu.call(open_event, 0x100000, 0, name + 32)
    assert event and reader and event != reader
    assert emu.call(set_event, reader) == 0
    assert emu.call(last_error) == 5
    assert emu.call(wait, reader, 0) == 258
    thread = emu.call(create_thread, 0, 0, set_event, event, 0, 0)
    assert thread
    assert emu.call(wait, reader, 99) == 0
    assert emu.call(wait, reader, 0) == 258
    assert emu.call(close, reader) == emu.call(close, event) == 1
    assert emu.call(open_event, 0x100000, 0, name + 32) == 0
    assert emu.call(last_error) == 2


def test_condition_variable_reacquires_critical_section_on_wake_and_timeout() -> None:
    """[TEST] 另一个线程发信号时能继续执行，返回前复原临界区持有状态。"""
    emu = Emulator()
    critical = emu.allocate(128)
    condition = critical + 64
    kernel = "kernel32.dll"
    enter = emu.resolve(kernel, "EnterCriticalSection")
    leave = emu.resolve(kernel, "LeaveCriticalSection")
    sleep = emu.resolve(kernel, "SleepConditionVariableCS")
    wake = emu.resolve(kernel, "WakeConditionVariable")
    create = emu.resolve(kernel, "CreateThread")
    emu.call(emu.resolve(kernel, "InitializeCriticalSection"), critical)
    emu.call(emu.resolve(kernel, "InitializeConditionVariable"), condition)
    emu.call(enter, critical)
    assert emu.call(create, 0, 0, wake, condition, 0, 0)
    assert emu.call(sleep, condition, critical, 100) == 1
    assert emu.call(sleep, condition, critical, 1) == 0
    assert emu.call(emu.resolve(kernel, "GetLastError")) == 1460
    assert emu.read(critical + 12, 4) == pack("<I", 1)
    emu.call(leave, critical)


def test_named_mutex_observes_abandonment_and_recursive_release() -> None:
    """[TEST] 工作线程退出后交接互斥体，且同一线程可递归取得所有权。"""
    emu = Emulator()
    name = emu.allocate(64)
    emu.write(name, b"WinEmuMutex\0")
    kernel = "kernel32.dll"
    create = emu.resolve(kernel, "CreateMutexA")
    open_mutex = emu.resolve(kernel, "OpenMutexA")
    wait = emu.resolve(kernel, "WaitForSingleObject")
    release = emu.resolve(kernel, "ReleaseMutex")
    thread = emu.resolve(kernel, "CreateThread")
    first = emu.call(create, 0, 0, name)
    other = emu.call(open_mutex, 0x1F0001, 0, name)
    assert first and other and first != other
    assert emu.call(emu.resolve(kernel, "CreateEventA"), 0, 0, 0, name) == 0
    assert emu.call(emu.resolve(kernel, "GetLastError")) == 6
    worker = emu.call(thread, 0, 0, wait, first, 0, 0)
    assert worker and emu.call(wait, worker, 10) == 0
    assert emu.call(wait, other, 0) == 0x80
    assert emu.call(wait, first, 0) == 0
    assert emu.call(release, first) == emu.call(release, other) == 1


def test_timer_queue_runs_guest_callback_and_can_cancel_before_due() -> None:
    """[TEST] 定时队列按虚拟时间执行回调，取消未到期回调后回收线程。"""
    emu = Emulator()
    kernel = "kernel32.dll"
    create_timer = emu.resolve(kernel, "CreateTimerQueueTimer")
    delete_timer = emu.resolve(kernel, "DeleteTimerQueueTimer")
    wait = emu.resolve(kernel, "WaitForSingleObject")
    signal = emu.resolve(kernel, "SetEvent")
    timestamp = emu.resolve(kernel, "GetTickCount64")
    queue = emu.call(emu.resolve(kernel, "CreateTimerQueue"))
    event = emu.call(emu.resolve(kernel, "CreateEventA"), 0, 0, 0, 0)
    output = emu.allocate(8)
    assert emu.call(create_timer, output, queue, signal, event, 10, 0, 0) == 1
    timer = unpack("<Q", emu.read(output, 8))[0]
    start = emu.call(timestamp)
    assert emu.call(wait, event, 30) == 0
    assert emu.call(timestamp) - start >= 10
    assert emu.call(delete_timer, queue, timer, 0xFFFFFFFFFFFFFFFF) == 1
    assert emu.call(create_timer, output, queue, signal, event, 10, 0, 0) == 1
    timer = unpack("<Q", emu.read(output, 8))[0]
    assert emu.call(delete_timer, queue, timer, 0) == 1
    assert emu.call(wait, event, 20) == 258


def test_toolhelp_snapshot_freezes_guest_threads() -> None:
    """[TEST] 创建时刻的进程线程数、线程列表和独立快照游标可验证。"""
    emu = Emulator(command_line=r"C:\guest\snapshot.exe")
    data = emu.allocate(4096)
    entry = emu.allocate(4096, Protection.READ_EXECUTE)
    emu.write(entry, b"\xc3")  # [TEST] 不读取参数的 guest ret。
    kernel = "kernel32.dll"
    snapshot = emu.resolve(kernel, "CreateToolhelp32Snapshot")
    process_first = emu.resolve(kernel, "Process32FirstW")
    process_next = emu.resolve(kernel, "Process32NextW")
    thread_first = emu.resolve(kernel, "Thread32First")
    thread_next = emu.resolve(kernel, "Thread32Next")
    create = emu.resolve(kernel, "CreateThread")
    close = emu.resolve(kernel, "CloseHandle")

    before = emu.call(snapshot, 6, 0)
    thread_id_slot = data + 1000
    assert emu.call(create, 0, 0, entry, 0, 4, thread_id_slot) != 0
    added = int.from_bytes(emu.read(thread_id_slot, 4), "little")
    after = emu.call(snapshot, 6, 0)

    def process_threads(handle: int) -> int:
        """[TEST] 从 Win64 PROCESSENTRY32W 读取映像名和线程计数。"""
        emu.write(data, (568).to_bytes(4, "little"))
        assert emu.call(process_first, handle, data) == 1
        image = emu.read(data + 44, 520).decode("utf-16le").split("\0", 1)[0]
        assert image == "snapshot.exe"
        assert emu.call(process_next, handle, data) == 0
        return int.from_bytes(emu.read(data + 28, 4), "little")

    assert process_threads(before) == 1
    assert process_threads(after) == 2
    emu.write(data, (28).to_bytes(4, "little"))
    assert emu.call(thread_first, after, data) == 1
    assert emu.call(thread_next, after, data) == 1
    assert int.from_bytes(emu.read(data + 8, 4), "little") == added
    assert emu.call(thread_next, after, data) == 0
    assert emu.call(close, before) == 1
    assert emu.call(close, after) == 1


def test_virtual_process_snapshot_and_psapi_share_guest_inventory() -> None:
    """[TEST] 验证配置线程与实际调度线程编号不冲突，各枚举入口返回同一清单。"""
    emu = Emulator()
    kernel = "kernel32.dll"
    pid = emu.call(emu.resolve(kernel, "GetCurrentProcessId"))
    tid = emu.call(emu.resolve(kernel, "GetCurrentThreadId"))
    emu.configure_processes([
        VirtualProcess(7001, r"D:\fixture\helper.exe", parent_pid=7000),
        VirtualProcess(7000, r"D:\fixture\worker.exe", parent_pid=pid, thread_ids=(tid + 1, 7100)),
    ])
    memory = emu.allocate(1024)
    size = memory + 640
    entry = emu.allocate(4096, Protection.READ_EXECUTE)
    emu.write(entry, b"\xc3")  # [TEST] 可直接返回的 guest 线程入口。
    assert emu.call(emu.resolve(kernel, "CreateThread"), 0, 0, entry, 0, 4, size)
    assert unpack("<I", emu.read(size, 4)) == (tid + 2,)
    make_snapshot = emu.resolve(kernel, "CreateToolhelp32Snapshot")
    process_first = emu.resolve(kernel, "Process32FirstW")
    process_next = emu.resolve(kernel, "Process32NextW")
    thread_first = emu.resolve(kernel, "Thread32First")
    thread_next = emu.resolve(kernel, "Thread32Next")
    last_error = emu.resolve(kernel, "GetLastError")
    snapshot = emu.call(make_snapshot, 6, 0)

    emu.write(memory, pack("<I", 568))
    # PROCESSENTRY32W 的 PID、线程计数和 PPID 分别位于 8、28 和 32。
    for api, item in [
        (process_first, (pid, 2, 0)),
        (process_next, (7000, 2, pid)),
        (process_next, (7001, 0, 7000)),
    ]:
        assert emu.call(api, snapshot, memory) == 1
        assert unpack("<I16xII", emu.read(memory + 8, 28)) == item
    assert emu.read(memory + 44, 22).decode("utf-16-le") == "helper.exe\0"
    assert emu.call(process_next, snapshot, memory) == 0
    assert emu.call(last_error) == 18

    emu.write(memory, pack("<I", 28))
    for api, row in [
        (thread_first, (tid, pid)),
        (thread_next, (tid + 2, pid)),
        (thread_next, (tid + 1, 7000)),
        (thread_next, (7100, 7000)),
    ]:
        assert emu.call(api, snapshot, memory) == 1
        assert unpack("<II", emu.read(memory + 8, 8)) == row
    assert emu.call(thread_next, snapshot, memory) == 0

    emu.write(memory, b"\xa5" * 12)
    assert emu.call(emu.resolve("psapi.dll", "EnumProcesses"), memory, 9, size) == 1
    assert unpack("<I", emu.read(size, 4)) == (8,)
    assert emu.read(memory, 12) == pack("<II", pid, 7000) + b"\xa5" * 4
    assert emu.call(emu.resolve(kernel, "K32EnumProcesses"), memory, 12, size) == 1
    assert unpack("<III", emu.read(memory, 12)) == (pid, 7000, 7001)


def test_virtual_process_query_handles_and_snapshots_keep_their_views() -> None:
    """[TEST] 已打开的句柄和快照保留数据，重新配置只影响后续查询。"""
    emu = Emulator()
    path = r"D:\fixture\worker.exe"
    emu.configure_processes([VirtualProcess(7000, path, thread_ids=(7100,))])
    kernel = "kernel32.dll"
    open_process = emu.resolve(kernel, "OpenProcess")
    query = emu.resolve(kernel, "QueryFullProcessImageNameW")
    get_pid = emu.resolve(kernel, "GetProcessId")
    make_snapshot = emu.resolve(kernel, "CreateToolhelp32Snapshot")
    process_first = emu.resolve(kernel, "Process32FirstW")
    process_next = emu.resolve(kernel, "Process32NextW")
    close = emu.resolve(kernel, "CloseHandle")
    last_error = emu.resolve(kernel, "GetLastError")
    memory = emu.allocate(1024)
    size = memory + 640
    snapshot = emu.call(make_snapshot, 2, 0)
    with pytest.raises(ValueError, match="唯一"):
        emu.configure_processes([VirtualProcess(7000, path, thread_ids=(7000,))])
    handle = emu.call(open_process, 0x1000, 0, 7000)
    assert handle and emu.call(get_pid, handle) == 7000
    assert emu.call(open_process, 0x1010, 0, 7000) == 0
    assert emu.call(last_error) == 5
    read = emu.resolve(kernel, "ReadProcessMemory")
    assert emu.call(read, handle, memory, memory, 4, 0) == 0
    assert emu.call(last_error) == 5

    emu.configure_processes([])
    assert emu.call(open_process, 0x1000, 0, 7000) == 0
    assert emu.call(last_error) == 87
    emu.write(memory, pack("<I", 568))
    assert emu.call(process_first, snapshot, memory) == 1
    assert emu.call(process_next, snapshot, memory) == 1
    assert unpack("<I", emu.read(memory + 8, 4)) == (7000,)
    after = emu.call(make_snapshot, 2, 0)
    assert emu.call(process_first, after, memory) == 1
    assert emu.call(process_next, after, memory) == 0

    emu.write(memory, b"\xa5" * 64)
    emu.write(size, pack("<I", len(path)))
    assert emu.call(query, handle, 0, memory, size) == 0
    assert emu.call(last_error) == 122
    assert emu.read(memory, 64) == b"\xa5" * 64
    emu.write(size, pack("<I", len(path) + 1))
    assert emu.call(query, handle, 0, memory, size) == 1
    assert unpack("<I", emu.read(size, 4)) == (len(path),)
    assert emu.read(memory, (len(path) + 1) * 2).decode("utf-16-le") == path + "\0"
    for item in (snapshot, after, handle):
        assert emu.call(close, item) == 1


def test_virtual_computer_name_and_memory_usage() -> None:
    """[TEST] 电脑名称走 guest 配置，内存状态区分预留与提交。"""
    emu = Emulator()
    data = emu.allocate(4096)
    kernel = "kernel32.dll"
    name = emu.resolve(kernel, "GetComputerNameExW")
    status = emu.resolve(kernel, "GlobalMemoryStatusEx")
    reserve = emu.resolve(kernel, "VirtualAlloc")
    capacity_slot = data + 128
    emu.write(capacity_slot, (1).to_bytes(4, "little"))
    assert emu.call(name, 0, data, capacity_slot) == 0
    assert int.from_bytes(emu.read(capacity_slot, 4), "little") == 7
    assert emu.call(name, 0, data, capacity_slot) == 1
    assert emu.read(data, 14).decode("utf-16le") == "WINEMU\0"

    def usage() -> tuple[int, int]:
        """[TEST] 读取可用提交容量和可用地址空间。"""
        emu.write(data, (64).to_bytes(4, "little"))
        assert emu.call(status, data) == 1
        return (
            int.from_bytes(emu.read(data + 16, 8), "little"),
            int.from_bytes(emu.read(data + 48, 8), "little"),
        )

    physical, virtual = usage()
    region = emu.call(reserve, 0, 8192, 0x2000, Protection.READ_WRITE)
    assert region
    assert usage() == (physical, virtual - 8192)
    assert emu.call(reserve, region, 4096, 0x1000, Protection.READ_WRITE) == region
    assert usage() == (physical - 4096, virtual - 8192)


def test_query_full_process_image_name_with_limited_handle() -> None:
    """[TEST] 受限查询句柄可取得 guest DOS 路径，容量按 API 的字节规则回写。"""
    path = r"C:\guest\native.exe"
    emu = Emulator(command_line=path + " --startup")
    memory = emu.allocate(512)
    pid = emu.call(emu.resolve("kernel32.dll", "GetCurrentProcessId"))
    handle = emu.call(emu.resolve("kernel32.dll", "OpenProcess"), 0x1000, 0, pid)
    query = emu.resolve("kernel32.dll", "QueryFullProcessImageNameA")
    size = memory + 256
    emu.write(size, (4).to_bytes(4, "little"))
    assert emu.call(query, handle, 0, memory, size) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 122
    emu.write(size, (256).to_bytes(4, "little"))
    assert emu.call(query, handle, 0, memory, size) == 1
    assert int.from_bytes(emu.read(size, 4), "little") == len(path)
    assert emu.read(memory, len(path) + 1) == path.encode() + bytes(1)


def test_virtual_volume_quota_matches_disk_space_query() -> None:
    """[TEST] 盘容量来自配置，数据替换重算占用，超额挂载保持实际剩余空间。"""
    emu = Emulator()
    emu.configure_volume("D:", 12)
    emu.mount_file(r"D:\temp\asset.bin", b"abcde")
    emu.mount_file(r"C:\separate.bin", b"unrelated")
    memory = emu.allocate(256)
    emu.write(memory, (r"D:\temp" + "\0").encode("utf-16le"))
    query = emu.resolve("kernel32.dll", "GetDiskFreeSpaceExW")

    def space() -> tuple[int, ...]:
        """[TEST] 读取 API 写入的可用、总容量和总空闲字节。"""
        assert emu.call(query, memory, memory + 64, memory + 72, memory + 80) == 1
        return tuple(int.from_bytes(emu.read(memory + offset, 8), "little") for offset in (64, 72, 80))

    assert space() == (7, 12, 7)
    emu.mount_file(r"D:\temp\asset.bin", b"abcdefgh")
    assert space() == (4, 12, 4)

    # 盘符和 DOS 设备映射与配额使用同一份 guest 盘清单。
    emu.write(memory + 96, b"D:\0")
    drives = emu.resolve("kernel32.dll", "GetLogicalDrives")
    drive_type = emu.resolve("kernel32.dll", "GetDriveTypeA")
    device = emu.resolve("kernel32.dll", "QueryDosDeviceA")
    assert emu.call(drives) == 0b1100
    assert emu.call(drive_type, memory + 96) == 3
    length = emu.call(device, memory + 96, memory + 128, 64)
    assert emu.read(memory + 128, length) == b"\\Device\\HarddiskVolume4\0\0"
    emu.write(memory + 96, b"Q:\0")
    assert emu.call(drive_type, memory + 96) == 1
    with pytest.raises(ValueError, match="容量"):
        emu.mount_file(r"D:\next.bin", b"abcde")
    assert space() == (4, 12, 4)


def test_installation_directories_and_static_utc_metadata() -> None:
    """[TEST] A/W 目录共用 SYSTEMROOT，UTC 元数据不依赖宿主时区。"""
    emu = Emulator(environment={"SYSTEMROOT": r"D:\GuestWindows"})
    memory = emu.allocate(4096)
    kernel = "kernel32.dll"
    win_dir = emu.resolve(kernel, "GetWindowsDirectoryW")
    sys_dir = emu.resolve(kernel, "GetSystemDirectoryA")
    path = r"D:\GuestWindows"
    sys_path = path + r"\System32"
    assert emu.call(win_dir, memory, 1) == len(path) + 1
    assert emu.call(win_dir, memory, 128) == len(path)
    assert emu.read(memory, (len(path) + 1) * 2).decode("utf-16le") == path + "\0"
    assert emu.call(sys_dir, memory, 128) == len(sys_path)
    assert emu.read(memory, len(sys_path) + 1) == sys_path.encode() + bytes(1)
    emu.write(memory, b"\xff" * 172)
    assert emu.call(emu.resolve(kernel, "GetTimeZoneInformation"), memory) == 0
    timezone = emu.read(memory, 172)
    assert timezone[:4] == bytes(4)
    assert timezone[4:68].decode("utf-16le").split("\0", 1)[0] == "Coordinated Universal Time"
    assert timezone[68:] == bytes(104)


def test_full_path_and_account_name_follow_guest_configuration() -> None:
    """[TEST] 路径文件名指针按 WCHAR 计算，用户名与电脑名保留各自的长度约定。"""
    emu = Emulator(current_directory=r"D:\work", environment={"USERNAME": "虚拟用户"})
    memory = emu.allocate(4096)
    output, slot = memory + 256, memory + 512
    full = emu.resolve("kernel32.dll", "GetFullPathNameW")
    emu.write(memory, (r"..\目录\data.txt" + "\0").encode("utf-16le"))
    expected = r"D:\目录\data.txt"
    assert emu.call(full, memory, 0, 0, 0) == len(expected) + 1
    assert emu.call(full, memory, 128, output, slot) == len(expected)
    assert emu.read(output, (len(expected) + 1) * 2).decode("utf-16le") == expected + "\0"
    (file_name,) = unpack("<Q", emu.read(slot, 8))
    assert file_name == output + expected.index("data.txt") * 2

    user = emu.resolve("advapi32.dll", "GetUserNameW")
    computer = emu.resolve("kernel32.dll", "GetComputerNameA")
    emu.write(slot, pack("<I", 128))
    assert emu.call(user, output, slot) == 1
    assert unpack("<I", emu.read(slot, 4)) == (5,)
    assert emu.read(output, 10).decode("utf-16le") == "虚拟用户\0"
    emu.write(slot, pack("<I", 128))
    assert emu.call(computer, output, slot) == 1
    assert unpack("<I", emu.read(slot, 4)) == (6,)
    assert emu.read(output, 7) == b"WINEMU\0"
    assert emu.call(emu.resolve("shell32.dll", 680)) == 0
