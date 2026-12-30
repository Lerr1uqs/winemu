"""验收虚拟设备和本地 Windows 服务的缓冲区、句柄与数据。"""

from struct import pack, unpack
from uuid import UUID, uuid5

import pytest

from winemu import Emulator, EventLogEntry, Service


def _integer(emu: Emulator, address: int, size: int = 4) -> int:
    """[TEST] 读取 ABI 测试中的小端 Windows 整数。"""
    return int.from_bytes(emu.read(address, size), "little")


def test_event_log_seek_and_retry_preserve_reader_position() -> None:
    """[TEST] 验证双游标、倒序、短缓冲区重试和 EVENTLOGRECORD 的数据区。"""
    emu = Emulator()
    records = (
        EventLogEntry("WinEmu", 30, 1704067200, ("start",), b"\x01\x02\x03"),
        EventLogEntry("WinEmu", 31, 1704067210, ("stop",), b"\x04"),
    )
    emu.configure_event_log("System", records)
    open_log = emu.resolve("advapi32.dll", "OpenEventLogW")
    read_log = emu.resolve("advapi32.dll", "ReadEventLogW")
    close = emu.resolve("advapi32.dll", "CloseEventLog")
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    base = emu.allocate(2048)
    output, count, needed = base + 64, base + 24, base + 28
    emu.write(base, "System\0".encode("utf-16-le"))
    first = emu.call(open_log, 0, base)
    second = emu.call(open_log, 0, base)
    assert first and second and first != second
    assert emu.call(read_log, first, 9, 0, output, 1, count, needed) == 0
    assert emu.call(last_error) == 122 and _integer(emu, count) == 0
    size = _integer(emu, needed)
    assert emu.call(read_log, first, 9, 0, output, size, count, needed) == 1
    assert _integer(emu, output + 8) == 2 and _integer(emu, count) == size
    assert _integer(emu, output + size - 4) == size
    assert emu.call(read_log, first, 9, 0, output, 1024, count, needed) == 1
    assert _integer(emu, output + 8) == 1 and _integer(emu, output + 20) == 30
    data_size, data_offset = unpack("<II", emu.read(output + 48, 8))
    assert emu.read(output + data_offset, data_size) == b"\x01\x02\x03"
    assert emu.call(read_log, first, 9, 0, output, 1024, count, needed) == 0
    assert emu.call(last_error) == 38
    assert emu.call(read_log, second, 6, 2, output, 1024, count, needed) == 1
    assert _integer(emu, output + 8) == 2
    assert emu.call(close, first) == 1
    assert emu.call(read_log, first, 5, 0, output, 1024, count, needed) == 0
    assert emu.call(last_error) == 6

    # ANSI 路径用相同记录和游标模型，但偏移取决于实际字符宽度。
    emu.write(base, b"System\0")
    ansi = emu.call(emu.resolve("advapi32.dll", "OpenEventLogA"), 0, base)
    assert ansi
    assert emu.call(emu.resolve("advapi32.dll", "ReadEventLogA"), ansi, 5, 0, output, 100, count, needed) == 1
    assert _integer(emu, output + 8) == 1
    string_offset = _integer(emu, output + 36)
    assert emu.read(output + 56, 14) == b"WinEmu\0WINEMU\0"
    assert emu.read(output + string_offset, 6) == b"start\0"
    assert emu.call(read_log, ansi, 5, 0, output, 1024, count, needed) == 1
    assert _integer(emu, output + 8) == 2


def test_service_inventory_pages_and_returns_config_strings() -> None:
    """[TEST] SCM 管理器访问权限、跨页继续和单服务配置共享同一清单。"""
    emu = Emulator()
    emu.configure_services([
        Service("Alpha", "Service Alpha", r"C:\WinEmu\a.exe"),
        Service("Beta", "Service Beta", r"C:\WinEmu\b.exe", running=True, process_id=4242),
    ])
    open_manager = emu.resolve("advapi32.dll", "OpenSCManagerW")
    open_service = emu.resolve("advapi32.dll", "OpenServiceW")
    enum_services = emu.resolve("advapi32.dll", "EnumServicesStatusExW")
    query = emu.resolve("advapi32.dll", "QueryServiceConfigW")
    close = emu.resolve("advapi32.dll", "CloseServiceHandle")
    base = emu.allocate(1024)
    needed, count, resume, output = base + 32, base + 36, base + 40, base + 64
    handle = emu.call(open_manager, 0, 0, 4)
    assert handle
    assert emu.call(enum_services, handle, 0, 0x30, 3, 0, 0, needed, count, resume, 0) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 234
    assert _integer(emu, needed) > 100 and _integer(emu, count) == 0
    assert emu.call(enum_services, handle, 0, 0x30, 3, output, 100, needed, count, resume, 0) == 0
    assert _integer(emu, count) == 1 and _integer(emu, resume) == 1
    assert _integer(emu, output + 20) == 1
    assert emu.read(_integer(emu, output, 8), 12).decode("utf-16-le") == "Alpha\0"
    assert emu.call(enum_services, handle, 0, 0x30, 3, output, 100, needed, count, resume, 0) == 1
    assert _integer(emu, count) == 1 and _integer(emu, resume) == 0
    assert _integer(emu, output + 20) == 4 and _integer(emu, output + 44) == 4242
    emu.write(base, "BETA\0".encode("utf-16-le"))
    service = emu.call(open_service, handle, base, 1)
    assert service and emu.call(close, handle) == 1
    assert emu.call(query, service, 0, 0, needed) == 0
    required = _integer(emu, needed)
    assert emu.call(query, service, output, required, needed) == 1
    pointer = _integer(emu, output + 16, 8)
    assert emu.read(pointer, 32).decode("utf-16-le").rstrip("\0") == r"C:\WinEmu\b.exe"
    assert emu.call(emu.resolve("advapi32.dll", "QueryServiceStatus"), service, output) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 5
    assert emu.call(close, service) == 1

    # ANSI 句柄仍使用已配置的同一条服务记录。
    emu.write(base, b"BETA\0")
    manager = emu.call(emu.resolve("advapi32.dll", "OpenSCManagerA"), 0, 0, 1)
    service = emu.call(emu.resolve("advapi32.dll", "OpenServiceA"), manager, base, 4)
    assert manager and service
    assert emu.call(emu.resolve("advapi32.dll", "QueryServiceStatus"), service, output) == 1
    assert unpack("<7I", emu.read(output, 28)) == (0x10, 4, 0, 0, 0, 0, 0)


def test_crypto_context_checks_lifetime_and_writes_exact_length(monkeypatch: pytest.MonkeyPatch) -> None:
    """[TEST] 固定测试数据只用于核对随机数 API 的写入边界和上下文生命周期。"""
    def random_fixture(size: int) -> bytes:
        """给测试提供容易辨认的返回字节。"""
        return b"\x3c" * size

    monkeypatch.setattr("winemu.crypto_provider.token_bytes", random_fixture)
    emu = Emulator()
    base = emu.allocate(4096)
    acquire = emu.resolve("advapi32.dll", "CryptAcquireContextW")
    generate = emu.resolve("advapi32.dll", "CryptGenRandom")
    release = emu.resolve("advapi32.dll", "CryptReleaseContext")
    assert emu.call(acquire, base, 0, 0, 1, 0xF0000000) == 1
    handle = _integer(emu, base, 8)
    emu.write(base + 16, b"\xa5" * 9)
    assert emu.call(generate, handle, 8, base + 16) == 1
    assert emu.read(base + 16, 9) == b"\x3c" * 8 + b"\xa5"
    assert emu.call(release, handle, 0) == 1
    assert emu.call(generate, handle, 8, base + 16) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 6
    emu.write(base + 32, b"api-ms-win-security-systemfunctions-l1-1-0.dll\0")
    emu.write(base + 96, b"SystemFunction036\0")
    library = emu.call(emu.resolve("kernel32.dll", "LoadLibraryA"), base + 32)
    rand = emu.call(emu.resolve("kernel32.dll", "GetProcAddress"), library, base + 96)
    assert rand and emu.call(rand, base + 16, 9) == 1
    assert emu.read(base + 16, 9) == b"\x3c" * 9


def test_wininet_reads_configured_http_response_and_reports_offline_endpoint() -> None:
    """[TEST] WinINet 用真实请求句柄读取分段响应，并清理父会话下的子句柄。"""
    emu = Emulator()
    emu.configure_http_response("fixture.local", "/fixture", b"winemu", method="GET")
    block = emu.allocate(4096)
    for offset, data in ((0, b"fixture.local\0"), (32, b"/fixture\0"), (64, b"/missing\0")):
        emu.write(block + offset, data)
    library = "wininet.dll"
    session = emu.call(emu.resolve(library, "InternetOpenA"), 0, 1, 0, 0, 0)
    connection = emu.call(emu.resolve(library, "InternetConnectA"), session, block, 80, 0, 0, 3, 0, 0)
    create = emu.resolve(library, "HttpOpenRequestA")
    send = emu.resolve(library, "HttpSendRequestA")
    read_file = emu.resolve(library, "InternetReadFile")
    close = emu.resolve(library, "InternetCloseHandle")
    request = emu.call(create, connection, 0, block + 32, 0, 0, 0, 0, 0)
    assert session and connection and request
    assert emu.call(send, request, 0, 0, 0, 0) == 1
    for expected in (b"win", b"emu", b""):
        assert emu.call(read_file, request, block + 128, 3, block + 256) == 1
        assert _integer(emu, block + 256) == len(expected)
        if expected:
            assert emu.read(block + 128, len(expected)) == expected
    missing = emu.call(create, connection, 0, block + 64, 0, 0, 0, 0, 0)
    assert emu.call(send, missing, 0, 0, 0, 0) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 12029
    assert emu.call(close, session) == 1
    assert emu.call(read_file, request, block + 128, 3, block + 256) == 0
    assert _integer(emu, block + 256) == 0


def test_deterministic_guid_formats_native_layout() -> None:
    """[TEST] GUID 的 guest 内存、可重放性、格式化和短缓冲区。"""
    namespace = UUID("06bd0ed0-f713-4da1-95ac-9fbe45a1908f")
    emu = Emulator()
    emu.enable_deterministic_guids(namespace)
    create = emu.resolve("ole32.dll", "CoCreateGuid")
    render = emu.resolve("combase.dll", "StringFromGUID2")
    base = emu.allocate(160)
    output = base + 32
    first = uuid5(namespace, "0")
    second = uuid5(namespace, "1")
    assert emu.call(create, base) == 0 and emu.read(base, 16) == first.bytes_le
    assert emu.call(create, base + 16) == 0 and emu.read(base + 16, 16) == second.bytes_le
    emu.write(output, b"\xa5" * 80)
    assert emu.call(render, base, output, 38) == 0
    assert emu.read(output, 80) == b"\xa5" * 80
    assert emu.call(render, base, output, 39) == 39
    assert emu.read(output, 78).decode("utf-16-le") == "{" + str(first).upper() + "}\0"
    assert emu.read(output + 78, 2) == b"\xa5" * 2


def test_guest_process_token_sid_and_local_allocator_lifetime() -> None:
    """[TEST] 验证令牌访问权限、内联 SID、查询长度和 LocalFree 的所有权。"""
    emu = Emulator()
    open_token = emu.resolve("advapi32.dll", "OpenProcessToken")
    query = emu.resolve("advapi32.dll", "GetTokenInformation")
    convert = emu.resolve("advapi32.dll", "ConvertSidToStringSidW")
    free = emu.resolve("kernel32.dll", "LocalFree")
    close = emu.resolve("kernel32.dll", "CloseHandle")
    last_error = emu.resolve("kernel32.dll", "GetLastError")
    base = emu.allocate(256)
    assert emu.call(open_token, 2**64 - 1, 0x20, base) == 0
    assert emu.call(last_error) == 5
    assert emu.call(open_token, 2**64 - 1, 8, base) == 1
    token = _integer(emu, base, 8)
    output, length, string = base + 64, base + 16, base + 24
    assert emu.call(query, token, 1, 0, 0, length) == 0
    assert emu.call(last_error) == 122
    assert (size := _integer(emu, length)) >= 16
    assert emu.call(query, token, 1, output, size, length) == 1
    assert _integer(emu, output, 8) == output + 16
    assert emu.call(convert, output + 16, string) == 1
    text = _integer(emu, string, 8)
    expected = "S-1-5-21-1000-4242-2026-1000\0"
    assert emu.read(text, len(expected) * 2).decode("utf-16-le") == expected
    assert emu.call(free, base) == base
    assert emu.call(free, text) == 0
    assert emu.call(query, token, 20, output, 4, length) == 1
    assert _integer(emu, output) == 0
    assert emu.call(close, token) == 1
    assert emu.call(query, token, 20, output, 4, length) == 0
    assert emu.call(last_error) == 6


def test_setupapi_disk_interface_and_device_instance_share_properties() -> None:
    """[TEST] 枚举本地磁盘接口，检查路径缓冲区和标准 DEVPROPKEY。"""
    emu = Emulator()
    emu.enable_setupapi_inventory()
    base = emu.allocate(1024)
    class_id, iface, device, needed, output, prop = (base + offset for offset in (0, 24, 64, 112, 128, 512))
    emu.write(class_id, UUID("53f56307-b6bf-11d0-94f2-00a0c91efb8b").bytes_le)
    open_devices = emu.resolve("setupapi.dll", "SetupDiGetClassDevsW")
    enum_iface = emu.resolve("setupapi.dll", "SetupDiEnumDeviceInterfaces")
    detail = emu.resolve("setupapi.dll", "SetupDiGetDeviceInterfaceDetailW")
    property_api = emu.resolve("setupapi.dll", "SetupDiGetDevicePropertyW")
    close = emu.resolve("setupapi.dll", "SetupDiDestroyDeviceInfoList")
    handle = emu.call(open_devices, class_id, 0, 0, 0x12)
    assert handle != 2**64 - 1
    emu.write(iface, pack("<I", 32))
    assert emu.call(enum_iface, handle, 0, class_id, 0, iface) == 1
    emu.write(device, pack("<I", 32))
    assert emu.call(detail, handle, iface, 0, 0, needed, device) == 0
    assert emu.call(emu.resolve("kernel32.dll", "GetLastError")) == 122
    size = _integer(emu, needed)
    emu.write(output, pack("<I", 8) + bytes(size - 4) + b"\xa5")
    assert emu.call(detail, handle, iface, output, size, needed, device) == 1
    assert emu.read(output + 4, size - 4).decode("utf-16-le").startswith(r"\\?\ROOT#WINEMU_DISK#0000#")
    assert emu.read(output + size, 1) == b"\xa5"
    emu.write(prop, UUID("a45c254e-df1c-4efd-8020-67d146a850e0").bytes_le + pack("<I", 14))
    assert emu.call(property_api, handle, device, prop, needed + 8, output, 256, needed, 0) == 1
    assert _integer(emu, needed + 8) == 0x12
    assert emu.read(output, _integer(emu, needed)).decode("utf-16-le") == "WinEmu Virtual Disk\0"
    assert emu.call(close, handle) == 1
    assert emu.call(enum_iface, handle, 0, class_id, 0, iface) == 0

    # 计算机设备有独立 Setup 类和属性，延续相同的设备信息集生命周期。
    computer = UUID("4d36e966-e325-11ce-bfc1-08002be10318").bytes_le
    emu.write(class_id, computer)
    handle = emu.call(open_devices, class_id, 0, 0, 0xA)
    enumerate_devices = emu.resolve("setupapi.dll", "SetupDiEnumDeviceInfo")
    assert emu.call(enumerate_devices, handle, 0, device) == 1
    assert emu.read(device + 4, 16) == computer
    emu.write(prop + 16, pack("<I", 2))
    assert emu.call(property_api, handle, device, prop, needed + 8, output, 256, needed, 0) == 1
    assert emu.read(output, _integer(emu, needed)).decode("utf-16-le") == "WinEmu Virtual Computer\0"
    emu.write(prop, UUID("83da6326-97a6-4088-9453-a1923f573b29").bytes_le + pack("<I", 101))
    assert emu.call(property_api, handle, device, prop, needed + 8, output, 8, needed, 0) == 1
    assert _integer(emu, needed + 8) == 0x10
    assert _integer(emu, needed) == 8
    assert _integer(emu, output, 8) == 132_223_104_000_000_000
    assert emu.call(enumerate_devices, handle, 1, device) == 0
    assert emu.call(close, handle) == 1


def _com_method(emu: Emulator, address: int, slot: int) -> int:
    """[TEST] 取原生 COM 对象虚表中的间接调用地址。"""
    return _integer(emu, _integer(emu, address, 8) + slot * 8, 8)


def test_dxgi_lists_same_adapter_and_keeps_parent_alive() -> None:
    """[TEST] DXGI 描述来自 User32，父工厂通过子对象维持生命周期。"""
    emu = Emulator()
    emu.enable_dxgi_inventory()
    base = emu.allocate(1024)
    factory_iid = UUID("7b7166ec-21c7-44ae-b21a-c9ae321ae369").bytes_le
    emu.write(base, factory_iid)
    create = emu.resolve("dxgi.dll", "CreateDXGIFactory")
    assert emu.call(create, base, base + 24) == 0
    factory = _integer(emu, base + 24, 8)
    enum_adapters = _com_method(emu, factory, 7)
    assert emu.call(enum_adapters, factory, 0, base + 32) == 0
    adapter = _integer(emu, base + 32, 8)
    assert emu.call(enum_adapters, factory, 1, base + 32) == 0x887A0002
    assert _integer(emu, base + 32, 8) == 0
    assert emu.call(_com_method(emu, factory, 2), factory) == 1
    assert emu.call(_com_method(emu, adapter, 6), adapter, base, base + 32) == 0
    assert _integer(emu, base + 32, 8) == factory
    output = base + 64
    emu.write(output + 304, b"\xa5")
    assert emu.call(_com_method(emu, adapter, 8), adapter, output) == 0
    assert emu.read(output, 256).decode("utf-16-le").rstrip("\0") == "WinEmu Virtual Display Adapter"
    assert emu.read(output + 304, 1) == b"\xa5"
    assert emu.call(_com_method(emu, adapter, 2), adapter) == 0
    assert emu.call(_com_method(emu, factory, 2), factory) == 0


def test_path_remove_file_spec_preserves_drive_root_and_unc_share() -> None:
    """[TEST] 删除文件名并保留 Win32 盘符基址和 UNC 共享目录。"""
    emu = Emulator()
    remove = emu.resolve("shlwapi.dll", "PathRemoveFileSpecW")
    base = emu.allocate(512)
    cases = ((r"C:\folder\file.exe", r"C:\folder"),
             (r"C:\file.exe", "C:\\"),
             (r"\\host\share\file.exe", r"\\host\share"),
             (r"\\?\C:\file.exe", "\\\\?\\C:\\"))
    for path, expected in cases:
        emu.write(base, (path + "\0").encode("utf-16-le"))
        assert emu.call(remove, base) == 1
        assert emu.read(base, (len(expected) + 1) * 2).decode("utf-16-le") == expected + "\0"
    emu.write(base, "C:\\\0".encode("utf-16-le"))
    assert emu.call(remove, base) == 0
