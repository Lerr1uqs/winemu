"""演示 WinEmu 的虚拟进程、文件句柄、PE 签名解析和信任验证。"""

import argparse
from collections.abc import Iterator
from pathlib import Path
from struct import Struct, pack, pack_into
from uuid import UUID

from winemu import Emulator, VirtualProcess, WinEmuError

DEFAULT_PE = Path(__file__).resolve().parents[1] / "assets" / "TestcaseCtfTuringSDK.dll"
DWORD = Struct("<I")
POINTER = Struct("<Q")
WINTRUST_FILE_INFO = Struct("<I4xQQQ")
WINTRUST_ACTION_GENERIC_VERIFY_V2 = UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee")


def require_success(emu: Emulator, result: int, api: str) -> None:
    """按 Win32 BOOL 语义报告失败和当前 guest 的 LastError。"""
    if not result:
        error = emu.call(emu.resolve("kernel32.dll", "GetLastError"))
        raise WinEmuError(f"{api} 失败，GetLastError={error:#010x}")


def snapshot_entries(
    emu: Emulator, snapshot: int, scratch: int, size: int, first: str, next_entry: str,
) -> Iterator[bytes]:
    """按 Tool Help 的结构大小和独立游标取出 guest 条目。"""
    emu.write(scratch, DWORD.pack(size))
    first_api = emu.resolve("kernel32.dll", first)
    next_api = emu.resolve("kernel32.dll", next_entry)
    result = emu.call(first_api, snapshot, scratch)
    while result:
        yield emu.read(scratch, size)
        result = emu.call(next_api, snapshot, scratch)
    error = emu.call(emu.resolve("kernel32.dll", "GetLastError"))
    if error != 18:  # ERROR_NO_MORE_FILES
        raise WinEmuError(f"枚举快照失败，GetLastError={error:#010x}")


def show_processes(emu: Emulator, scratch: int) -> None:
    """配置两个虚拟进程并用真实 Windows 查询调用交叉读取它们。"""
    kernel = "kernel32.dll"
    guest_pid = emu.call(emu.resolve(kernel, "GetCurrentProcessId"))
    emu.configure_processes([
        VirtualProcess(6000, r"C:\demo\worker.exe", parent_pid=guest_pid, thread_ids=(6100, 6101)),
        VirtualProcess(6001, r"C:\demo\helper.exe", parent_pid=6000, thread_ids=(6102,)),
    ])

    snapshot_api = emu.resolve(kernel, "CreateToolhelp32Snapshot")
    close = emu.resolve(kernel, "CloseHandle")
    snapshot = emu.call(snapshot_api, 0x06, 0)  # TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD
    require_success(emu, int(snapshot != 0xFFFFFFFFFFFFFFFF), "CreateToolhelp32Snapshot")
    try:
        print("\n进程快照")
        for row in snapshot_entries(emu, snapshot, scratch, 568, "Process32FirstW", "Process32NextW"):
            (pid,) = DWORD.unpack_from(row, 8)
            (threads,) = DWORD.unpack_from(row, 28)
            (parent,) = DWORD.unpack_from(row, 32)
            image = row[44:564].decode("utf-16-le", errors="replace").split("\0", 1)[0]
            print(f"  PID {pid}, PPID {parent}, {threads} 个线程, {image}")
        for row in snapshot_entries(emu, snapshot, scratch, 28, "Thread32First", "Thread32Next"):
            (tid,) = DWORD.unpack_from(row, 8)
            (owner,) = DWORD.unpack_from(row, 12)
            print(f"  TID {tid} -> PID {owner}")
    finally:
        require_success(emu, emu.call(close, snapshot), "CloseHandle")

    enum_processes = emu.resolve("psapi.dll", "EnumProcesses")
    length = scratch + 768
    require_success(emu, emu.call(enum_processes, scratch, 256, length), "EnumProcesses")
    (size,) = DWORD.unpack(emu.read(length, DWORD.size))
    pids = [pid for (pid,) in DWORD.iter_unpack(emu.read(scratch, size))]
    print(f"psapi.dll!EnumProcesses -> {pids}")

    open_process = emu.resolve(kernel, "OpenProcess")
    query_image = emu.resolve(kernel, "QueryFullProcessImageNameW")
    handle = emu.call(open_process, 0x1000, 0, 6000)  # PROCESS_QUERY_LIMITED_INFORMATION
    require_success(emu, handle, "OpenProcess")
    try:
        emu.write(length, DWORD.pack(256))
        require_success(emu, emu.call(query_image, handle, 0, scratch, length), "QueryFullProcessImageNameW")
        (chars,) = DWORD.unpack(emu.read(length, DWORD.size))
        path = emu.read(scratch, chars * 2).decode("utf-16-le")
        print(f"kernel32.dll!QueryFullProcessImageNameW -> {path}")
    finally:
        require_success(emu, emu.call(close, handle), "CloseHandle")


def show_file(emu: Emulator, scratch: int) -> None:
    """用 Kernel32 打开文件，用 KernelBase 读取同一个 guest 句柄。"""
    path = r"C:\demo\readme.txt"
    emu.mount_file(path, b"hello from WinEmu")
    emu.write(scratch, (path + "\0").encode("utf-16-le"))
    output, count = scratch + 128, scratch + 256

    create = emu.resolve("kernel32.dll", "CreateFileW")
    read = emu.resolve("kernelbase.dll", "ReadFile")
    close = emu.resolve("kernel32.dll", "CloseHandle")
    handle = emu.call(create, scratch, 0x80000000, 1, 0, 3, 0, 0)  # GENERIC_READ, OPEN_EXISTING
    require_success(emu, int(handle != 0xFFFFFFFFFFFFFFFF), "CreateFileW")
    print(f"kernel32.dll!CreateFileW -> handle={handle:#x}")
    try:
        require_success(emu, emu.call(read, handle, output, 128, count, 0), "ReadFile")
        (size,) = DWORD.unpack(emu.read(count, DWORD.size))
        content = emu.read(output, size).decode("utf-8")
        print(f"kernelbase.dll!ReadFile -> {size} bytes, {content}")
    finally:
        closed = emu.call(close, handle)
        require_success(emu, closed, "CloseHandle")
        print(f"kernel32.dll!CloseHandle -> {closed}")


def show_signature(emu: Emulator, pe: Path, scratch: int) -> None:
    """查询样本实际签名，先获取大小再读回签名者信息。"""
    path = r"C:\demo\signed.exe"
    emu.mount_file(path, pe.read_bytes())
    emu.write(scratch, (path + "\0").encode("utf-16-le"))
    message_slot, size_slot = scratch + 128, scratch + 136

    query = emu.resolve("crypt32.dll", "CryptQueryObject")
    get_param = emu.resolve("crypt32.dll", "CryptMsgGetParam")
    close_message = emu.resolve("crypt32.dll", "CryptMsgClose")
    # CERT_QUERY_OBJECT_FILE、PKCS7_SIGNED_EMBED 和二进制格式。
    result = emu.call(query, 1, scratch, 1 << 10, 2, 0, 0, 0, 0, 0, message_slot, 0)
    require_success(emu, result, "CryptQueryObject")
    (message,) = POINTER.unpack(emu.read(message_slot, POINTER.size))
    print(f"crypt32.dll!CryptQueryObject -> {result}")
    try:
        # CMSG_SIGNER_INFO_PARAM 为 6。第一次探测缓冲区，第二次取数据。
        require_success(emu, emu.call(get_param, message, 6, 0, 0, size_slot), "CryptMsgGetParam")
        (size,) = DWORD.unpack(emu.read(size_slot, DWORD.size))
        signer_info = emu.allocate(size)
        try:
            require_success(
                emu, emu.call(get_param, message, 6, 0, signer_info, size_slot), "CryptMsgGetParam",
            )
            data = emu.read(signer_info, DWORD.unpack(emu.read(size_slot, DWORD.size))[0])
            (version,) = DWORD.unpack_from(data)
            print(f"crypt32.dll!CryptMsgGetParam -> {len(data)} bytes, signer version={version}")
        finally:
            emu.free(signer_info)
    finally:
        require_success(emu, emu.call(close_message, message), "CryptMsgClose")

    verify = emu.resolve("wintrust.dll", "WinVerifyTrust")
    action, file_info, trust_data = scratch + 256, scratch + 288, scratch + 352
    emu.write(action, WINTRUST_ACTION_GENERIC_VERIFY_V2.bytes_le)
    emu.write(file_info, WINTRUST_FILE_INFO.pack(WINTRUST_FILE_INFO.size, scratch, 0, 0))

    # 填写 Win64 WINTRUST_DATA，使用无界面、文件策略和离线验证选项。
    options = bytearray(88)
    pack_into("<I", options, 0, len(options))
    pack_into("<III4xQI", options, 24, 2, 0, 1, file_info, 1)  # UI_NONE, CHOICE_FILE, STATEACTION_VERIFY
    pack_into("<I", options, 72, 0x1010)  # CACHE_ONLY_URL_RETRIEVAL, REVOCATION_CHECK_NONE
    emu.write(trust_data, bytes(options))
    status = emu.call(verify, 0xFFFFFFFFFFFFFFFF, action, trust_data)
    detail = "（CERT_E_UNTRUSTEDROOT，guest ROOT 为空）" if status == 0x800B0109 else ""
    print(f"wintrust.dll!WinVerifyTrust(VERIFY) -> {status:#010x}{detail}")

    emu.write(trust_data + 48, pack("<I", 2))  # WTD_STATEACTION_CLOSE
    closed = emu.call(verify, 0xFFFFFFFFFFFFFFFF, action, trust_data)
    print(f"wintrust.dll!WinVerifyTrust(CLOSE) -> {closed:#010x}")
    if closed:
        raise WinEmuError(f"关闭 WinVerifyTrust 状态失败，返回 {closed:#010x}")


def main() -> None:
    """运行文件、签名及进程查询，默认读取 assets 中的已签名 DLL。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pe", type=Path, nargs="?", default=DEFAULT_PE, help="带内嵌签名的 EXE 或 DLL")
    args = parser.parse_args()
    if not args.pe.is_file():
        parser.error(f"找不到签名样本 {args.pe}")

    emu = Emulator(command_line=r"C:\demo\demo.exe")
    emu.configure_certificate_store("ROOT", ())
    scratch = emu.allocate(1024)
    try:
        show_file(emu, scratch)
        print(f"\nPE 样本 {args.pe.name}")
        show_signature(emu, args.pe, scratch)
        show_processes(emu, scratch)
    finally:
        emu.free(scratch)


if __name__ == "__main__":
    main()
