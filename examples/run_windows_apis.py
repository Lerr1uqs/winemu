"""演示 WinEmu 的文件句柄、PE 签名解析和文件信任验证。"""

import argparse
from pathlib import Path
from struct import Struct, pack, pack_into
from uuid import UUID

from winemu import Emulator, WinEmuError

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
    """运行两条演示链路，默认读取 assets 中的已签名测试 DLL。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pe", type=Path, nargs="?", default=DEFAULT_PE, help="带内嵌签名的 EXE 或 DLL")
    args = parser.parse_args()
    if not args.pe.is_file():
        parser.error(f"找不到签名样本 {args.pe}")

    emu = Emulator()
    emu.configure_certificate_store("ROOT", ())
    scratch = emu.allocate(512)
    try:
        show_file(emu, scratch)
        print(f"\nPE 样本 {args.pe.name}")
        show_signature(emu, args.pe, scratch)
    finally:
        emu.free(scratch)


if __name__ == "__main__":
    main()
