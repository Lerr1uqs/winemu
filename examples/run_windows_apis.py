"""演示 WinEmu 的虚拟进程、文件句柄、PE 签名解析和信任验证。"""

from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from struct import Struct, pack, pack_into
from uuid import UUID

import click

from winemu import Emulator, VirtualProcess, WinEmuError
from winemu._diagnostics import diagnostic_options
from winemu._cli import echo_api, report_failure, write_json_report

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PE = ROOT / "assets" / "TestcaseCtfTuringSDK.dll"
DEFAULT_REPORT = ROOT / "build" / "reports" / "windows-apis.json"
WORKER_PID = 6000
DWORD = Struct("<I")
POINTER = Struct("<Q")
WINTRUST_FILE_INFO = Struct("<I4xQQQ")
WINTRUST_ACTION_GENERIC_VERIFY_V2 = UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee")


@dataclass(frozen=True)
class ProcessEntry:
    """从 PROCESSENTRY32W 读到的进程信息。"""

    pid: int
    parent_pid: int
    thread_count: int
    image: str


@dataclass(frozen=True)
class ThreadEntry:
    """从 THREADENTRY32 读到的线程归属。"""

    tid: int
    owner_pid: int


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


def query_processes(
    emu: Emulator, scratch: int,
) -> tuple[list[ProcessEntry], list[ThreadEntry], list[int], str]:
    """配置两个虚拟进程并用 Win32 接口交叉读取它们。"""
    kernel = "kernel32.dll"
    guest_pid = emu.call(emu.resolve(kernel, "GetCurrentProcessId"))
    emu.configure_processes([
        VirtualProcess(WORKER_PID, r"C:\demo\worker.exe", parent_pid=guest_pid, thread_ids=(6100, 6101)),
        VirtualProcess(6001, r"C:\demo\helper.exe", parent_pid=WORKER_PID, thread_ids=(6102,)),
    ])

    snapshot_api = emu.resolve(kernel, "CreateToolhelp32Snapshot")
    close = emu.resolve(kernel, "CloseHandle")
    snapshot = emu.call(snapshot_api, 0x06, 0)  # TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD
    require_success(emu, int(snapshot != 0xFFFFFFFFFFFFFFFF), "CreateToolhelp32Snapshot")
    processes = []
    thread_entries = []
    try:
        for row in snapshot_entries(emu, snapshot, scratch, 568, "Process32FirstW", "Process32NextW"):
            (pid,) = DWORD.unpack_from(row, 8)
            (threads,) = DWORD.unpack_from(row, 28)
            (parent,) = DWORD.unpack_from(row, 32)
            image = row[44:564].decode("utf-16-le", errors="replace").split("\0", 1)[0]
            processes.append(ProcessEntry(pid, parent, threads, image))
        for row in snapshot_entries(emu, snapshot, scratch, 28, "Thread32First", "Thread32Next"):
            (tid,) = DWORD.unpack_from(row, 8)
            (owner,) = DWORD.unpack_from(row, 12)
            thread_entries.append(ThreadEntry(tid, owner))
    finally:
        require_success(emu, emu.call(close, snapshot), "CloseHandle")

    enum_processes = emu.resolve("psapi.dll", "EnumProcesses")
    length = scratch + 768
    require_success(emu, emu.call(enum_processes, scratch, 256, length), "EnumProcesses")
    (size,) = DWORD.unpack(emu.read(length, DWORD.size))
    pids = [pid for (pid,) in DWORD.iter_unpack(emu.read(scratch, size))]

    open_process = emu.resolve(kernel, "OpenProcess")
    query_image = emu.resolve(kernel, "QueryFullProcessImageNameW")
    handle = emu.call(open_process, 0x1000, 0, WORKER_PID)  # PROCESS_QUERY_LIMITED_INFORMATION
    require_success(emu, handle, "OpenProcess")
    try:
        emu.write(length, DWORD.pack(256))
        require_success(emu, emu.call(query_image, handle, 0, scratch, length), "QueryFullProcessImageNameW")
        (chars,) = DWORD.unpack(emu.read(length, DWORD.size))
        path = emu.read(scratch, chars * 2).decode("utf-16-le")
    finally:
        require_success(emu, emu.call(close, handle), "CloseHandle")
    return processes, thread_entries, pids, path


def query_file(emu: Emulator, scratch: int) -> tuple[int, int, str, int]:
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
    try:
        require_success(emu, emu.call(read, handle, output, 128, count, 0), "ReadFile")
        (size,) = DWORD.unpack(emu.read(count, DWORD.size))
        content = emu.read(output, size).decode("utf-8")
    finally:
        closed = emu.call(close, handle)
        require_success(emu, closed, "CloseHandle")
    return handle, size, content, closed


def query_signature(emu: Emulator, pe: Path, scratch: int) -> tuple[int, int, int, int, int]:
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

    emu.write(trust_data + 48, pack("<I", 2))  # WTD_STATEACTION_CLOSE
    closed = emu.call(verify, 0xFFFFFFFFFFFFFFFF, action, trust_data)
    if closed:
        raise WinEmuError(f"关闭 WinVerifyTrust 状态失败，返回 {closed:#010x}")
    return result, len(data), version, status, closed


@click.command(help=__doc__)
@click.argument("pe", type=click.Path(path_type=Path, exists=True, dir_okay=False), default=DEFAULT_PE)
@click.option("-m", "--human", is_flag=True, help="在终端显示带颜色的结果。默认写入 build/reports/windows-apis.json")
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False), help="指定 JSON 报告路径")
@diagnostic_options(DEFAULT_REPORT)
def main(pe: Path, human: bool, report: Path | None) -> None:
    """运行文件、签名及进程查询，默认读取 assets 中的已签名 DLL。"""
    emu = Emulator(command_line=r"C:\demo\demo.exe")
    emu.configure_certificate_store("ROOT", ())
    scratch = emu.allocate(1024)
    if report is None and not human:
        report = DEFAULT_REPORT
    try:
        handle, bytes_read, content, file_closed = query_file(emu, scratch)
        query_result, signer_size, signer_version, trust_status, trust_closed = query_signature(emu, pe, scratch)
        processes, threads, pids, image_path = query_processes(emu, scratch)
    except WinEmuError as error:
        report_failure(error, report, human=human)
        raise click.ClickException(str(error)) from error
    finally:
        emu.free(scratch)

    if report is not None:
        events, dropped = emu.take_events()
        write_json_report(report, {
            "file": {"handle": handle, "bytes_read": bytes_read, "content": content, "close_result": file_closed},
            "signature": {
                "sample": pe.name, "query_result": query_result, "signer_info_bytes": signer_size,
                "signer_version": signer_version, "trust_status": trust_status, "close_status": trust_closed,
            },
            "processes": [asdict(process) for process in processes],
            "threads": [asdict(thread) for thread in threads],
            "enum_process_ids": pids,
            "queried_image": {"pid": WORKER_PID, "path": image_path},
            "apis": list(dict.fromkeys(event.name for event in events if event.kind == "api" and event.name)),
            "dropped_events": dropped,
        }, human=human)
    if not human:
        return

    # 终端输出按演示步骤展示，用十六进制保留 Windows 状态码。
    echo_api("kernel32.dll!CreateFileW", f"handle={handle:#x}")
    echo_api("kernelbase.dll!ReadFile", f"{bytes_read} bytes, {content}")
    echo_api("kernel32.dll!CloseHandle", str(file_closed))
    click.secho(f"\nPE 样本 {pe.name}", fg="magenta")
    echo_api("crypt32.dll!CryptQueryObject", str(query_result))
    echo_api("crypt32.dll!CryptMsgGetParam", f"{signer_size} bytes, signer version={signer_version}")
    detail = "（CERT_E_UNTRUSTEDROOT，guest ROOT 为空）" if trust_status == 0x800B0109 else ""
    echo_api("wintrust.dll!WinVerifyTrust(VERIFY)", f"{trust_status:#010x}{detail}")
    echo_api("wintrust.dll!WinVerifyTrust(CLOSE)", f"{trust_closed:#010x}")
    click.secho("\n进程快照", fg="magenta")
    for process in processes:
        click.echo(f"  PID {process.pid}, PPID {process.parent_pid}, {process.thread_count} 个线程, {process.image}")
    for thread in threads:
        click.echo(f"  TID {thread.tid} -> PID {thread.owner_pid}")
    echo_api("psapi.dll!EnumProcesses", str(pids))
    echo_api("kernel32.dll!QueryFullProcessImageNameW", image_path)
    if report is not None:
        click.echo(f"报告 {report}")


if __name__ == "__main__":
    main()
