"""验证 Turing SDK DLL 的初始化、工厂导出及 item 的 Win32 API 依赖。"""

from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import struct
import subprocess
from typing import Literal
from uuid import UUID

import click

from winemu import DEFAULT_BUDGET, Emulator, FileSystem, GuestSnapshot, Module, WinEmuError
from winemu._diagnostics import diagnostic_options
from winemu._cli import echo_api, echo_guest, report_failure, write_json_report
from winemu._native_heap import HeapEvidence, heap_evidence
from winemu.system_libraries import AssetError

# 同时支持仓库脚本入口和 python -m cases.turing_sdk。
if __package__:
    from ._turing_environment import Import, MissingImport, TuringGuestFactory
else:
    from _turing_environment import Import, MissingImport, TuringGuestFactory

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "assets" / "TestcaseCtfTuringSDK.dll"
REPORTS = ROOT / "build" / "reports"
FACTORY_IID = UUID("2aee0867-3819-4edb-b2e6-5c0a429ee887").bytes_le


ITEM_TABLE_RVA = 0x1B1BF8
# 模块审计会读取完整的系统 DLL，需要比一般查询更长的用户态指令窗口。
ITEM_BUDGETS = {3077: 3_000_000_000}
DEVICE_STATUS_APIS = frozenset(
    (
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
    )
)


@dataclass(frozen=True)
class ItemResult:
    """记录一次 callback 的 Win32 依赖和退出状态。"""

    item: int
    status: Literal["returned", "missing_api", "guest_error"]
    apis: list[str]
    device_api_results: dict[str, list[int]]
    native_heap: HeapEvidence
    output_length: int | None = None
    missing: str | None = None
    error: str | None = None
    guest: GuestSnapshot | None = None
    dropped_events: int = 0
    fast_fail_reason: int | None = None


@dataclass(frozen=True)
class FactoryResult:
    """记录一次工厂导出调用的输入分支和实际返回。"""

    label: str
    symbol: str | int
    status: int
    object_address: int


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


def audit_item(emu: Emulator, item: int, entry: tuple[int, int]) -> ItemResult:
    """调用真实 item 回调，保留 API 轨迹和退出状态。"""
    emu.take_events()
    function, invoke = entry
    # x64 MSVC 使用 RDX 指向 32 字节 std::string 的隐藏返回区。
    output = emu.allocate(32)
    status: Literal["returned", "missing_api", "guest_error"] = "returned"
    missing = None
    error = None
    guest = None
    with emu.trace(limit=200_000) as trace:
        try:
            if (
                emu.call(invoke, function, output, budget=ITEM_BUDGETS.get(item, DEFAULT_BUDGET))
                != output
            ):
                raise WinEmuError("回调没有返回 std::string 的返回区地址")
        except MissingImport as failure:
            status, missing, error = "missing_api", failure.api, str(failure)
            guest = GuestSnapshot.from_error(failure)
        except WinEmuError as failure:
            status, error = "guest_error", str(failure)
            guest = GuestSnapshot.from_error(failure)
    events, dropped = emu.take_events()
    evidence = heap_evidence(emu, trace.instructions, events, emu.native_heap_asset)
    evidence["dropped_instructions"] = trace.dropped
    if (
        item == 3014
        and status == "returned"
        and (trace.dropped or dropped or not evidence["native_heap_executed"])
    ):
        status, error = "guest_error", "item 3014 缺少完整的原生堆分配和释放记录"
    apis = list(dict.fromkeys(event.name for event in events if event.kind == "api" and event.name))
    device_results: dict[str, list[int]] = {}
    fast_fail = next((event.value for event in events if event.kind == "fast_fail"), None)
    for event in events:
        if event.name is None or event.value is None:
            continue
        if (
            event.kind == "api_returned"
            and event.name in DEVICE_STATUS_APIS
            or event.kind == "provider_status"
            and event.name.startswith("tpm2!")
        ):
            device_results.setdefault(event.name, []).append(event.value)
    return ItemResult(
        item=item,
        status=status,
        apis=apis,
        device_api_results=device_results,
        missing=missing,
        error=error,
        guest=guest,
        dropped_events=dropped,
        fast_fail_reason=fast_fail,
        native_heap=evidence,
        output_length=struct.unpack("<Q", emu.read(output + 16, 8))[0]
        if status == "returned"
        else None,
    )


def audit_items(
    factory: TuringGuestFactory,
    *,
    item: int | None = None,
    show_progress: bool = True,
) -> list[ItemResult]:
    """运行指定 item，或用独立 guest 遍历实际注册的全部 item。"""
    initial, reference = factory.create()
    initial.initialize()
    entries = item_functions(initial, reference)
    if item is not None:
        if item not in entries:
            raise click.BadParameter(f"SDK 没有注册 item {item}", param_hint="--item")
        return [audit_item(initial, item, entries[item])]

    results = []
    for identifier in sorted(entries):
        emu, module = factory.create()
        emu.initialize()
        result = audit_item(emu, identifier, item_functions(emu, module)[identifier])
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
    if result.guest is not None:
        echo_guest(result.guest)


def show_item(result: ItemResult) -> None:
    """在终端列出一次回调实际命中的 API 及已采集的设备返回值。"""
    echo_item_status(result)
    if result.apis:
        click.echo("调用的 API（按首次出现顺序）")
        for api in result.apis:
            values = result.device_api_results.get(api, [])
            echo_api(api, ", ".join(f"{value:#x}" for value in values), indent="  ")
    for name, values in result.device_api_results.items():
        if name not in result.apis:
            echo_api(name, ", ".join(f"{value:#x}" for value in values), indent="  ")
    if result.dropped_events:
        click.secho(f"丢弃事件 {result.dropped_events} 条", fg="yellow")
    click.echo("原生堆入口")
    for name, binding in result.native_heap["bindings"].items():
        if binding["executed"]:
            echo_api(name, f"{binding['module']} {binding['address']:#x}", indent="  ")


def present_audit(
    results: list[ItemResult],
    report: Path | None,
    *,
    human: bool,
    context: Mapping[str, object],
) -> None:
    """把同一份审计结果写入 JSON 文件或显示在终端。"""
    counts = Counter(item.status for item in results)
    missing = Counter(item.missing for item in results if item.missing is not None)
    if report is not None:
        write_json_report(
            report,
            {
                **context,
                "total_items": len(results),
                "returned_validation": "callback ABI",
                "native_pointer_codec": True,
                "counts": counts,
                "first_missing_apis": missing,
                "items": [
                    {
                        key: value
                        for key, value in asdict(item).items()
                        if key != "guest" or value is not None
                    }
                    for item in results
                ],
            },
            human=human,
        )
    if not human:
        return

    click.echo(
        f"共 {len(results)} 项，正常返回 {counts['returned']}，"
        f"缺少 API {counts['missing_api']}，其他执行错误 {counts['guest_error']}"
    )
    for api, occurrences in sorted(missing.items(), key=lambda entry: (-entry[1], entry[0])):
        click.echo(f"  {occurrences:3}  {api}")
    if report is not None:
        click.echo(f"报告 {report}")


def turing_report_path(options: Mapping[str, object]) -> Path:
    """返回当前子命令将使用的默认报告路径。"""
    item = options.get("item")
    if options.get("items"):
        stem = "turing-items"
    elif item is not None:
        stem = f"turing-item-{item}"
    else:
        stem = "turing-factory"
    suffix = "-raw" if options.get("raw_system32") else ""
    return REPORTS / f"{stem}{suffix}.json"


@click.command(help=__doc__)
@click.option(
    "--dll",
    type=click.Path(path_type=Path, dir_okay=False),
    default=DEFAULT_DLL,
    show_default=True,
)
@click.option(
    "--occupy-with",
    type=click.Path(path_type=Path, dir_okay=False),
    help="先加载该 DLL，以验证重定位",
)
@click.option("--base", help="指定 DLL 装载基址，支持十进制和 0x 十六进制")
@click.option("--items", is_flag=True, help="逐项审计 DLL 注册的全部 item")
@click.option("--item", type=int, help="只执行指定的 item 并记录 API 调用")
@click.option(
    "--report",
    type=click.Path(path_type=Path, dir_okay=False),
    help="指定 JSON 报告路径",
)
@click.option(
    "--system32",
    type=click.Path(path_type=Path, file_okay=False),
    help="提供 Windows x64 系统库",
)
@click.option("--native-heap", is_flag=True, hidden=True, expose_value=False)
@click.option("--raw-system32", is_flag=True, help="直接装载系统依赖和执行回调，无用例 API 回调")
@click.option(
    "--host-exe", type=click.Path(dir_okay=False, path_type=Path), help="覆盖内置会话主映像"
)
@click.option(
    "--filesystem",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="挂载 YAML 配置的 guest 文件",
)
@click.option(
    "-m",
    "--human",
    is_flag=True,
    help="在终端显示带颜色的结果。默认将 JSON 写入 build/reports",
)
@diagnostic_options(turing_report_path)
def main(
    dll: Path,
    occupy_with: Path | None,
    base: str | None,
    items: bool,
    item: int | None,
    report: Path | None,
    system32: Path | None,
    raw_system32: bool,
    host_exe: Path | None,
    filesystem: Path | None,
    human: bool,
) -> None:
    """从 PE 装载运行到工厂返回，可选验证首选基址冲突。"""
    if items and item is not None:
        raise click.UsageError("--items 和 --item 只能选一个")
    try:
        image_base = int(base, 0) if base is not None else None
    except ValueError as error:
        raise click.BadParameter("需要十进制或 0x 十六进制整数", param_hint="--base") from error

    try:
        tree = FileSystem.from_yaml(filesystem) if filesystem is not None else None
        factory = TuringGuestFactory(
            dll=dll,
            imports=tuple(pe_imports(dll)),
            occupant=occupy_with,
            system32=system32,
            raw_system32=raw_system32,
            host_exe=host_exe,
            base=image_base,
            filesystem=tree,
        )
    except (OSError, ValueError) as error:
        raise click.ClickException(str(error)) from error
    if report is None and not human:
        report = turing_report_path({"items": items, "item": item, "raw_system32": raw_system32})
    context = {
        "raw_system32": raw_system32,
        "host_exe": str(host_exe) if raw_system32 and host_exe is not None else None,
        "embedded_host": raw_system32 and host_exe is None,
    }
    if items or item is not None:
        try:
            results = audit_items(factory, item=item, show_progress=human)
        except (AssetError, OSError, ValueError, WinEmuError) as error:
            report_failure(error, report, human=human, context=context)
            raise click.ClickException(str(error)) from error
        if item is not None and human:
            show_item(results[0])
        present_audit(
            results,
            report,
            human=human,
            context=context,
        )
        failed = sum(result.status != "returned" for result in results)
        if failed:
            raise click.ClickException(f"{failed} 项回调执行失败")
        return

    try:
        emu, module = factory.create()
        with emu.trace(module.base, module.base + module.size, limit=200_000) as trace:
            emu.initialize()
            calls = verify_factory(emu, module)
    except (AssetError, OSError, ValueError, WinEmuError) as error:
        report_failure(error, report, human=human, context=context)
        raise click.ClickException(str(error)) from error
    if report is not None:
        write_json_report(
            report,
            {
                **context,
                "module": module.name,
                "base": module.base,
                "initialized": True,
                "native_pointer_codec": True,
                "factory_calls": [asdict(call) for call in calls],
                "guest_instructions": len(trace.instructions),
                "dropped_instructions": trace.dropped,
            },
            human=human,
        )
    if human:
        click.secho(f"{module.name}  base={module.base:#x}  TLS 和 DllMain 初始化成功", fg="green")
        for call in calls:
            echo_api(call.label, f"status={call.status}  object={call.object_address:#x}")
        click.echo(f"guest 指令 {len(trace.instructions)}，超出追踪限额 {trace.dropped}")
        if report is not None:
            click.echo(f"报告 {report}")


if __name__ == "__main__":
    main()
