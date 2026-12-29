"""验证真实 Windows 系统库完成堆分配、读写和释放。"""

from pathlib import Path

import click

from winemu import Emulator, WinEmuError
from winemu._diagnostics import diagnostic_options
from winemu._cli import echo_api, report_failure, write_json_report
from winemu._native_heap import heap_evidence
from winemu.system_libraries import AssetError, configured_system32

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXE = ROOT / "build" / "fixtures" / "native_heap.exe"
DEFAULT_REPORT = ROOT / "build" / "reports" / "native-heap.json"


@click.command(help=__doc__)
@click.option(
    "--system32",
    type=click.Path(path_type=Path, file_okay=False, exists=True),
    help="同一份 Windows x64 System32",
)
@click.option(
    "--exe",
    type=click.Path(path_type=Path, dir_okay=False),
    default=DEFAULT_EXE,
    show_default=True,
)
@click.option(
    "--report",
    type=click.Path(path_type=Path, dir_okay=False),
    help="指定 JSON 报告路径",
)
@click.option("-m", "--human", is_flag=True, help="在终端显示带颜色的结果")
@diagnostic_options(DEFAULT_REPORT)
def main(system32: Path | None, exe: Path, report: Path | None, human: bool) -> None:
    """运行 fixture 并检查真实 ntdll 堆入口和 syscall 执行记录。"""
    if not exe.is_file():
        raise click.BadParameter(
            "找不到 PE。先运行 uv run python scripts/build_fixtures.py",
            param_hint="--exe",
        )
    directory = configured_system32(system32)
    if directory is None:
        raise click.BadParameter("需要已验证的 Windows 系统库", param_hint="--system32")

    emu = Emulator()
    try:
        asset = emu.enable_native_heap(directory)
        bootstrap, bootstrap_dropped = emu.take_events()
        fixture = emu.load(exe)
        with emu.trace(limit=200_000) as trace:
            status = emu.run(fixture)
        events, dropped = emu.take_events()
    except (AssetError, OSError, ValueError, WinEmuError) as error:
        report_failure(error, report if human else (report or DEFAULT_REPORT), human=human)
        raise click.ClickException(str(error)) from error

    evidence = heap_evidence(emu, trace.instructions, events, asset)
    ntdll = next(module for module in emu.modules if module.name == "ntdll.dll")
    page_service = any(
        event.kind == "syscall"
        and event.name == "NtAllocateVirtualMemory"
        and event.value == 0
        and event.address is not None
        and ntdll.base <= event.address < ntdll.base + ntdll.size
        for event in events
    )
    passed = (
        status == 0
        and evidence["native_heap_executed"]
        and page_service
        and not (trace.dropped or dropped)
    )
    if report is not None or not human:
        write_json_report(
            report or DEFAULT_REPORT,
            {
                **evidence,
                "fixture": fixture.name,
                "exit_code": status,
                "passed": passed,
                "dropped_events": dropped,
                "dropped_instructions": trace.dropped,
                "bootstrap_syscalls": [
                    event.name for event in bootstrap if event.kind == "syscall"
                ],
                "bootstrap_dropped_events": bootstrap_dropped,
            },
            human=human,
        )
    if human:
        for name, binding in evidence["bindings"].items():
            echo_api(
                name,
                f"{binding['module']} {binding['address']:#x}，执行 {binding['executed']}",
            )
        for event in evidence["syscalls"]:
            echo_api(
                event["service"],
                f"RIP={event['address']:#x}，NTSTATUS={event['status']:#010x}",
            )
        click.secho(f"{fixture.name} 退出码 {status}", fg="green" if passed else "red")
        if report is not None:
            click.echo(f"报告 {report}")
    if not passed:
        raise click.ClickException("原生堆验收缺少真实执行证据或 fixture 执行失败")


if __name__ == "__main__":
    main()
