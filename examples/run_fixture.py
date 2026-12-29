"""驱动自编译的 Windows x64 多 DLL、多线程验收 EXE。"""

from pathlib import Path

import click

from winemu import CallContext, Emulator, Hive, WinEmuError
from winemu._diagnostics import diagnostic_options
from winemu._cli import report_failure, write_json_report

BUILD = Path(__file__).resolve().parents[1] / "build"
DEFAULT_EXE = BUILD / "fixtures" / "main.exe"
DEFAULT_REPORT = BUILD / "reports" / "fixture.json"


@click.command(help=__doc__)
@click.argument("exe_path", metavar="[EXE]", type=click.Path(path_type=Path, dir_okay=False), default=DEFAULT_EXE)
@click.option("-m", "--human", is_flag=True, help="在终端显示带颜色的结果。默认写入 build/reports/fixture.json")
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False), help="指定 JSON 报告路径")
@diagnostic_options(DEFAULT_REPORT)
def main(exe_path: Path, human: bool, report: Path | None) -> None:
    """配置程序预期的虚拟环境并记录 guest 执行结果。"""
    if not exe_path.is_file():
        message = f"找不到 EXE {exe_path}"
        if exe_path == DEFAULT_EXE:
            message += "。请先运行 uv run python scripts/build_fixtures.py"
        raise click.ClickException(message)

    emu = Emulator(
        environment={"MODE": "test"}, command_line="winemu fixture", current_directory=r"C:\assets",
    )
    emu.mount_file("data.bin", b"abcde")
    emu.set_registry(Hive.CURRENT_USER, r"Software\WinEmu", "Score", 23)

    @emu.hook_api("script-shim.dll", "Score")
    def score(ctx: CallContext) -> int:
        """读取六个 Win64 参数，为 caller 补充输出内存。"""
        malloc = emu.resolve("bridge.dll", "WinFixtureMalloc")
        ptr = ctx.call(malloc, 32)
        ctx.write(ptr, b"winemu")
        return sum(ctx.arg(i) for i in range(6))

    if report is None and not human:
        report = DEFAULT_REPORT
    try:
        exe = emu.load(exe_path)
        with emu.trace(limit=30_000) as capture:
            status = emu.run(exe)
    except WinEmuError as error:
        report_failure(error, report, human=human)
        raise click.ClickException(str(error)) from error
    events, dropped = emu.take_events()

    # 从同一次执行提取 guest 输出和计数，供终端和自动化读取。
    output = [event.data.decode("utf-8") for event in events if event.kind == "output" and event.data is not None]
    modules = [module.name for module in emu.modules]
    if report is not None:
        write_json_report(report, {
            "output": output, "modules": modules, "guest_instructions": len(capture.instructions),
            "events": len(events), "dropped_events": dropped, "exit_code": status,
        }, human=human)
    if human:
        for line in output:
            click.secho(line, fg="cyan")
        click.secho(f"modules {', '.join(modules)}", fg="magenta")
        click.echo(f"trace {len(capture.instructions)} events {len(events)} dropped {dropped}")
        click.secho(f"exit {status}", fg="green" if status == 42 else "red")
        if report is not None:
            click.echo(f"报告 {report}")
    if status != 42:
        click.echo(f"guest 退出码为 {status}，验收预期为 42", err=True)
        raise SystemExit(status or 1)


if __name__ == "__main__":
    main()
