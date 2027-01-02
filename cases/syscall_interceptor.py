"""用同一个原版 NT 导出验证 syscall 接管与内置回落。"""

from pathlib import Path
from struct import pack, unpack

import click

from winemu import Emulator, Interceptor, SyscallContext, WinEmuError
from winemu._cli import echo_api, report_failure, write_json_report
from winemu._diagnostics import diagnostic_options
from winemu.system_libraries import AssetError

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT = ROOT / "build" / "reports" / "syscall-interceptor.json"


@Interceptor.syscall("NtQueryPerformanceCounter")
def fixture_counter(context: SyscallContext, counter: int, frequency: int) -> bool:
    """只替换查询频率的调用，其余请求交给内置虚拟时钟。"""
    if frequency == 0:
        return False
    context.write(counter, pack("<Q", 1234))
    context.write(frequency, pack("<Q", 5678))
    context.set_retval(0)
    return True


@click.command(help=__doc__)
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False, exists=True))
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False))
@click.option("-m", "--human", is_flag=True, help="显示终端结果。")
@diagnostic_options(DEFAULT_REPORT)
def main(system32: Path | None, report: Path | None, human: bool) -> None:
    """验收原版 thunk 上的回调回复、内置结果与来源事件。"""
    destination = report or (None if human else DEFAULT_REPORT)
    try:
        emu = Emulator(system32=system32)
        emu.interceptor.register([fixture_counter])
        output = emu.allocate(16)
        address = emu.resolve("ntdll.dll", "NtQueryPerformanceCounter")
        emu.take_events()
        replaced = emu.call(address, output, output + 8)
        counter, frequency = unpack("<QQ", emu.read(output, 16))
        fallback = emu.call(address, output, 0)
        events, dropped = emu.take_events()
    except (AssetError, OSError, WinEmuError) as error:
        report_failure(error, destination, human=human)
        raise click.ClickException(str(error)) from error

    kinds = [event.kind for event in events if event.name == "NtQueryPerformanceCounter"]
    passed = (
        (replaced, fallback, counter, frequency) == (0, 0, 1234, 5678)
        and kinds == ["syscall_intercepted", "syscall"]
        and dropped == 0
    )
    if destination is not None:
        write_json_report(
            destination,
            {
                "system32": str(emu.system32),
                "replacement_status": replaced,
                "fallback_status": fallback,
                "counter": counter,
                "frequency": frequency,
                "events": kinds,
                "passed": passed,
            },
            human=human,
        )
    if human:
        echo_api("NtQueryPerformanceCounter", f"脚本 {replaced:#x}，内置 {fallback:#x}")
    if not passed:
        raise click.ClickException("syscall 拦截结果与预期不一致")


if __name__ == "__main__":
    main()
