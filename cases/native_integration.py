"""运行 Windows x64 集成 DLL，记录通过真实 ntdll 到达的服务。"""

from dataclasses import asdict, dataclass
from pathlib import Path

import click

from winemu import Emulator, Hive, WinEmuError
from winemu._cli import echo_api, report_failure, write_json_report
from winemu._diagnostics import diagnostic_options
from winemu.system_libraries import AssetError, configured_system32

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "build" / "fixtures" / "native_integration.dll"
DEFAULT_REPORT = ROOT / "build" / "reports" / "native-integration.json"
EXPORTS = ("TestMemory", "TestSystem", "TestRegistry", "TestFiles", "TestClock", "TestThread")


@dataclass(frozen=True)
class ServiceEvent:
    """真实 ntdll 导出发起的 NT 系统调用。"""

    name: str
    address: int
    status: int


@dataclass(frozen=True)
class CaseResult:
    """DLL 验收导出的结果及其实际 syscall 记录。"""

    export: str
    result: int
    syscalls: list[ServiceEvent]


def run(system32: Path, dll: Path, *, fault: bool = False) -> list[CaseResult]:
    """预置虚拟文件和注册表，调用独立的 DLL 子用例。"""
    emu = Emulator()
    emu.enable_native_heap(system32)
    emu.mount_file(r"C:\winemu-integration.bin", b"abcde")
    emu.set_registry(Hive.LOCAL_MACHINE, r"Software\WinEmu\Integration", "Value", 19)
    module = emu.load(dll)
    if fault:
        emu.call(emu.resolve(module, "DebugEntry"), 0)
        raise WinEmuError("故障样本意外正常返回")
    emu.take_events()
    ntdll = next(item for item in emu.modules if item.name == "ntdll.dll")
    results: list[CaseResult] = []
    for export in EXPORTS:
        result = emu.call(emu.resolve(module, export))
        events, dropped = emu.take_events()
        services = [
            ServiceEvent(event.name, event.address, event.value)
            for event in events
            if event.kind == "syscall"
            and event.name is not None
            and event.address is not None
            and event.value is not None
            and ntdll.base <= event.address < ntdll.base + ntdll.size
        ]
        if dropped or not services:
            raise WinEmuError(f"{export} 缺少完整的 ntdll syscall 记录")
        results.append(CaseResult(export, result, services))
    return results


@click.command(help=__doc__)
@click.option("--dll", type=click.Path(path_type=Path, dir_okay=False), default=DEFAULT_DLL)
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False))
@click.option("--fault", is_flag=True, help="触发预期的无效读取，展示 guest 失败现场")
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False))
@click.option("-m", "--human", is_flag=True, help="在终端显示验收结果")
@diagnostic_options(DEFAULT_REPORT)
def main(dll: Path, system32: Path | None, fault: bool, report: Path | None, human: bool) -> None:
    """执行子用例并按相同记录生成 JSON 或终端视图。"""
    if not dll.is_file():
        raise click.BadParameter("先使用 scripts/build_fixtures.py 构建 DLL", param_hint="--dll")
    system32 = configured_system32(system32)
    if system32 is None:
        raise click.BadParameter("需要包含原生堆 DLL 的 System32", param_hint="--system32")
    target = report if human else (report or DEFAULT_REPORT)
    try:
        results = run(system32, dll, fault=fault)
    except (AssetError, ValueError, OSError, WinEmuError) as error:
        report_failure(error, target, human=human)
        raise click.ClickException(str(error)) from error

    passed = all(item.result == 0 for item in results)
    services = sorted({event.name for item in results for event in item.syscalls})
    if target is not None:
        write_json_report(
            target,
            {
                "dll": dll.name,
                "passed": passed,
                "syscalls": services,
                "cases": [asdict(item) for item in results],
            },
            human=human,
        )
    if human:
        for item in results:
            click.secho(f"{item.export}  {item.result}", fg="green" if item.result == 0 else "red")
            for event in item.syscalls:
                echo_api(event.name, f"NTSTATUS={event.status:#010x}", indent="  ")
        click.echo(f"{len(results)} 个子用例，命中 {len(services)} 个不同 syscall")
    if not passed:
        raise click.ClickException("集成 DLL 有子用例失败")


if __name__ == "__main__":
    main()
