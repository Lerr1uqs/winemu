"""运行 SelfTestcaseProjectQm.dll 的实际导出并记录环境缺口。"""

from collections import Counter
from functools import partial
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import CalledProcessError
from typing import TypedDict

import click

from winemu import DEFAULT_BUDGET, Emulator, Module, WinEmuError
from winemu._cli import failure_payload, write_json_report
from winemu.system_libraries import AssetError, configured_system32

if __package__:
    from ._turing_environment import MissingImport, TuringGuestFactory
    from .turing_sdk import pe_imports
else:
    from _turing_environment import MissingImport, TuringGuestFactory
    from turing_sdk import pe_imports

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DLL = ROOT / "assets" / "SelfTestcaseProjectQm.dll"
DEFAULT_REPORT = ROOT / "build" / "reports" / "self-testcase-qm.json"
EXPORTS = ("a", "a1", "a2", "b", "c", "d", "e", "m", "n", "z")


class ApiEvidence(TypedDict):
    """按执行记录的 API 频次和末尾调用序列。"""

    api_calls: dict[str, int]
    last_apis: list[str]
    native_calls: dict[str, list[int]]
    load_failures: dict[str, int]
    dropped_events: int


class QmReport(TypedDict):
    """当前输入、直接装载结果和逐项执行记录。"""

    sample: str
    sample_sha256: str
    native_heap: bool
    system32: str | None
    static_imports: int
    ordinal_imports: int
    default_resolved_imports: int
    settle_ms: int
    instruction_budget: int
    baseline: list[dict[str, object]]
    results: list[dict[str, object]]


class QmCase:
    """共用 CRT 兼容环境，逐个在新 guest 内调用 QM 导出。"""

    def __init__(self, factory: TuringGuestFactory, settle_ms: int, budget: int) -> None:
        """保存测试 DLL、导入表和本次运行的系统库选择。"""
        self._factory = factory
        self._settle_ms = settle_ms
        self._budget = budget

    @staticmethod
    def _events(emu: Emulator) -> ApiEvidence:
        """按调用入口统计覆盖并保留首个缺失 API 之前的顺序。"""
        events, dropped = emu.take_events()
        names = [event.name for event in events if event.kind == "api" and event.name]
        native_calls: dict[str, list[int]] = {}
        load_failures: dict[str, int] = {}
        for event in events:
            if event.name is None or event.value is None:
                continue
            if event.kind == "syscall":
                native_calls.setdefault(event.name, []).append(event.value)
            elif event.kind == "provider_status" and event.name.startswith("loader!"):
                load_failures[event.name.removeprefix("loader!")] = event.value
        return {
            "api_calls": dict(Counter(names)),
            "last_apis": names[-16:],
            "native_calls": native_calls,
            "load_failures": load_failures,
            "dropped_events": dropped,
        }

    def run(self, names: tuple[str, ...]) -> QmReport:
        """记录默认装载以及配置 guest 后的逐项执行结果。"""
        dll = self._factory.dll
        system32 = self._factory.system32
        direct = Emulator()
        resolved_count = 0
        for library, symbol in self._factory.imports:
            try:
                direct.resolve(library, symbol)
            except WinEmuError:
                continue
            resolved_count += 1
        baseline = []
        for directory in dict.fromkeys((None, system32)):
            emu = Emulator(system32=directory)
            result: dict[str, object] = {
                "system32": str(directory) if directory else None,
                "phase": "load",
            }
            try:
                emu.load(dll, initialize=False)
                result.update(
                    phase="initialize", mapped_modules=[module.name for module in emu.modules]
                )
                emu.initialize(budget=self._budget)
                result["status"] = "initialized"
            except WinEmuError as error:
                result.update(failure_payload(error))
                result["status"] = "error"
            baseline.append(result)
        return {
            "sample": str(dll),
            "sample_sha256": sha256(dll.read_bytes()).hexdigest(),
            "native_heap": self._factory.native_heap,
            "system32": str(system32) if system32 else None,
            "static_imports": len(self._factory.imports),
            "ordinal_imports": sum(isinstance(s, int) for _, s in self._factory.imports),
            "default_resolved_imports": resolved_count,
            "settle_ms": self._settle_ms,
            "instruction_budget": self._budget,
            "baseline": baseline,
            "results": [self._run_export(name) for name in names],
        }

    def _run_export(self, name: str) -> dict[str, object]:
        """把进程装载、DllMain 以及导出停点的证据写到同一条结果。"""
        ordinal = EXPORTS.index(name) + 1
        result: dict[str, object] = {"export": name, "ordinal": ordinal}
        phase = "load"
        emu: Emulator | None = None
        try:
            emu, module = self._factory.create()
            emu.take_events()
            phase = "initialize"
            emu.initialize(budget=self._budget)
            result["initialize"] = self._events(emu)
            phase = "export"
            address = emu.resolve(module, name)
            if address != emu.resolve(module, ordinal):
                raise WinEmuError(f"导出 {name} 的序号 {ordinal} 映射错误")
            result["output"] = self._invoke(emu, module, name, address)
            if name in ("a", "a1", "a2") and self._settle_ms:
                # Sleep 推进 guest 时钟，允许导出启动的工作线程继续执行。
                result["export_execution"] = self._events(emu)
                phase = "background"
                emu.call(emu.resolve("kernel32.dll", "Sleep"), self._settle_ms, budget=self._budget)
            result["status"] = "returned"
        except WinEmuError as error:
            result.update(failure_payload(error))
            result.update(status="missing_api" if isinstance(error, MissingImport) else "error")
            if isinstance(error, MissingImport):
                result["missing"] = error.api
        result["phase"] = phase
        if emu is not None:
            result.update(self._events(emu))
        return result

    def _invoke(self, emu: Emulator, module: Module, name: str, address: int) -> dict[str, object]:
        """用合成输入调用实际导出，检查固定输出和返回缓冲区的结束位置。"""
        call = partial(emu.call, budget=self._budget)
        if name == "e":
            version = emu.read(call(address), 9)
            if version != b"5.1.3.16\0":
                raise WinEmuError("版本导出的字符串与当前样本不匹配")
            # 核对同一个 DLL 的 RT_VERSION，审计真实资源查找和查询后的数据指针。
            scratch = emu.allocate(512)
            name = module.path.name if module.path else module.name
            filename = rf"C:\winemu\{name}".encode() + b"\0"
            emu.write(scratch, filename)
            size = call(emu.resolve("version.dll", "GetFileVersionInfoSizeA"), scratch, 0)
            if not size:
                raise WinEmuError("无法从 guest 挂载的 DLL 取得版本资源")
            block = emu.allocate(size)
            read = emu.resolve("version.dll", "GetFileVersionInfoA")
            query = emu.resolve("version.dll", "VerQueryValueA")
            emu.write(scratch + 256, b"\\\0")
            if not call(read, scratch, 0, size, block) or not call(
                query,
                block,
                scratch + 256,
                scratch + 264,
                scratch + 272,
            ):
                raise WinEmuError("无法查询 DLL 的 VS_FIXEDFILEINFO")
            (fixed,) = unpack("<Q", emu.read(scratch + 264, 8))
            signature, _, ms, ls = unpack("<4I", emu.read(fixed, 16))
            if signature != 0xFEEF04BD or (ms, ls) != (0x00050001, 0x00030010):
                raise WinEmuError("版本资源中的文件版本与 e 的返回值不匹配")
            return {"version": version[:-1].decode("ascii"), "version_resource_matches": True}

        product = emu.allocate(4096)
        empty, output = product + 64, product + 128
        emu.write(product, b"winemu-test\0")
        args = {
            "a": (product, 0),
            "a1": (product, 0, empty, empty, empty, 0),
            "a2": (product, 0, empty, empty, empty, 0, empty),
            "b": (product, output),
            "c": (product, 0),
            "d": (product, output),
            "m": (product, empty),
            "n": (product, empty, empty, output),
        }
        if name == "z":
            # 释放 DLL 自己返回的指针，同时覆盖允许传空指针的路径。
            buffer = call(emu.resolve(module, "d"), product, output)
            if not buffer:
                raise WinEmuError("d 没有为 z 返回可释放的缓冲区")
            call(address, buffer)
            call(address, 0)
            return {"released": True, "null_accepted": True}

        returned = call(address, *args[name])
        if name in ("d", "n"):
            (length,) = unpack("<I", emu.read(output, 4))
            if not returned or emu.read(returned + length, 1) != b"\0":
                raise WinEmuError(f"导出 {name} 没有返回以 NUL 结尾的缓冲区")
            call(emu.resolve(module, "z"), returned)
            return {"length": length}
        if name in ("a2", "b"):
            return {"return_code": returned & 0xFFFFFFFF}
        return {}


@click.command(help=__doc__)
@click.option(
    "--dll", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=DEFAULT_DLL
)
@click.option("--system32", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--native-heap", is_flag=True, help="使用真实 Windows 用户态堆")
@click.option("--export", "names", multiple=True, type=click.Choice(EXPORTS))
@click.option("--settle-ms", type=click.IntRange(0, 0xFFFFFFFE), default=1000, show_default=True)
@click.option(
    "--budget",
    type=click.IntRange(1, 0xFFFFFFFFFFFFFFFF),
    default=DEFAULT_BUDGET,
    show_default=True,
)
@click.option("--report", type=click.Path(dir_okay=False, path_type=Path), default=DEFAULT_REPORT)
@click.option("--human", "-m", is_flag=True, help="显示逐项停点")
def main(
    dll: Path,
    system32: Path | None,
    native_heap: bool,
    names: tuple[str, ...],
    settle_ms: int,
    budget: int,
    report: Path,
    human: bool,
) -> None:
    """运行所选导出。任意一项阻塞时仍写完整报告并返回非零状态。"""
    try:
        system32 = configured_system32(system32)
        if native_heap and system32 is None:
            raise click.ClickException("--native-heap 需要完整的原生堆 System32 资源")
        imports = tuple(pe_imports(dll))
    except (AssetError, OSError, CalledProcessError) as error:
        raise click.ClickException(str(error)) from error

    case = QmCase(
        TuringGuestFactory(
            dll.resolve(),
            imports,
            system32=system32,
            native_heap=native_heap,
            virtual_clock=True,
        ),
        settle_ms,
        budget,
    )
    payload = case.run(names or EXPORTS)
    write_json_report(report, dict(payload), human=human)
    results = payload["results"]
    for result in results:
        if human:
            detail = result.get("error", result.get("output", {}))
            click.echo(f"{result['export']}  {result['status']}  {detail}", err="error" in result)
    if any(result["status"] != "returned" for result in results):
        raise click.exceptions.Exit(1)


if __name__ == "__main__":
    main()
