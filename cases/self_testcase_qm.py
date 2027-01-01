"""运行 SelfTestcaseProjectQm.dll 的实际导出并记录环境缺口。"""

from collections import Counter
from functools import partial
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import CalledProcessError
from typing import TypedDict

import click

from winemu import Emulator, FileSystem, Hive, Module, WinEmuError
from winemu._cli import failure_payload, write_json_report
from winemu.system_libraries import AssetError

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
DEFAULT_SETTLE_MS = 86_411_000
DEFAULT_QM_BUDGET = 150_000_000

# 按实际观察到的 Win32 入口归并同一类查询，A/W 变体属于同一个查询点。
QUERY_POINTS = {
    "system_version": ("GetVersionExA", "GetVersionExW"),
    "processor": ("GetNativeSystemInfo",),
    "firmware": ("GetSystemFirmwareTable",),
    "local_time": ("GetLocalTime",),
    "timezone": ("GetTimeZoneInformation",),
    "computer_name": ("GetComputerNameA",),
    "user_name": ("GetUserNameA",),
    "drive_type": ("GetDriveTypeA",),
    "dos_device": ("QueryDosDeviceA",),
    "network_adapters": ("Netbios",),
    "display": ("EnumDisplayDevicesW",),
    "keyboard_layout": ("GetKeyboardLayoutList",),
    "hardware_devices": (
        "SetupDiGetClassDevsW",
        "SetupDiEnumDeviceInfo",
        "SetupDiGetDevicePropertyW",
    ),
    "system_directory": ("GetSystemDirectoryW",),
    "shell_folders": ("SHGetFolderPathA", "SHGetSpecialFolderPathA"),
    "file_attributes": ("GetFileAttributesExW",),
    "file_version": ("GetFileVersionInfoSizeA", "GetFileVersionInfoA", "VerQueryValueA"),
    "registry": ("RegOpenKeyExA", "RegQueryValueExA", "RegQueryInfoKeyA"),
    "profile": ("GetPrivateProfileStringA",),
}
QUERY_BY_API = {api: point for point, apis in QUERY_POINTS.items() for api in apis}


class QueryCall(TypedDict):
    """Win32 查询的调用次数和实际观测到的返回值计数。"""

    calls: int
    returns: dict[int, int]


class QueryPoint(TypedDict):
    """触发此查询点的导出及其 Windows API 证据。"""

    exports: list[str]
    apis: dict[str, QueryCall]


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
    raw_system32: bool
    native_heap: bool
    system32: str
    native_heap_asset: str
    static_imports: int
    ordinal_imports: int
    default_resolved_imports: int
    settle_ms: int
    instruction_budget: int
    query_points: dict[str, QueryPoint]
    missing_query_points: list[str]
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
    def _events(emu: Emulator, export: str, queries: dict[str, QueryPoint]) -> ApiEvidence:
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
        # 有些 API 调用事件没有立即返回，只按已有的返回事件记录其真实值。
        for event in events:
            if event.name is None:
                continue
            # 原版 SetupAPI 的设备枚举经由 ConfigMgr 的内核设备请求完成。
            native_pnp = event.kind == "provider_status" and event.name == "cmapi!ListDeviceIds"
            if not native_pnp and event.kind not in ("api", "api_returned"):
                continue
            point = (
                "hardware_devices"
                if native_pnp
                else QUERY_BY_API.get(event.name.rsplit("!", 1)[-1])
            )
            if point is None:
                continue
            record = queries.setdefault(point, {"exports": [], "apis": {}})
            if export not in record["exports"]:
                record["exports"].append(export)
            api = record["apis"].setdefault(event.name, {"calls": 0, "returns": {}})
            if event.kind == "api" or native_pnp:
                api["calls"] += 1
            if (event.kind == "api_returned" or native_pnp) and event.value is not None:
                api["returns"][event.value] = api["returns"].get(event.value, 0) + 1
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
        direct = Emulator(system32=self._factory.system32)
        resolved_count = 0
        for library, symbol in self._factory.imports:
            try:
                direct.resolve(library, symbol)
            except WinEmuError:
                continue
            resolved_count += 1
        baseline: dict[str, object] = {"system32": str(direct.system32), "phase": "load"}
        try:
            if self._factory.raw_system32:
                host = self._factory.load_host(direct)
                baseline["host_image"] = host.name
                baseline["host_exe"] = str(host.path) if host.path is not None else None
                direct.dlopen(dll, initialize=False)
            else:
                direct.load(dll, initialize=False)
            baseline.update(
                phase="initialize", mapped_modules=[module.name for module in direct.modules]
            )
            direct.initialize(budget=self._budget)
            baseline["status"] = "initialized"
        except WinEmuError as error:
            baseline.update(failure_payload(error), status="error")
        queries: dict[str, QueryPoint] = {}
        results = [self._run_export(name, queries) for name in names]
        return {
            "sample": str(dll),
            "sample_sha256": sha256(dll.read_bytes()).hexdigest(),
            "raw_system32": self._factory.raw_system32,
            "native_heap": True,
            "system32": str(direct.system32),
            "native_heap_asset": direct.native_heap_asset,
            "static_imports": len(self._factory.imports),
            "ordinal_imports": sum(isinstance(s, int) for _, s in self._factory.imports),
            "default_resolved_imports": resolved_count,
            "settle_ms": self._settle_ms,
            "instruction_budget": self._budget,
            "query_points": queries,
            "missing_query_points": sorted(QUERY_POINTS.keys() - queries.keys()),
            "baseline": [baseline],
            "results": results,
        }

    def _run_export(self, name: str, queries: dict[str, QueryPoint]) -> dict[str, object]:
        """把进程装载、DllMain 以及导出停点的证据写到同一条结果。"""
        ordinal = EXPORTS.index(name) + 1
        result: dict[str, object] = {"export": name, "ordinal": ordinal}
        phase = "load"
        emu: Emulator | None = None
        try:
            emu, module = self._factory.create()
            if not self._factory.raw_system32:
                # 兼容用例把虚拟版本和固件资料提供给独立的注册表查询路径。
                windows = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
                emu.set_registry(Hive.LOCAL_MACHINE, windows, "CurrentBuildNumber", "26100")
                emu.set_registry(Hive.LOCAL_MACHINE, windows, "CurrentBuild", "26100")
                emu.set_registry(Hive.LOCAL_MACHINE, windows, "CurrentMajorVersionNumber", 10)
                emu.set_registry(Hive.LOCAL_MACHINE, windows, "CurrentMinorVersionNumber", 0)
                bios = r"HARDWARE\DESCRIPTION\System\BIOS"
                emu.set_registry(Hive.LOCAL_MACHINE, bios, "BIOSVendor", "WinEmu")
                emu.set_registry(Hive.LOCAL_MACHINE, bios, "BIOSVersion", "Virtual")
            emu.take_events()
            phase = "initialize"
            emu.initialize(budget=self._budget)
            result["initialize"] = self._events(emu, name, queries)
            phase = "export"
            address = emu.resolve(module, name)
            if address != emu.resolve(module, ordinal):
                raise WinEmuError(f"导出 {name} 的序号 {ordinal} 映射错误")
            result["output"] = self._invoke(emu, module, name, address)
            if name in ("a", "a1", "a2") and self._settle_ms:
                # Sleep 推进 guest 时钟，允许导出启动的工作线程继续执行。
                result["export_execution"] = self._events(emu, name, queries)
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
            result.update(self._events(emu, name, queries))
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
@click.option("--native-heap", is_flag=True, hidden=True, expose_value=False)
@click.option("--raw-system32", is_flag=True, help="直接装载系统依赖和执行导出，无用例 API 回调")
@click.option(
    "--host-exe", type=click.Path(dir_okay=False, path_type=Path), help="覆盖内置会话主映像"
)
@click.option(
    "--filesystem",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="挂载 YAML 配置的 guest 文件",
)
@click.option("--export", "names", multiple=True, type=click.Choice(EXPORTS))
@click.option(
    "--settle-ms", type=click.IntRange(0, 0xFFFFFFFE), default=DEFAULT_SETTLE_MS, show_default=True
)
@click.option(
    "--budget",
    type=click.IntRange(1, 0xFFFFFFFFFFFFFFFF),
    default=DEFAULT_QM_BUDGET,
    show_default=True,
)
@click.option("--report", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--human", "-m", is_flag=True, help="显示逐项停点")
def main(
    dll: Path,
    system32: Path | None,
    raw_system32: bool,
    host_exe: Path | None,
    filesystem: Path | None,
    names: tuple[str, ...],
    settle_ms: int,
    budget: int,
    report: Path | None,
    human: bool,
) -> None:
    """运行所选导出。任意一项阻塞时仍写完整报告并返回非零状态。"""
    if report is None:
        report = (
            DEFAULT_REPORT.with_stem(f"{DEFAULT_REPORT.stem}-raw")
            if raw_system32
            else DEFAULT_REPORT
        )
    try:
        imports = tuple(pe_imports(dll))
        tree = FileSystem.from_yaml(filesystem) if filesystem is not None else None
        case = QmCase(
            TuringGuestFactory(
                dll.resolve(),
                imports,
                system32=system32,
                virtual_clock=True,
                filesystem=tree,
                raw_system32=raw_system32,
                host_exe=host_exe,
            ),
            settle_ms,
            budget,
        )
        payload = case.run(names or EXPORTS)
    except (AssetError, OSError, CalledProcessError, ValueError, WinEmuError) as error:
        raise click.ClickException(str(error)) from error
    write_json_report(report, dict(payload), human=human)
    results = payload["results"]
    for result in results:
        if human:
            detail = result.get("error", result.get("output", {}))
            click.echo(f"{result['export']}  {result['status']}  {detail}", err="error" in result)
    if human:
        click.echo(f"已执行 {len(payload['query_points'])}/{len(QUERY_POINTS)} 类系统查询")
    if any(result["status"] != "returned" for result in results):
        raise click.exceptions.Exit(1)
    if not names and settle_ms >= DEFAULT_SETTLE_MS and payload["missing_query_points"]:
        raise click.ClickException("QM 缺少查询覆盖 " + "、".join(payload["missing_query_points"]))


if __name__ == "__main__":
    main()
