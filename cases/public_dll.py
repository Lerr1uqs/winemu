"""下载经固定摘要校验的公开 Windows x64 DLL，验证实际导出调用。"""

from dataclasses import dataclass
from hashlib import new, sha256
from io import BytesIO
from pathlib import Path
from struct import unpack
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile
from zlib import crc32

import click

from winemu import Emulator, Module, WinEmuError
from winemu._cli import failure_payload, report_failure, write_json_report
from winemu._diagnostics import diagnostic_options
from winemu.system_libraries import AssetError, configured_system32

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "build" / "public-dll"
REPORTS = ROOT / "build" / "reports"
MAX_DOWNLOAD = 8 * 1024 * 1024


@dataclass(frozen=True)
class Release:
    """已验收发布物的下载地址、压缩包摘要和 DLL 摘要。"""

    sample: str
    version: str
    filename: str
    url: str
    algorithm: str
    archive_hash: str
    dll_hash: str

    def provision(self, download: bool) -> Path:
        """校验缓存中的 DLL，或下载官方发布物并只解包目标文件。"""
        directory = CACHE / f"{self.sample}-{self.version}"
        dll = directory / self.filename
        if not dll.is_file() or sha256(dll.read_bytes()).hexdigest() != self.dll_hash:
            if not download:
                raise click.ClickException(f"缺少已校验 DLL {dll}，请加 --download")
            with urlopen(self.url, timeout=30) as stream:
                payload = stream.read(MAX_DOWNLOAD + 1)
            if (
                len(payload) > MAX_DOWNLOAD
                or new(self.algorithm, payload).hexdigest() != self.archive_hash
            ):
                raise click.ClickException(f"发布压缩包校验失败 {self.url}")
            with ZipFile(BytesIO(payload)) as archive:
                data = archive.read(self.filename)
            if sha256(data).hexdigest() != self.dll_hash:
                raise click.ClickException(f"DLL 校验失败 {self.filename}")
            directory.mkdir(parents=True, exist_ok=True)
            dll.write_bytes(data)
        return dll


RELEASES = {
    "sqlite": Release(
        "sqlite",
        "3.55.0",
        "sqlite3.dll",
        "https://sqlite.org/2026/sqlite-dll-win-x64-3550000.zip",
        "sha3_256",
        "5f7a30b2c16df8173222e9f2d32713ee894c0b8bc71e378d5880043ed3820a14",
        "1f6993a4eb45403b6bf7145a1f08193634aea21b69b84ee8ce5ce2861e7ac94d",
    ),
    "libdeflate": Release(
        "libdeflate",
        "1.26",
        "libdeflate.dll",
        "https://github.com/ebiggers/libdeflate/releases/download/v1.26/"
        "libdeflate-1.26-windows-x86_64-bin.zip",
        "sha256",
        "043ddb575f7c14112b84a87bdb3e6f7bf2d3aed775d53af62046fe797979fcde",
        "4d027ba4267ad402508de6c31e6b387ba1fae87790e3c4b57ae36943d1093935",
    ),
}


def sqlite_workload(emu: Emulator, module: Module) -> dict[str, int]:
    """初始化真实 SQLite，执行一条返回固定结果的内存查询。"""

    def call(name: str, *args: int) -> int:
        """通过本次装载的 DLL 调用 SQLite 导出。"""
        return emu.call(emu.resolve(module, f"sqlite3_{name}"), *args)

    pointer = emu.allocate(4096)
    database_out, statement_out = pointer + 256, pointer + 264
    emu.write(pointer, b":memory:\x00")
    version = call("libversion_number")
    if call("open", pointer, database_out) != 0:
        raise WinEmuError("sqlite3_open 返回失败")
    database = unpack("<Q", emu.read(database_out, 8))[0]
    query = b"SELECT 6 * 7;\x00"
    emu.write(pointer, query)
    if call("prepare_v2", database, pointer, len(query), statement_out, 0) != 0:
        raise WinEmuError("sqlite3_prepare_v2 返回失败")
    statement = unpack("<Q", emu.read(statement_out, 8))[0]
    if call("step", statement) != 100:  # SQLITE_ROW
        raise WinEmuError("sqlite3_step 未返回一行结果")
    value = call("column_int", statement, 0)
    if value != 42 or call("finalize", statement) or call("close", database):
        raise WinEmuError("SQLite 查询结果或关闭状态与预期不符")
    return {"version_number": version, "select_result": value}


def libdeflate_workload(emu: Emulator, module: Module) -> dict[str, int]:
    """对固定输入调用真实 libdeflate 导出并核对校验值。"""
    data = b"winemu integration"
    pointer = emu.allocate(4096)
    emu.write(pointer, data)
    result = emu.call(emu.resolve(module, "libdeflate_crc32"), 0, pointer, len(data))
    if result != crc32(data):
        raise WinEmuError("libdeflate_crc32 返回值不匹配")
    return {"crc32": result}


@click.command(help=__doc__)
@click.option("--sample", type=click.Choice(tuple(RELEASES)), default="sqlite", show_default=True)
@click.option("--download", is_flag=True)
@click.option(
    "--dll-dir", multiple=True, type=click.Path(path_type=Path, file_okay=False, exists=True)
)
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False))
@click.option("--report", type=click.Path(path_type=Path, dir_okay=False))
@click.option("-m", "--human", is_flag=True)
@diagnostic_options(lambda options: REPORTS / f"public-dll-{options['sample']}.json")
def main(
    sample: str,
    download: bool,
    dll_dir: tuple[Path, ...],
    system32: Path | None,
    report: Path | None,
    human: bool,
) -> None:
    """在原生系统库配置下运行公开样本，并记录失败所处阶段。"""
    release = RELEASES[sample]
    system32 = configured_system32(system32)
    if system32 is None:
        raise click.BadParameter("需要原生堆使用的完整系统库", param_hint="--system32")
    target = report if human else (report or REPORTS / f"public-dll-{sample}.json")
    stage = "asset"
    error = None
    result = None
    emu = Emulator(dll_dirs=dll_dir)
    try:
        dll = release.provision(download)
        stage = "native_bootstrap"
        emu.enable_native_heap(system32)
        emu.take_events()
        stage = "load"
        module = emu.load(dll, initialize=False)
        stage = "initialize"
        emu.initialize()
        stage = "call_export"
        workload = sqlite_workload if sample == "sqlite" else libdeflate_workload
        result = workload(emu, module)
        stage = "complete"
    except (
        AssetError,
        BadZipFile,
        click.ClickException,
        OSError,
        ValueError,
        WinEmuError,
    ) as failure:
        error = failure
    events, dropped = emu.take_events()
    syscalls = sorted({event.name for event in events if event.kind == "syscall" and event.name})
    if target is not None:
        write_json_report(
            target,
            {
                "sample": sample,
                "version": release.version,
                "source": release.url,
                "dll_sha256": release.dll_hash,
                "stage": stage,
                "result": result,
                "syscalls": syscalls,
                "dropped_events": dropped,
                **(failure_payload(error) if error is not None else {}),
            },
            human=human,
        )
    if error is not None:
        report_failure(error, None, human=human)
        raise click.ClickException(f"{release.filename} {stage} {error}") from error
    if human:
        click.secho(f"{release.filename} {release.version}  {result}", fg="green")
        click.echo(f"命中 syscall {', '.join(syscalls)}")


if __name__ == "__main__":
    main()
