"""准备、校验和下载 WinEmu 的 Windows x64 guest 系统库。"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
from struct import unpack
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from urllib.request import urlopen
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo

import click

ASSET_ID = "windows-x64-system32"
_REQUIRED = frozenset(("ntdll.dll",))
_POINTER_CODEC = _REQUIRED | {"apisetschema.dll"}
_NATIVE_HEAP = _POINTER_CODEC | {"kernel32.dll", "kernelbase.dll"}
_ALLOWED = _NATIVE_HEAP
_MANIFEST = "manifest.json"
_MAX_FILE = 16 * 1024 * 1024
_MAX_ARCHIVE = 32 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


class AssetError(RuntimeError):
    """系统库的来源、结构或完整性无法验证。"""


def _digest(data: bytes) -> str:
    """计算资产完整性校验用的 SHA-256。"""
    return sha256(data).hexdigest()


def _json_bytes(value: object) -> bytes:
    """生成排序且格式固定的资源元数据。"""
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _mapping(raw: bytes) -> dict[str, object]:
    """将外部 JSON 解码到对象边界。"""
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise AssetError("系统库元数据必须是有效的 JSON") from error
    if not isinstance(value, dict):
        raise AssetError("系统库元数据必须是 JSON 对象")
    return value


def _valid_digest(value: object) -> bool:
    """验证摘要可安全作为版本目录名使用。"""
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _read_limited(path: Path, limit: int) -> bytes:
    """读取已知小型资产，拒绝超过资产格式上限的文件。"""
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise AssetError(f"系统库资产超出大小限制：{path}")
    return data


def _check_dll(path: str, data: bytes) -> None:
    """在导入边界检查 AMD64、PE32+ 和 DLL 标志。"""
    if len(data) < 64 or data[:2] != b"MZ":
        raise AssetError(f"{path} 不是 PE 文件")
    offset = int.from_bytes(data[60:64], "little")
    if offset + 26 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        raise AssetError(f"{path} 的 PE 文件头无效")
    machine, characteristics, magic = unpack("<H16xHH", data[offset + 4:offset + 26])
    if machine != 0x8664 or magic != 0x20B or not characteristics & 0x2000:
        raise AssetError(f"{path} 必须是 Windows AMD64 PE32+ DLL")


@dataclass(frozen=True)
class SystemLibraries:
    """版本化系统库内容。清单哈希同时作为本地资产版本。"""

    manifest: bytes
    files: dict[str, bytes]

    @classmethod
    def from_system32(cls, directory: Path, *, native_heap: bool = False) -> SystemLibraries:
        """只从同一个 Windows 目录复制当前有明确用途的 DLL。"""
        files: dict[str, bytes] = {}
        allowed = _NATIVE_HEAP if native_heap else _POINTER_CODEC
        for path in directory.iterdir():
            name = path.name.lower()
            if name in allowed and path.is_file():
                if name in files:
                    raise AssetError(f"System32 含有多个同名系统库：{name}")
                files[name] = _read_limited(path, _MAX_FILE)
        manifest = _json_bytes({
            "schema": 1,
            "asset_id": ASSET_ID,
            "arch": "amd64",
            "members": {name: {"size": len(data), "sha256": _digest(data)} for name, data in files.items()},
        })
        payload = cls.checked(manifest, files)
        if native_heap:
            payload.require_native_heap()
        return payload

    @classmethod
    def checked(cls, manifest: bytes, files: dict[str, bytes]) -> SystemLibraries:
        """用文件级哈希和 PE 头验证一个完整资产。"""
        metadata = _mapping(manifest)
        members = metadata.get("members")
        if metadata.get("schema") != 1 or metadata.get("asset_id") != ASSET_ID or metadata.get("arch") != "amd64":
            raise AssetError("不支持的系统库清单版本或体系结构")
        if not isinstance(members, dict) or set(members) != set(files) or not _REQUIRED <= files.keys() <= _ALLOWED:
            raise AssetError("系统库清单必须包含 ntdll.dll，其他成员须来自系统库白名单")
        for name, data in files.items():
            expected = {"size": len(data), "sha256": _digest(data)}
            if len(data) > _MAX_FILE or members[name] != expected:
                raise AssetError(f"系统库文件大小或 SHA-256 校验失败：{name}")
            _check_dll(name, data)
        return cls(manifest, files)

    def require_native_heap(self) -> None:
        """检查当前资产是否包含真实堆路径所需的整组系统库。"""
        missing = _NATIVE_HEAP - self.files.keys()
        if missing:
            raise AssetError(f"原生堆缺少系统库 {'、'.join(sorted(missing))}")

    @property
    def version(self) -> str:
        """返回绑定精确 DLL 内容的清单身份。"""
        return _digest(self.manifest)

    def zip_bytes(self) -> bytes:
        """生成可复现的 Release ZIP，路径和时间戳全部固定。"""
        output = io.BytesIO()
        with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
            entries = {_MANIFEST: self.manifest, **{f"System32/{name}": data for name, data in self.files.items()}}
            for name, data in sorted(entries.items()):
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
        return output.getvalue()

    @classmethod
    def from_zip(cls, bundle: bytes, lock: ReleaseLock) -> SystemLibraries:
        """验证整包和清单哈希，再读取白名单内序列化的成员。"""
        if len(bundle) != lock.bundle_size or _digest(bundle) != lock.bundle_sha256:
            raise AssetError("系统库 ZIP 大小或 SHA-256 校验失败")
        try:
            with ZipFile(io.BytesIO(bundle)) as archive:
                entries = archive.infolist()
                names = {entry.filename for entry in entries}
                allowed = {_MANIFEST, *(f"System32/{name}" for name in _ALLOWED)}
                if len(entries) != len(names) or _MANIFEST not in names or not names <= allowed:
                    raise AssetError("系统库 ZIP 含有重复或非预期成员")
                if any(entry.file_size > (4096 if entry.filename == _MANIFEST else _MAX_FILE) for entry in entries):
                    raise AssetError("系统库 ZIP 成员超出大小限制")
                manifest = archive.read(_MANIFEST)
                if _digest(manifest) != lock.manifest_sha256:
                    raise AssetError("系统库清单 SHA-256 校验失败")
                files = {name.removeprefix("System32/"): archive.read(name) for name in names - {_MANIFEST}}
        except BadZipFile as error:
            raise AssetError("系统库 ZIP 无法读取") from error
        return cls.checked(manifest, files)


@dataclass(frozen=True)
class ReleaseLock:
    """从明确来源取得的不变 Release ZIP 定位和完整性信息。"""

    bundle_size: int
    bundle_sha256: str
    manifest_sha256: str
    release_url: str | None

    @classmethod
    def read(cls, path: Path) -> ReleaseLock:
        """在联网前验证外部锁文件和两个 SHA-256。"""
        fields = _mapping(_read_limited(path, 4096))
        size, bundle, manifest, url = (fields.get(key) for key in (
            "bundle_size", "bundle_sha256", "manifest_sha256", "release_url",
        ))
        if fields.get("schema") != 1 or fields.get("asset_id") != ASSET_ID:
            raise AssetError("不支持的系统库锁文件")
        if type(size) is not int or not 0 < size <= _MAX_ARCHIVE:
            raise AssetError("锁文件中的 ZIP 大小无效")
        if not _valid_digest(bundle) or not _valid_digest(manifest):
            raise AssetError("锁文件必须包含有效的 ZIP 和清单 SHA-256")
        if url is not None and (not isinstance(url, str) or not _is_https(url)):
            raise AssetError("Release URL 必须是 HTTPS")
        return cls(size, str(bundle), str(manifest), url if isinstance(url, str) else None)


def _is_https(url: str) -> bool:
    """识别指向 Release 的绝对 HTTPS 链接。"""
    parsed = urlsplit(url)
    return parsed.scheme == "https" and bool(parsed.netloc)


def cache_root() -> Path:
    """确定本地缓存根，支持 Windows 和 XDG 布局。"""
    if override := os.environ.get("WINEMU_ASSETS_DIR"):
        return Path(override).expanduser()
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "winemu" / "assets"


def _cached_payload(directory: Path) -> SystemLibraries:
    """重新验证缓存清单和它的系统库成员。"""
    system32 = directory / "System32"
    members = tuple(system32.iterdir())
    if any(path.name not in _ALLOWED or not path.is_file() for path in members):
        raise AssetError("缓存 System32 包含未登记成员")
    files = {
        member.name: _read_limited(member, _MAX_FILE)
        for member in members
    }
    payload = SystemLibraries.checked(_read_limited(directory / _MANIFEST, 4096), files)
    if payload.version != directory.name:
        raise AssetError("缓存目录的身份与清单 SHA-256 不一致")
    return payload


def _active_directory(cache: Path) -> Path | None:
    """读取当前已安装版本的清单身份，不触发下载。"""
    asset = cache / ASSET_ID
    marker = asset / "current"
    if not marker.is_file():
        return None
    installed = _read_limited(marker, 128).decode("ascii").strip()
    if not _valid_digest(installed):
        raise AssetError("系统库缓存的当前版本无效")
    return asset / installed


def configured_system32(explicit: Path | None = None) -> Path | None:
    """按显式路径、WINEMU_SYSTEM32 和已校验缓存顺序选择资源。"""
    if explicit is not None:
        return explicit
    if directory := os.environ.get("WINEMU_SYSTEM32"):
        return Path(directory)
    active = _active_directory(cache_root())
    if active is None:
        return None
    _cached_payload(active)
    return active / "System32"


def install(payload: SystemLibraries, cache: Path) -> Path:
    """先写完完整版本目录，再切换当前版本标记。"""
    asset = cache / ASSET_ID
    asset.mkdir(parents=True, exist_ok=True)
    destination = asset / payload.version
    with TemporaryDirectory(prefix="stage-", dir=asset) as temporary:
        scratch = Path(temporary)
        if destination.exists():
            _cached_payload(destination)
        else:
            staged = scratch / "asset"
            system32 = staged / "System32"
            system32.mkdir(parents=True)
            for name, data in payload.files.items():
                (system32 / name).write_bytes(data)
            (staged / _MANIFEST).write_bytes(payload.manifest)
            staged.rename(destination)
        marker = scratch / "current"
        marker.write_text(payload.version + "\n", encoding="ascii")
        marker.replace(asset / "current")
    return destination / "System32"


def _pack(payload: SystemLibraries, output: Path, url: str | None) -> Path:
    """生成可直接上传的 ZIP 和同名锁文件。"""
    if url is not None and not _is_https(url):
        raise AssetError("Release URL 必须是 HTTPS")
    lock = output.with_suffix(".lock.json")
    if output.suffix != ".zip" or output.exists() or lock.exists():
        raise AssetError("pack 要求一个尚不存在的 .zip 输出和锁文件")
    bundle = payload.zip_bytes()
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata = _json_bytes({
        "schema": 1, "asset_id": ASSET_ID, "bundle_size": len(bundle), "bundle_sha256": _digest(bundle),
        "manifest_sha256": payload.version, "release_url": url,
    })
    with TemporaryDirectory(prefix="pack-", dir=output.parent) as temporary:
        staged_bundle, staged_lock = Path(temporary) / "bundle.zip", Path(temporary) / "lock.json"
        staged_bundle.write_bytes(bundle)
        staged_lock.write_bytes(metadata)
        staged_bundle.rename(output)
        staged_lock.rename(lock)
    return lock


def _download(lock: ReleaseLock) -> bytes:
    """显式联网下载锁定的 ZIP，限制读取长度。"""
    if lock.release_url is None:
        raise AssetError("锁文件没有 Release URL，可用 install 安装本地 ZIP")
    with urlopen(lock.release_url, timeout=45) as response:
        if not _is_https(response.geturl()):
            raise AssetError("Release 下载重定向到了非 HTTPS 地址")
        return response.read(lock.bundle_size + 1)


@click.group(help=__doc__)
@click.option("--cache", type=click.Path(path_type=Path, file_okay=False), default=cache_root,
              help="覆盖系统库缓存目录")
@click.pass_context
def _cli(context: click.Context, cache: Path) -> None:
    """把统一的缓存位置传给资源子命令。"""
    context.obj = cache


def _verified_cache(cache: Path) -> tuple[Path, SystemLibraries]:
    """读取并校验当前选中的系统库缓存。"""
    active = _active_directory(cache)
    if active is None:
        raise AssetError("当前缓存尚未安装 Windows x64 系统库")
    return active, _cached_payload(active)


@_cli.command("import")
@click.option("--system32", type=click.Path(path_type=Path, file_okay=False), required=True)
@click.option("--native-heap", is_flag=True, help="同时导入真实堆路径所需的系统库")
@click.pass_obj
def _import_command(cache: Path, system32: Path, native_heap: bool) -> None:
    """从同一份 Windows x64 System32 导入。"""
    click.echo(install(SystemLibraries.from_system32(system32, native_heap=native_heap), cache))


@_cli.command("check")
@click.pass_obj
def _check_command(cache: Path) -> None:
    """离线复核当前缓存。"""
    _, payload = _verified_cache(cache)
    click.echo(f"{ASSET_ID} {payload.version}")
    for name in sorted(payload.files):
        click.echo(f"{name} {len(payload.files[name])} {_digest(payload.files[name])}")


@_cli.command("print-root")
@click.pass_obj
def _print_root_command(cache: Path) -> None:
    """打印已校验的 System32 路径。"""
    active, _ = _verified_cache(cache)
    click.echo(active / "System32")


@_cli.command("pack")
@click.option("--output", type=click.Path(path_type=Path, dir_okay=False), required=True)
@click.option("--release-url", help="支持下载的授权 HTTPS Release URL")
@click.pass_obj
def _pack_command(cache: Path, output: Path, release_url: str | None) -> None:
    """从已验证缓存构建 ZIP 和锁文件。"""
    _, payload = _verified_cache(cache)
    click.echo(_pack(payload, output, release_url))


@_cli.command("install")
@click.option("--lock", "lock_path", type=click.Path(path_type=Path, dir_okay=False), required=True)
@click.option("--bundle", type=click.Path(path_type=Path, dir_okay=False), required=True)
@click.pass_obj
def _install_command(cache: Path, lock_path: Path, bundle: Path) -> None:
    """校验并离线安装 ZIP。"""
    lock = ReleaseLock.read(lock_path)
    click.echo(install(SystemLibraries.from_zip(_read_limited(bundle, lock.bundle_size), lock), cache))


@_cli.command("download")
@click.option("--lock", "lock_path", type=click.Path(path_type=Path, dir_okay=False), required=True)
@click.pass_obj
def _download_command(cache: Path, lock_path: Path) -> None:
    """按锁文件下载并校验系统库。"""
    lock = ReleaseLock.read(lock_path)
    click.echo(install(SystemLibraries.from_zip(_download(lock), lock), cache))


def main(argv: Sequence[str] | None = None) -> int:
    """运行系统库 CLI，并把解析或资源错误转换为终端退出码。"""
    try:
        return _cli.main(args=argv, prog_name="winemu-system-libs", standalone_mode=False) or 0
    except click.ClickException as error:
        error.show()
        return error.exit_code
    except (AssetError, OSError, ValueError) as error:
        click.echo(f"系统库资源错误：{error}", err=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
