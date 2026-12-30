"""验收 Windows 系统库资源的完整安装和离线复核。"""

from hashlib import sha256
import io
import json
from pathlib import Path
import struct
from zipfile import ZipFile

import pytest

from winemu import Emulator
from winemu.system_libraries import AssetError, SystemLibraries, configured_system32, main


def _dll(machine: int = 0x8664) -> bytes:
    """[TEST] 创建只用于资源入口验证的最小 PE32+ DLL 头。"""
    image = bytearray(512)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    image[64:68] = b"PE\0\0"
    struct.pack_into("<H16xHH", image, 68, machine, 0x2000, 0x20B)
    struct.pack_into("<H", image, 84, 240)
    return bytes(image)


def test_import_export_and_locked_download_use_complete_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[TEST] 从同批 System32 导入，验证可复现 ZIP、下载与篡改拒绝。"""
    source = tmp_path / "input"
    source.mkdir()
    (source / "NTDLL.DLL").write_bytes(_dll())
    (source / "apisetschema.dll").write_bytes(_dll() + b"schema")
    (source / "kernel32.dll").write_bytes(_dll())
    (source / "kernelbase.dll").write_bytes(_dll())
    (source / "other.dll").write_bytes(b"not part of the asset")
    producer, consumer = tmp_path / "producer", tmp_path / "consumer"
    output, repeat = tmp_path / "windows.zip", tmp_path / "same.zip"
    url = "https://example.invalid/releases/download/windows-v1/windows.zip"
    assert main(["--cache", str(producer), "import", "--system32", str(source)]) == 0
    for path in (output, repeat):
        assert main(["--cache", str(producer), "pack", "--output", str(path), "--release-url", url]) == 0
    assert output.read_bytes() == repeat.read_bytes()
    lock = output.with_suffix(".lock.json")

    class Response(io.BytesIO):
        """[TEST] 提供由锁文件定位的确定性 Release 响应。"""

        def geturl(self) -> str:
            """[TEST] 确认最终下载链接仍使用 HTTPS。"""
            return url

    def response(download_url: str, *, timeout: int) -> Response:
        """[TEST] 确认下载器使用锁定的链接。"""
        assert download_url == url and timeout > 0
        return Response(output.read_bytes())

    monkeypatch.setattr("winemu.system_libraries.urlopen", response)
    assert main(["--cache", str(consumer), "download", "--lock", str(lock)]) == 0
    monkeypatch.setenv("WINEMU_ASSETS_DIR", str(consumer))
    monkeypatch.delenv("WINEMU_SYSTEM32", raising=False)
    active = configured_system32()
    assert {member.name for member in active.iterdir()} == {
        "ntdll.dll", "apisetschema.dll", "kernel32.dll", "kernelbase.dll",
    }
    assert (active / "apisetschema.dll").read_bytes() == (source / "apisetschema.dll").read_bytes()
    assert main(["--cache", str(consumer), "check"]) == 0
    assert configured_system32(source) == source

    (active / "ntdll.dll").write_bytes(_dll() + b"modified")
    with pytest.raises(AssetError, match="SHA-256"):
        configured_system32()
    assert main(["--cache", str(consumer), "download", "--lock", str(lock)]) == 1
    assert (active / "ntdll.dll").read_bytes().endswith(b"modified")


def test_reject_wrong_machine_and_unexpected_zip_member(tmp_path: Path) -> None:
    """[TEST] 错误体系结构或不属于清单的 ZIP 项不能发布到缓存。"""
    source = tmp_path / "input"
    source.mkdir()
    (source / "ntdll.dll").write_bytes(_dll(0xAA64))
    for name in ("kernel32.dll", "kernelbase.dll", "apisetschema.dll"):
        (source / name).write_bytes(_dll())
    cache = tmp_path / "cache"
    assert main(["--cache", str(cache), "import", "--system32", str(source)]) == 1
    assert not cache.exists()
    output = tmp_path / "input.zip"
    with ZipFile(output, "w") as archive:
        archive.writestr("manifest.json", b"{}")
        archive.writestr("../ntdll.dll", _dll())
    bundle = output.read_bytes()
    lock = output.with_suffix(".lock.json")
    lock.write_text(json.dumps({
        "schema": 1, "asset_id": "windows-x64-system32", "bundle_size": len(bundle),
        "bundle_sha256": sha256(bundle).hexdigest(), "manifest_sha256": sha256(b"{}").hexdigest(),
        "release_url": None,
    }), encoding="utf-8")
    assert main(["--cache", str(cache), "install", "--lock", str(lock), "--bundle", str(output)]) == 1
    assert not cache.exists()


def test_guest_requires_the_complete_system32_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[TEST] 没有资产或仅提供 ntdll 时，创建 guest 明确失败。"""
    monkeypatch.setenv("WINEMU_ASSETS_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("WINEMU_SYSTEM32", raising=False)
    with pytest.raises(AssetError, match="尚未安装"):
        Emulator()
    (tmp_path / "ntdll.dll").write_bytes(_dll())
    with pytest.raises(AssetError, match=r"缺少系统库 .*kernel32\.dll、kernelbase\.dll"):
        Emulator(system32=tmp_path)

    for name in ("kernel32.dll", "KernelBase.dll", "apisetschema.dll"):
        (tmp_path / name).write_bytes(_dll())
    assets = SystemLibraries.from_system32(tmp_path)
    assert set(assets.files) == {"ntdll.dll", "apisetschema.dll", "kernel32.dll", "kernelbase.dll"}
    with pytest.raises(ValueError, match="CodeView"):
        Emulator(system32=tmp_path)
