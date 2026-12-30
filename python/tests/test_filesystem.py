"""通过真实 Win32 和 NT 入口验收 YAML 文件树的同一份数据。"""

from pathlib import Path
from struct import pack, unpack

import pytest

from winemu import Emulator, FileSystem


def test_yaml_mount_exposes_one_file_tree_to_win32_and_nt(tmp_path: Path) -> None:
    """目录、文件字节与配置的属性在枚举、读取和 NT 查询中一致。"""
    root = tmp_path / "host"
    (root / "empty").mkdir(parents=True)
    (root / "file.bin").write_bytes(b"payload")
    config = tmp_path / "filesystem.yaml"
    config.write_text(
        r"""
mounts:
  - source: host
    target: 'D:\Mirror'
    props:
      .:
        attributes: [hidden]
      empty:
        attributes: [system]
      FILE.bin:
        attributes: [readonly, hidden, archive]
        creation_time: 132223104000000001
        last_access_time: 132223104000000002
        last_write_time: 132223104000000003
  - source: host/file.bin
    target: 'D:\renamed.bin'
    props:
      .:
        attributes: [archive]
""",
        encoding="utf-8",
    )
    emu = Emulator()
    emu.mount_filesystem(FileSystem.from_yaml(config))
    scratch = emu.allocate(4096)
    path = scratch + 512
    output = scratch + 1024
    attributes = emu.resolve("kernel32.dll", "GetFileAttributesW")

    for name, expected in (
        (r"D:\Mirror", 0x12),
        (r"D:\Mirror\empty", 0x14),
        (r"D:\renamed.bin", 0x20),
    ):
        emu.write(path, (name + "\0").encode("utf-16-le"))
        assert emu.call(attributes, path) == expected

    # 扩展属性与 FindFirstFile 数据前缀保持 Win64 Windows 结构布局。
    name = r"d:\mirror\file.bin".encode("utf-16-le")
    emu.write(path, name + bytes(2))
    query = emu.resolve("kernel32.dll", "GetFileAttributesExW")
    assert emu.call(query, path, 0, output) == 1
    data = emu.read(output, 36)
    assert unpack("<IQQQII", data) == (
        0x23,
        132223104000000001,
        132223104000000002,
        132223104000000003,
        0,
        7,
    )
    search = emu.call(emu.resolve("kernel32.dll", "FindFirstFileW"), path, output + 64)
    assert search != 2**64 - 1
    assert emu.read(output + 64, 36) == data
    assert emu.call(emu.resolve("kernel32.dll", "FindClose"), search) == 1

    # 原生 NT 入口从相同文件树读取时间戳、长度和属性。
    nt_path = (r"\??\d:\mirror\file.bin").encode("utf-16-le")
    emu.write(path, nt_path + bytes(2))
    emu.write(scratch, pack("<HH4xQ", len(nt_path), len(nt_path) + 2, path))
    emu.write(scratch + 16, pack("<I4xQQI4xQQ", 48, 0, scratch, 0x40, 0, 0))
    nt_query = emu.resolve("ntdll.dll", "NtQueryFullAttributesFile")
    assert emu.call(nt_query, scratch + 16, output) == 0
    assert unpack("<QQQQQQI4x", emu.read(output, 56)) == (
        132223104000000001,
        132223104000000002,
        132223104000000003,
        132223104000000003,
        4096,
        7,
        0x23,
    )

    emu.write(path, name + bytes(2))
    read = emu.resolve("kernel32.dll", "ReadFile")
    handle = emu.call(emu.resolve("kernel32.dll", "CreateFileW"), path, 0x80000000, 1, 0, 3, 0, 0)
    assert handle != 2**64 - 1
    assert emu.call(read, handle, output, 16, scratch, 0) == 1
    assert emu.read(scratch, 4) == pack("<I", 7)
    assert emu.read(output, 7) == b"payload"
    assert emu.call(emu.resolve("kernel32.dll", "CloseHandle"), handle) == 1


def test_yaml_mount_failure_leaves_no_partial_tree(tmp_path: Path) -> None:
    """容量不足时，重新尝试同一个目录不会观察到已发布的前半部分。"""
    (tmp_path / "source").mkdir()
    (tmp_path / "source" / "a.bin").write_bytes(b"abc")
    (tmp_path / "source" / "b.bin").write_bytes(b"def")
    config = tmp_path / "filesystem.yaml"
    config.write_text("mounts:\n  - source: source\n    target: 'D:\\Mirror'\n", encoding="utf-8")
    emu = Emulator()
    emu.configure_volume("D:", 5)
    with pytest.raises(ValueError, match=r"Mirror\\b\.bin"):
        emu.mount_filesystem(config)
    query = emu.resolve("kernel32.dll", "GetFileAttributesW")
    argument = emu.allocate(64)
    emu.write(argument, "D:\\Mirror\0".encode("utf-16-le"))
    assert emu.call(query, argument) == 0xFFFFFFFF
    emu.configure_volume("D:", 6)
    emu.mount_filesystem(config)
    assert emu.call(query, argument) == 0x10
