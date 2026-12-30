"""把 YAML 中明确授权的宿主文件和目录装配到 Windows guest。"""

from __future__ import annotations

from dataclasses import dataclass
from os import PathLike
from pathlib import Path, PureWindowsPath
from typing import NamedTuple, cast

import yaml

_ATTRIBUTES = {"readonly": 1, "hidden": 2, "system": 4, "archive": 32, "normal": 128}
_TIMES = ("creation_time", "last_access_time", "last_write_time")


class _Mount(NamedTuple):
    """传给 runtime 的只读挂载条目及 Windows 元数据。"""

    path: str
    content: bytes | None
    attributes: int | None
    times: tuple[int, int, int]


def _mapping(value: object, field: str) -> dict[str, object]:
    """在 YAML 边界校验对象和字符串键。"""
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{field} 必须是字符串键的映射")
    return cast(dict[str, object], value)


def _check_parts(parts: tuple[str, ...], field: str) -> None:
    """拒绝会改变 Windows 路径含义的片段。"""
    if any(
        part == ".." or part.endswith((".", " ")) or any(char in part for char in '\\/:*?"<>|\0')
        for part in parts
    ):
        raise ValueError(f"{field} 包含无效的 Windows 路径片段")


def _attributes(value: object, field: str, directory: bool) -> int | None:
    """把 FILE_ATTRIBUTE_* 名称转换成 guest 可查询的标志。"""
    if not isinstance(value, list) or any(
        not isinstance(name, str) or name not in _ATTRIBUTES for name in value
    ):
        raise ValueError(f"{field} 必须列出以下属性 {'、'.join(_ATTRIBUTES)}")
    if "normal" in value and (directory or set(value) != {"normal"}):
        raise ValueError(f"{field} 的 normal 只能单独用于文件")
    mask = 0
    for name in value:
        mask |= _ATTRIBUTES[name]
    return mask or None


def _filetime(value: object, field: str) -> int:
    """校验自 1601-01-01 UTC 起按 100ns 计数的无符号 FILETIME。"""
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError(f"{field} 必须是无符号 64 位 FILETIME")
    return value


@dataclass(frozen=True)
class FileSystem:
    """可重复应用到多个 guest 的文件系统快照。"""

    _entries: tuple[_Mount, ...]

    @classmethod
    def from_yaml(cls, config: str | PathLike[str]) -> FileSystem:
        """读取一份 YAML，源相对于配置文件目录，目标采用 Windows DOS 路径。"""
        config = Path(config).resolve()
        try:
            document: object = yaml.safe_load(config.read_text(encoding="utf-8"))
        except yaml.YAMLError as error:
            raise ValueError(f"{config} 的 YAML 无法解析：{error}") from error
        root = _mapping(document, str(config))
        mounts = root.get("mounts")
        if root.keys() != {"mounts"} or not isinstance(mounts, list):
            raise ValueError(f"{config} 必须包含 mounts 列表")

        entries: list[_Mount] = []
        targets: set[str] = set()
        for index, definition in enumerate(mounts):
            field = f"{config} mounts[{index}]"
            mount = _mapping(definition, field)
            source_name, target_name = mount.get("source"), mount.get("target")
            if (
                not isinstance(source_name, str)
                or not source_name
                or not isinstance(target_name, str)
            ):
                raise ValueError(f"{field} 缺少字符串 source 或 target")
            if mount.keys() - {"source", "target", "props"}:
                raise ValueError(f"{field} 含有未知字段")
            target = PureWindowsPath(target_name)
            if (
                not target.is_absolute()
                or len(target.drive) != 2
                or not (target.drive[0].isascii() and target.drive[0].isalpha())
            ):
                raise ValueError(f"{field}.target 必须是带盘符的 Windows 绝对路径")
            _check_parts(target.parts[1:], f"{field}.target")
            source = config.parent / source_name
            if source.is_symlink():
                raise ValueError(f"{field}.source 不支持符号链接 {source}")
            if not (source.is_file() or source.is_dir()):
                raise ValueError(f"{field}.source 需要已有文件或目录 {source}")

            overrides: dict[str, dict[str, object]] = {}
            for name, props in _mapping(mount.get("props", {}), f"{field}.props").items():
                relative = PureWindowsPath(name)
                if relative.anchor:
                    raise ValueError(f"{field}.props 的键必须相对于 source {name}")
                _check_parts(relative.parts, f"{field}.props.{name}")
                key = str(relative).upper()
                if key in overrides:
                    raise ValueError(f"{field}.props 重复定义 {name}")
                values = _mapping(props, f"{field}.props.{name}")
                if values.keys() - {"attributes", *_TIMES}:
                    raise ValueError(f"{field}.props.{name} 含有未知字段")
                overrides[key] = values

            paths = [source, *sorted(source.rglob("*"))] if source.is_dir() else [source]
            for local in paths:
                if local.is_symlink() or not (local.is_file() or local.is_dir()):
                    raise ValueError(f"{field} 仅挂载普通文件和目录 {local}")
                parts = local.relative_to(source).parts
                _check_parts(parts, str(local))
                relative = PureWindowsPath(*parts)
                windows_path = str(target / relative)
                if windows_path.upper() in targets:
                    raise ValueError(f"{field} 的 Windows 路径重复 {windows_path}")
                targets.add(windows_path.upper())
                props = overrides.pop(str(relative).upper(), {})
                directory = local.is_dir()
                label = f"{field}.props.{relative}"
                attributes = (
                    _attributes(props["attributes"], f"{label}.attributes", directory)
                    if "attributes" in props
                    else None
                )
                times = (
                    _filetime(props.get("creation_time", 0), f"{label}.creation_time"),
                    _filetime(props.get("last_access_time", 0), f"{label}.last_access_time"),
                    _filetime(props.get("last_write_time", 0), f"{label}.last_write_time"),
                )
                entries.append(
                    _Mount(
                        windows_path, None if directory else local.read_bytes(), attributes, times
                    )
                )
            if overrides:
                raise ValueError(f"{field}.props 指向不存在的条目 {'、'.join(overrides)}")
        return cls(tuple(entries))
