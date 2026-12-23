"""WinTrust 本地目录索引和 Windows 目录成员摘要。"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from hashlib import sha1
from struct import error as StructError, pack, unpack, unpack_from
from typing import TYPE_CHECKING

from ._abi import wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

_HASH_SIZE = 20
_CATALOG_INFO_SIZE = 4 + 260 * 2


def member_digest(data: bytes) -> bytes:
    """计算旧式 Windows 目录 API 所需的 SHA-1 文件摘要。"""
    if data[:2] != b"MZ":
        return sha1(data).digest()
    offset = unpack_from("<I", data, 0x3C)[0]
    if data[offset:offset + 4] != b"PE\0\0":
        raise ValueError("无效的 PE 签名")
    sections, optional_size = unpack_from("<H12xH", data, offset + 6)
    optional = offset + 24
    magic = unpack_from("<H", data, optional)[0]
    directory_offset = {0x10B: 96, 0x20B: 112}.get(magic)
    if directory_offset is None or optional_size < directory_offset:
        raise ValueError("无效的 PE 可选头")
    checksum = optional + 64
    header_size = unpack_from("<I", data, optional + 60)[0]
    section_table = optional + optional_size
    if not section_table + 40 * sections <= header_size <= len(data):
        raise ValueError("PE 节表超出头部")
    has_security = (
        optional_size >= directory_offset + 40
        and unpack_from("<I", data, optional + directory_offset - 4)[0] >= 5
    )
    directory = optional + directory_offset + 32
    certificate_start, certificate_size = unpack_from("<II", data, directory) if has_security else (0, 0)
    content_end = certificate_start if certificate_size else len(data)
    if not header_size <= content_end <= len(data) or certificate_size > len(data) - content_end:
        raise ValueError("PE 证书表超出文件")

    # Authenticode 摘要跳过 CheckSum 和 Security Directory，对映像原始节依偏移排序。
    digest = sha1()
    digest.update(data[:checksum])
    if has_security:
        digest.update(data[checksum + 4:directory])
        digest.update(data[directory + 8:header_size])
    else:
        digest.update(data[checksum + 4:header_size])
    ranges = []
    for index in range(sections):
        size, raw = unpack_from("<II", data, section_table + index * 40 + 16)
        if size:
            ranges.append((raw, size))
    hashed = header_size
    last_end = header_size
    for raw, size in sorted(ranges):
        if not last_end <= raw < raw + size <= content_end:
            raise ValueError("PE 节数据重叠或超出摘要范围")
        digest.update(data[raw:raw + size])
        hashed += size
        last_end = raw + size
    digest.update(data[hashed:content_end])
    return digest.digest()


class Catalogs:
    """维护当前 guest 的目录管理员和可枚举的显式本地成员索引。"""

    def __init__(self, emulator: Emulator, read_file: Callable[[CallContext, int], bytes | None]):
        """绑定已有虚拟文件句柄读取和 WinTrust 目录 API。"""
        self._read_file = read_file
        self._index: dict[bytes, tuple[str, ...]] = {}
        self._admins: set[int] = set()
        self._matches: dict[int, tuple[int, bytes, int, str]] = {}
        self._next = 0x66000000
        for name, method in {
            "CryptCATAdminAcquireContext": self._acquire,
            "CryptCATAdminReleaseContext": self._release,
            "CryptCATAdminCalcHashFromFileHandle": self._hash,
            "CryptCATAdminEnumCatalogFromHash": self._enum,
            "CryptCATCatalogInfoFromContext": self._info,
            "CryptCATAdminReleaseCatalogContext": self._release_match,
        }.items():
            emulator.hook_api("wintrust.dll", name)(method)

    def configure(self, members: Mapping[bytes, Iterable[str]]) -> None:
        """登记摘要到虚拟目录路径的索引，每个结果仍可独立验证。"""
        index: dict[bytes, tuple[str, ...]] = {}
        for digest, entries in members.items():
            paths = tuple(entries)
            if len(digest) != _HASH_SIZE or any(
                not path or "\0" in path or len(wide_z(path)) > 520 for path in paths
            ):
                raise ValueError("目录索引需要 SHA-1 摘要和 MAX_PATH 内的 guest 路径")
            index[digest] = tuple(dict.fromkeys(paths))
        self._index = index

    def _acquire(self, context: CallContext) -> int:
        """创建本地目录管理员句柄。"""
        output, subsystem, flags = (context.arg(i) for i in range(3))
        if not output or flags & 0xFFFFFFFF:
            context.last_error = 87
            return 0
        if subsystem:
            context.read(subsystem, 16)
        handle = self._next
        self._next += 1
        context.write(output, pack("<Q", handle))
        self._admins.add(handle)
        return 1

    def _release(self, context: CallContext) -> int:
        """关闭管理员句柄，并收回仍由它拥有的枚举结果。"""
        handle = context.arg(0)
        if handle not in self._admins or context.arg(1) & 0xFFFFFFFF:
            context.last_error = 87
            return 0
        self._admins.remove(handle)
        self._matches = {key: row for key, row in self._matches.items() if row[0] != handle}
        return 1

    def _hash(self, context: CallContext) -> int:
        """读取真实 guest 文件并回写成员摘要或所需缓冲区长度。"""
        file, length, output, flags = (context.arg(i) for i in range(4))
        if not length or flags & 0xFFFFFFFF or file in (0, 0xFFFFFFFFFFFFFFFF):
            context.last_error = 87
            return 0
        capacity = unpack("<I", context.read(length, 4))[0] if output else 0
        context.write(length, pack("<I", _HASH_SIZE))
        if not output or capacity < _HASH_SIZE:
            context.last_error = 122
            return 1
        data = self._read_file(context, file)
        if data is None:
            return 0
        try:
            digest = member_digest(data)
        except (StructError, ValueError):
            context.last_error = 193
            return 0
        context.write(output, digest)
        return 1

    def _enum(self, context: CallContext) -> int:
        """遍历具有指定真实摘要的本地目录路径。"""
        admin, digest, length, flags, prior = (context.arg(i) for i in range(5))
        if admin not in self._admins or not digest or length & 0xFFFFFFFF != _HASH_SIZE or flags & 0xFFFFFFFF:
            context.last_error = 87
            return 0
        value = context.read(digest, _HASH_SIZE)
        previous = unpack("<Q", context.read(prior, 8))[0] if prior else 0
        start = 0
        if previous:
            row = self._matches.get(previous)
            if row is None or row[:2] != (admin, value):
                context.last_error = 87
                return 0
            start = row[2] + 1
            del self._matches[previous]
        paths = self._index.get(value, ())
        if start >= len(paths):
            context.last_error = 1168
            return 0
        handle = self._next
        self._next += 1
        self._matches[handle] = (admin, value, start, paths[start])
        return handle

    def _info(self, context: CallContext) -> int:
        """把目录的 guest 路径写入 CATALOG_INFO。"""
        handle, output, flags = (context.arg(i) for i in range(3))
        match = self._matches.get(handle)
        if match is None or not output or flags & 0xFFFFFFFF or context.read(output, 4) != pack("<I", _CATALOG_INFO_SIZE):
            context.last_error = 87
            return 0
        context.write(output + 4, wide_z(match[3]).ljust(520, b"\0"))
        return 1

    def _release_match(self, context: CallContext) -> int:
        """释放该管理员关联的单个目录枚举句柄。"""
        admin, handle, flags = (context.arg(i) for i in range(3))
        match = self._matches.get(handle)
        if match is None or match[0] != admin or flags & 0xFFFFFFFF:
            context.last_error = 87
            return 0
        del self._matches[handle]
        return 1
