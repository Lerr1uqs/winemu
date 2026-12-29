"""Windows 经典事件日志，记录由当前 guest 配置。"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from struct import Struct, pack
from typing import TYPE_CHECKING

from ._abi import read_ansi, read_wide, wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

_RECORD = Struct("<IIIIIIHHHHIIIIII")
_MAX_BUFFER = 0x7FFFF


@dataclass(frozen=True)
class EventLogEntry:
    """一条合成事件记录，时间为 UTC Unix 秒。"""

    source: str
    event_id: int
    timestamp: int
    strings: tuple[str, ...] = ()
    data: bytes = b""
    event_type: int = 4
    computer: str = "WINEMU"

    def serialize(self, index: int, *, wide: bool = True) -> bytes:
        """生成 EVENTLOGRECORD，偏移均相对于记录开头并保留尾部长度。"""
        if not self.source or any("\0" in value for value in (self.source, self.computer, *self.strings)):
            raise ValueError("事件记录字符串不能包含内嵌 NUL，来源不能为空")
        if not 0 <= self.event_id <= 0xFFFFFFFF or not 0 <= self.timestamp <= 0xFFFFFFFF:
            raise ValueError("事件 ID 和时间必须是无符号 DWORD")
        if self.event_type not in (0, 1, 2, 4, 8, 16) or len(self.strings) > 0xFFFF:
            raise ValueError("事件类型或替换字符串数量无效")
        def encode(value: str) -> bytes:
            """使用读取接口要求的字符宽度，包括 NUL 结尾。"""
            return wide_z(value) if wide else value.encode("utf-8") + b"\0"

        names = encode(self.source) + encode(self.computer)
        strings = b"".join(encode(value) for value in self.strings)
        string_offset = _RECORD.size + len(names)
        data_offset = string_offset + len(strings)
        body = names + strings + self.data
        padding = bytes((-len(body)) % 4)
        size = _RECORD.size + len(body) + len(padding) + 4
        if size > _MAX_BUFFER:
            raise ValueError("事件记录超出 ReadEventLog 的最大缓冲区")
        header = _RECORD.pack(
            size, 0x654C664C, index, self.timestamp, self.timestamp, self.event_id,
            self.event_type, len(self.strings), 0, 0, 0, string_offset, 0, 0,
            len(self.data), data_offset,
        )
        return header + body + padding + pack("<I", size)


@dataclass
class _Reader:
    """一个打开的日志视图及其独立的顺序读位置。"""

    records: tuple[tuple[bytes, bytes], ...]
    last_index: int | None = None


class EventLogs:
    """管理 guest 日志通道和只读句柄。"""

    def __init__(self, emulator: Emulator):
        """安装经典事件日志的 Win32 路由。"""
        self._logs: dict[str, tuple[tuple[bytes, bytes], ...]] = {"application": (), "system": ()}
        self._readers: dict[int, _Reader] = {}
        self._next = 0x61000000
        for name, hook in {
            "OpenEventLogW": self._open,
            "OpenEventLogA": partial(self._open, wide=False),
            "ReadEventLogW": self._read,
            "ReadEventLogA": partial(self._read, wide=False),
            "CloseEventLog": self._close,
            "GetNumberOfEventLogRecords": self._count,
            "GetOldestEventLogRecord": self._oldest,
        }.items():
            emulator.hook_api("advapi32.dll", name)(hook)

    def configure(self, channel: str, entries: Iterable[EventLogEntry]) -> None:
        """配置一个日志通道，新打开的句柄读取这份记录。"""
        if not channel or "\0" in channel:
            raise ValueError("日志通道名称无效")
        self._logs[channel.casefold()] = tuple(
            (entry.serialize(index, wide=False), entry.serialize(index))
            for index, entry in enumerate(entries, 1)
        )

    def _open(self, context: CallContext, *, wide: bool = True) -> int:
        """解析本地通道并打开独立读取游标。"""
        read_name = read_wide if wide else read_ansi
        server = read_name(context, context.arg(0)).casefold()
        if server not in ("", ".", "winemu", r"\\winemu"):
            context.last_error = 53
            return 0
        channel = read_name(context, context.arg(1)).casefold()
        if channel == "security":
            context.last_error = 5
            return 0
        if not channel:
            context.last_error = 87
            return 0
        handle = self._next
        self._next += 1
        self._readers[handle] = _Reader(self._logs.get(channel, self._logs["application"]))
        return handle

    def _read(self, context: CallContext, *, wide: bool = True) -> int:
        """按顺序或记录号读取完整记录，短缓冲区时不移动游标。"""
        handle, flags, offset, output, capacity, count, minimum = (context.arg(i) for i in range(7))
        reader = self._readers.get(handle)
        if reader is None:
            context.last_error = 6
            return 0
        flags &= 0xFFFFFFFF
        capacity &= 0xFFFFFFFF
        if not count or not minimum or not output or capacity > _MAX_BUFFER or flags not in (5, 6, 9, 10):
            context.last_error = 87
            return 0
        direction = -1 if flags & 8 else 1
        if flags & 2:
            index = (offset & 0xFFFFFFFF) - 1
        elif reader.last_index is None:
            index = 0 if direction == 1 else len(reader.records) - 1
        else:
            index = reader.last_index + direction

        context.write(count, bytes(4))
        context.write(minimum, bytes(4))
        if not 0 <= index < len(reader.records):
            context.last_error = 38
            return 0
        encoding = int(wide)
        first = reader.records[index][encoding]
        if len(first) > capacity:
            context.write(minimum, pack("<I", len(first)))
            context.last_error = 122
            return 0

        records = bytearray()
        while 0 <= index < len(reader.records):
            entry = reader.records[index][encoding]
            if len(records) + len(entry) > capacity:
                break
            records.extend(entry)
            index += direction
        context.write(output, bytes(records))
        context.write(count, pack("<I", len(records)))
        reader.last_index = index - direction
        return 1

    def _count(self, context: CallContext) -> int:
        """回写句柄视图中的记录数。"""
        return self._stat(context, oldest=False)

    def _oldest(self, context: CallContext) -> int:
        """回写最早的记录号，空日志使用零。"""
        return self._stat(context, oldest=True)

    def _stat(self, context: CallContext, *, oldest: bool) -> int:
        """处理计数和最早记录号共用的句柄及 DWORD 输出。"""
        reader = self._readers.get(context.arg(0))
        if reader is None or not context.arg(1):
            context.last_error = 6 if reader is None else 87
            return 0
        count = len(reader.records)
        context.write(context.arg(1), pack("<I", int(count > 0) if oldest else count))
        return 1

    def _close(self, context: CallContext) -> int:
        """关闭由 OpenEventLog 返回的读句柄。"""
        if self._readers.pop(context.arg(0), None) is None:
            context.last_error = 6
            return 0
        return 1
