"""WinINet 的同步 HTTP 句柄和脚本配置的离线响应。"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from struct import pack, unpack
from typing import TYPE_CHECKING, TypeAlias

from ._abi import read_ansi, read_wide, wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

_HTTP: int = 3
_INTERNET_ASYNC: int = 0x10000000
_SECURE: int = 0x00800000
_CANNOT_CONNECT: int = 12029
_INCORRECT_HANDLE_TYPE: int = 12018
_RequestKey: TypeAlias = tuple[str, int, str, str]


@dataclass(frozen=True)
class _Session:
    """InternetOpen 创建的同步会话。"""


@dataclass(frozen=True)
class _Connection:
    """保存父会话及 HTTP 服务的端点。"""

    parent: int
    host: str
    port: int
    context: int


@dataclass
class _Request:
    """保存父连接和请求信息，每次发送重置响应游标。"""

    parent: int
    method: str
    path: str
    secure: bool
    context: int
    body: bytes | None = None
    offset: int = 0


_Handle: TypeAlias = _Session | _Connection | _Request


class WinInet:
    """从 guest 配置返回 HTTP 响应，应用以 WinINet 协议访问。"""

    def __init__(self, emulator: Emulator) -> None:
        """安装 A/W 入口并准备各自独立的句柄和响应表。"""
        self._handles: dict[int, _Handle] = {}
        self._responses: dict[_RequestKey, bytes] = {}
        self._next = 0x68000000
        for name, callback in {
            "InternetOpenA": self._open,
            "InternetOpenW": self._open,
            "InternetConnectA": partial(self._connect, wide=False),
            "InternetConnectW": self._connect,
            "HttpOpenRequestA": partial(self._request, wide=False),
            "HttpOpenRequestW": self._request,
            "HttpSendRequestA": partial(self._send, wide=False),
            "HttpSendRequestW": self._send,
            "InternetReadFile": self._read,
            "InternetQueryOptionA": partial(self._query, wide=False),
            "InternetQueryOptionW": self._query,
            "InternetCloseHandle": self._close,
        }.items():
            emulator.hook_api("wininet.dll", name)(callback)

    def configure(self, host: str, path: str, body: bytes, *, method: str, port: int) -> None:
        """为端点与 HTTP 请求目标配置一份固定响应字节。"""
        if not host or any(character.isspace() for character in host) or "\0" in host:
            raise ValueError("HTTP fixture 的 host 必须是非空主机名")
        if not path.startswith("/") or "\0" in path or not method.isascii() or not method.isalpha():
            raise ValueError("HTTP fixture 需要绝对请求路径和 ASCII 方法名")
        if not 1 <= port <= 65535:
            raise ValueError("HTTP fixture 的 port 必须在 1 到 65535 之间")
        self._responses[host.casefold(), port, method.upper(), path] = bytes(body)

    def _insert(self, value: _Handle) -> int:
        """发布一个新的 guest HINTERNET。"""
        handle = self._next
        self._next += 1
        self._handles[handle] = value
        return handle

    def _open(self, ctx: CallContext) -> int:
        """建立同步会话，使用 guest 内置的虚拟响应表。"""
        access = ctx.arg(1) & 0xFFFFFFFF
        if access not in (0, 1, 4) or ctx.arg(4) & _INTERNET_ASYNC:
            ctx.last_error = 12009
            return 0
        return self._insert(_Session())

    def _connect(self, ctx: CallContext, *, wide: bool = True) -> int:
        """建立 HTTP 连接句柄，发送请求时才查找响应。"""
        handle = ctx.arg(0)
        if not isinstance(self._handles.get(handle), _Session):
            ctx.last_error = _INCORRECT_HANDLE_TYPE
            return 0
        read_name = read_wide if wide else read_ansi
        host = read_name(ctx, ctx.arg(1))
        if not host or ctx.arg(5) & 0xFFFFFFFF != _HTTP:
            ctx.last_error = 87
            return 0
        port = ctx.arg(2) & 0xFFFF or 80
        return self._insert(_Connection(handle, host, port, ctx.arg(7)))

    def _request(self, ctx: CallContext, *, wide: bool = True) -> int:
        """保存请求方法和目标路径，缺省方法为 GET。"""
        handle = ctx.arg(0)
        if not isinstance(self._handles.get(handle), _Connection):
            ctx.last_error = _INCORRECT_HANDLE_TYPE
            return 0
        read_name = read_wide if wide else read_ansi
        method = read_name(ctx, ctx.arg(1)).upper() or "GET"
        path = read_name(ctx, ctx.arg(2)) or "/"
        return self._insert(_Request(handle, method, path, bool(ctx.arg(6) & _SECURE), ctx.arg(7)))

    def _send(self, ctx: CallContext, *, wide: bool = True) -> int:
        """匹配预置响应，未配置的端点返回连接失败。"""
        request = self._handles.get(ctx.arg(0))
        if not isinstance(request, _Request):
            ctx.last_error = _INCORRECT_HANDLE_TYPE
            return 0
        if (wide and ctx.arg(2) & 0xFFFFFFFF == 0xFFFFFFFF) or (
            ctx.arg(4) & 0xFFFFFFFF and not ctx.arg(3)
        ):
            ctx.last_error = 87
            return 0
        connection = self._handles[request.parent]
        assert isinstance(connection, _Connection)
        request.body = self._responses.get(
            (connection.host.casefold(), connection.port, request.method, request.path)
        )
        request.offset = 0
        if request.body is None:
            ctx.last_error = _CANNOT_CONNECT
            return 0
        return 1

    def _read(self, ctx: CallContext) -> int:
        """按调用方的缓冲区分块读响应，EOF 返回成功及零字节。"""
        handle, output, capacity, transferred = (ctx.arg(i) for i in range(4))
        if not transferred:
            ctx.last_error = 87
            return 0
        ctx.write(transferred, bytes(4))
        request = self._handles.get(handle)
        if not isinstance(request, _Request):
            ctx.last_error = _INCORRECT_HANDLE_TYPE
            return 0
        if request.body is None:
            ctx.last_error = 12019
            return 0
        chunk = request.body[request.offset : request.offset + (capacity & 0xFFFFFFFF)]
        if chunk:
            ctx.write(output, chunk)
            ctx.write(transferred, pack("<I", len(chunk)))
            request.offset += len(chunk)
        return 1

    def _query(self, ctx: CallContext, *, wide: bool = True) -> int:
        """查询句柄类型、上下文值和请求 URL，报告所需的字节容量。"""
        raw, option, output, size = (ctx.arg(i) for i in range(4))
        handle = self._handles.get(raw)
        if handle is None or not size:
            ctx.last_error = 6 if handle is None else 87
            return 0
        option &= 0xFFFFFFFF
        if option == 9:  # INTERNET_OPTION_HANDLE_TYPE
            data = pack(
                "<I",
                1 if isinstance(handle, _Session) else 4 if isinstance(handle, _Connection) else 13,
            )
        elif option == 45:  # INTERNET_OPTION_CONTEXT_VALUE
            data = pack("<Q", 0 if isinstance(handle, _Session) else handle.context)
        elif option == 34 and isinstance(handle, _Request):  # INTERNET_OPTION_URL
            connection = self._handles[handle.parent]
            assert isinstance(connection, _Connection)
            scheme = "https" if handle.secure else "http"
            host = (
                connection.host
                if connection.port == (443 if handle.secure else 80)
                else f"{connection.host}:{connection.port}"
            )
            url = f"{scheme}://{host}{handle.path}"
            data = wide_z(url) if wide else url.encode("utf-8") + b"\0"
        else:
            ctx.last_error = 12009
            return 0
        (capacity,) = unpack("<I", ctx.read(size, 4))
        ctx.write(size, pack("<I", len(data)))
        if not output or capacity < len(data):
            ctx.last_error = 122
            return 0
        ctx.write(output, data)
        return 1

    def _close(self, ctx: CallContext) -> int:
        """关闭选定句柄及依赖于它的子连接和请求。"""
        handle = ctx.arg(0)
        if handle not in self._handles:
            ctx.last_error = 6
            return 0
        pending = [handle]
        while pending:
            current = pending.pop()
            del self._handles[current]
            pending.extend(
                child
                for child, data in self._handles.items()
                if not isinstance(data, _Session) and data.parent == current
            )
        return 1
