"""Python 补环境共用的 Win32 字符串 ABI。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ._winemu import WinEmuError

if TYPE_CHECKING:
    from . import CallContext


def read_wide_chars(context: CallContext, pointer: int) -> bytes:
    """从 LPCWSTR 读取以 NUL 结尾的 UTF-16LE，不跨越未映射页预读。"""
    data = bytearray()
    for offset in range(0, 65536, 2):
        unit = context.read(pointer + offset, 2)
        if unit == b"\0\0":
            return bytes(data)
        data.extend(unit)
    raise WinEmuError("Win32 字符串缺少终止字符")


def read_wide(context: CallContext, pointer: int) -> str:
    """把可选 Win32 宽字符串参数解码为 Python 字符串。"""
    return read_wide_chars(context, pointer).decode("utf-16-le", errors="surrogatepass") if pointer else ""


def read_ansi(context: CallContext, pointer: int) -> str:
    """按 guest ANSI 约定读取可选的 NUL 结尾 UTF-8 字符串。"""
    if not pointer:
        return ""
    data = bytearray()
    for offset in range(32768):
        unit = context.read(pointer + offset, 1)
        if unit == bytes(1):
            return data.decode("utf-8")
        data.extend(unit)
    raise WinEmuError("Win32 字符串缺少终止字符")


def wide_z(value: str) -> bytes:
    """生成末尾带一个宽 NUL 的 Win32 字符串。"""
    return value.encode("utf-16-le") + bytes(2)
