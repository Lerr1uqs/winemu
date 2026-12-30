"""为 guest 提供临时 CryptoAPI 上下文及宿主系统随机字节。"""

from __future__ import annotations

from functools import partial
from secrets import token_bytes
from struct import pack
from typing import TYPE_CHECKING

from ._abi import read_ansi, read_wide

if TYPE_CHECKING:
    from . import CallContext, Emulator

_VERIFY_CONTEXT = 0xF0000000
_SILENT = 0x40
_PROVIDERS = {
    1: (
        "microsoft base cryptographic provider v1.0",
        "microsoft enhanced cryptographic provider v1.0",
    ),
    24: ("microsoft enhanced rsa and aes cryptographic provider",),
}


class CryptoProviders:
    """管理用于随机数等无持久密钥操作的本地 CSP 句柄。"""

    def __init__(self, emulator: Emulator) -> None:
        """注册 CryptoAPI 入口，句柄和生命周期归属当前 guest。"""
        self._contexts: set[int] = set()
        self._next = 0x67000000
        for name, callback in {
            "CryptAcquireContextA": partial(self._acquire, wide=False),
            "CryptAcquireContextW": self._acquire,
            "CryptGenRandom": self._random,
            "CryptReleaseContext": self._release,
            "SystemFunction036": self._rtl_random,
        }.items():
            emulator.hook_api("advapi32.dll", name)(callback)

    def _acquire(self, ctx: CallContext, *, wide: bool = True) -> int:
        """打开带 CRYPT_VERIFYCONTEXT 的临时提供者。"""
        out, container, name, kind, flags = (ctx.arg(i) for i in range(5))
        kind &= 0xFFFFFFFF
        flags &= 0xFFFFFFFF
        if not out:
            ctx.last_error = 87
            return 0
        if flags not in (_VERIFY_CONTEXT, _VERIFY_CONTEXT | _SILENT):
            ctx.last_error = 0x80090016  # NTE_BAD_KEYSET
            return 0
        read_string = read_wide if wide else read_ansi
        if read_string(ctx, container):
            ctx.last_error = 0x80090027  # NTE_INVALID_PARAMETER
            return 0
        names = _PROVIDERS.get(kind)
        if names is None:
            ctx.last_error = 0x80090014  # NTE_BAD_PROV_TYPE
            return 0
        provider = read_string(ctx, name).casefold()
        if provider and provider not in names:
            ctx.last_error = 0x80090017  # NTE_PROV_TYPE_NOT_DEF
            return 0
        handle = self._next
        ctx.write(out, pack("<Q", handle))
        self._contexts.add(handle)
        self._next += 1
        return 1

    def _random(self, ctx: CallContext) -> int:
        """通过宿主 CSPRNG 写出恰好 dwLen 字节。"""
        handle, size, output = (ctx.arg(i) for i in range(3))
        if handle not in self._contexts:
            ctx.last_error = 6
            return 0
        return self._fill_random(ctx, output, size)

    def _rtl_random(self, ctx: CallContext) -> int:
        """处理 CRT 通过 SystemFunction036 请求的不带 CSP 句柄的随机数。"""
        return self._fill_random(ctx, ctx.arg(0), ctx.arg(1))

    @staticmethod
    def _fill_random(ctx: CallContext, output: int, size: int) -> int:
        """共用长度校验并直接填充 guest 缓冲区。"""
        size &= 0xFFFFFFFF
        if size > 64 * 1024 * 1024 or (size and not output):
            ctx.last_error = 87
            return 0
        if size:
            ctx.write(output, token_bytes(size))
        return 1

    def _release(self, ctx: CallContext) -> int:
        """释放上下文；保留标志非零时按 CryptoAPI 的约定报告失败。"""
        handle = ctx.arg(0)
        if handle not in self._contexts:
            ctx.last_error = 6
            return 0
        self._contexts.remove(handle)
        if ctx.arg(1) & 0xFFFFFFFF:
            ctx.last_error = 0x80090009  # NTE_BAD_FLAGS
            return 0
        return 1
