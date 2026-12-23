"""把 EncodePointer 和 DecodePointer 接到授权的原生 ntdll。"""

from __future__ import annotations

from secrets import token_bytes
from struct import pack
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import CallContext, Emulator, PathArg

_PROCESS_COOKIE = 36


def install_native_pointer_codec(emulator: Emulator, path: PathArg) -> None:
    """执行原生编解码，仅为该 guest 建立独立的进程 cookie。"""
    from . import Emulator

    # 这两个导出只消费数值。系统组件单独装载，调用方的 DLL 图由自身导入决定。
    native = Emulator()
    ntdll = native.load(path, initialize=False)
    encode = native.resolve(ntdll, "RtlEncodePointer")
    decode = native.resolve(ntdll, "RtlDecodePointer")
    address = native.resolve(ntdll, "ZwQueryInformationProcess")
    cookie = token_bytes(4)

    def query_process_cookie(context: CallContext) -> int | None:
        """为本 guest 自身的 ProcessCookie 查询提供原生 ABI。"""
        handle, info, output, length, returned = (context.arg(i) for i in range(5))
        if info & 0xFFFFFFFF != _PROCESS_COOKIE:
            return None
        if handle != 0xFFFFFFFFFFFFFFFF:
            return 0xC0000008  # STATUS_INVALID_HANDLE
        if length & 0xFFFFFFFF != 4:
            return 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
        if not output:
            return 0xC000000D  # STATUS_INVALID_PARAMETER
        context.write(output, cookie)
        if returned:
            context.write(returned, pack("<I", 4))
        return 0

    def encode_pointer(context: CallContext) -> int:
        """把指针按整数值交给系统组件的编码函数。"""
        return native.call(encode, context.arg(0))

    def decode_pointer(context: CallContext) -> int:
        """使用同一系统组件与 cookie 执行解码。"""
        return native.call(decode, context.arg(0))

    native.interceptor.attach(address, on_enter=query_process_cookie)
    for module in ("kernel32.dll", "kernelbase.dll"):
        emulator.hook_api(module, "EncodePointer")(encode_pointer)
        emulator.hook_api(module, "DecodePointer")(decode_pointer)
