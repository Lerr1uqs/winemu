"""DXGI 与 WMI 共享的 guest 显示适配器属性读取。"""

from __future__ import annotations

from struct import pack
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import CallContext, Emulator


def virtual_adapter(emulator: Emulator, context: CallContext) -> tuple[bytes, bytes] | None:
    """使用现有 EnumDisplayDevicesW 读取显示描述和设备标识。"""
    scratch = emulator.allocate(840)
    try:
        context.write(scratch, pack("<I", 840))
        enumerate_displays = emulator.resolve("user32.dll", "EnumDisplayDevicesW")
        if not context.call(enumerate_displays, 0, 0, scratch, 0):
            return None
        return context.read(scratch + 68, 256), context.read(scratch + 328, 256)
    finally:
        emulator.free(scratch)
