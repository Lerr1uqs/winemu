"""虚拟测试 TPM 的只读清单和 Windows TBS 上下文。"""

from __future__ import annotations

from struct import Struct, pack, unpack
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import CallContext, Emulator

_BAD_PARAMETER = 0x80284002
_INVALID_OUTPUT = 0x80284003
_INVALID_CONTEXT = 0x80284004
_INSUFFICIENT_BUFFER = 0x80284005
_INVALID_CONTEXT_PARAMS = 0x80284007
_BUFFER_TOO_LARGE = 0x8028400E
_TPM_NOT_FOUND = 0x8028400F
_MAX_BUFFER = 256 * 1024

_HEADER = Struct(">HII")
_CAPABILITY = Struct(">III")
_NO_SESSIONS = 0x8001
_READ_PUBLIC = 0x173
_GET_CAPABILITY = 0x17A
_TPM_PROPERTIES = 6
# 只公开 WinEmu 测试设备实际实现的固定清单字段。
_PROPERTIES = (
    (0x100, int.from_bytes(b"2.0\0", "big")),
    (0x105, int.from_bytes(b"WEMU", "big")),
    (0x106, int.from_bytes(b"WinE", "big")),
    (0x107, int.from_bytes(b"mu\0\0", "big")),
    (0x10B, 1),
    (0x10C, 0),
)


class TpmInventory:
    """本地 TBS 句柄、固定属性清单和未配置对象的 ReadPublic 返回。"""

    def __init__(self, emulator: Emulator):
        """安装虚拟 TBS 路由，句柄在当前 guest 进程中独立管理。"""
        self._next_handle = 1
        self._handles: set[int] = set()
        apis = {
            "Tbsi_GetDeviceInfo": self._device_info,
            "Tbsi_Context_Create": self._create_context,
            "Tbsip_Context_Close": self._close_context,
            "Tbsip_Submit_Command": self._submit,
        }
        for name, callback in apis.items():
            emulator.hook_api("tbs.dll", name)(callback)

    def _device_info(self, context: CallContext) -> int:
        """提供合成设备的 TPM 2.0 协议版本，保留字段置零。"""
        size, output = context.arg(0) & 0xFFFFFFFF, context.arg(1)
        if size < 16 or not output:
            return _BAD_PARAMETER
        context.write(output, pack("<IIII", 2, 2, 0, 0))
        return 0

    def _create_context(self, context: CallContext) -> int:
        """按 TBS_CONTEXT_PARAMS2 请求创建虚拟 TPM 2.0 上下文。"""
        parameters, output = context.arg(0), context.arg(1)
        if not output:
            return _INVALID_OUTPUT
        context.write(output, bytes(8))
        if not parameters:
            return _BAD_PARAMETER
        (version,) = unpack("<I", context.read(parameters, 4))
        if version == 1:
            return _TPM_NOT_FOUND
        if version != 2:
            return _INVALID_CONTEXT_PARAMS
        (flags,) = unpack("<I", context.read(parameters + 4, 4))
        if flags & ~0x07:
            return _INVALID_CONTEXT_PARAMS
        if not flags & 0x04:
            return _TPM_NOT_FOUND
        handle = self._next_handle
        self._next_handle += 1
        context.write(output, pack("<Q", handle))
        self._handles.add(handle)
        return 0

    def _close_context(self, context: CallContext) -> int:
        """使 TBS 句柄失效并保留其它上下文。"""
        handle = context.arg(0)
        if handle not in self._handles:
            return _INVALID_CONTEXT
        self._handles.remove(handle)
        return 0

    def _submit(self, context: CallContext) -> int:
        """检查 TBS 缓冲区，把指令交给虚拟设备并回写实际响应长度。"""
        handle, locality, priority, command, size, output, length = (context.arg(i) for i in range(7))
        locality &= 0xFFFFFFFF
        priority &= 0xFFFFFFFF
        size &= 0xFFFFFFFF
        if handle not in self._handles:
            return _INVALID_CONTEXT
        if not length or not output:
            return _INVALID_OUTPUT
        if locality or priority not in (100, 200, 300, 400, 0x80000000) or not command or size < _HEADER.size:
            return _BAD_PARAMETER
        (available,) = unpack("<I", context.read(length, 4))
        if max(size, available) > _MAX_BUFFER:
            return _BUFFER_TOO_LARGE
        tag, packet_size, code = _HEADER.unpack(context.read(command, _HEADER.size))
        if tag != _NO_SESSIONS or packet_size != size:
            return _BAD_PARAMETER

        error, body = 0, b""
        if code == _READ_PUBLIC:
            # 虚拟 TPM 没有预置对象，句柄 1 返回标准的 TPM_RC_HANDLE。
            error = 0x18B if size == _HEADER.size + 4 else 0x142
        elif code != _GET_CAPABILITY:
            error = 0x143  # TPM_RC_COMMAND_CODE
        elif size != _HEADER.size + _CAPABILITY.size:
            error = 0x142  # TPM_RC_COMMAND_SIZE
        else:
            capability, first, count = _CAPABILITY.unpack(context.read(command + _HEADER.size, _CAPABILITY.size))
            if capability == _TPM_PROPERTIES:
                body = self._fixed_properties(first, count)
            else:
                error = 0x1C4  # TPM_RC_VALUE，参数 1

        response = _HEADER.pack(_NO_SESSIONS, _HEADER.size + len(body), error) + body
        context.write(length, pack("<I", len(response)))
        if available < len(response):
            return _INSUFFICIENT_BUFFER
        context.write(output, response)
        context.record_provider_status(f"tpm2!{code:#x}", error)
        return 0

    def _fixed_properties(self, first: int, count: int) -> bytes:
        """按 TPM 的属性号排序返回一页固定属性，并提供分页标记。"""
        properties = [(key, value) for key, value in _PROPERTIES if key >= first]
        selected = properties[:count]
        return (
            pack(">BII", int(len(selected) < len(properties)), _TPM_PROPERTIES, len(selected))
            + b"".join(pack(">II", key, value) for key, value in selected)
        )
