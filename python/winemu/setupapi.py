"""SetupAPI 只读设备与接口枚举，使用 WinEmu 虚拟盘资料。"""

from __future__ import annotations

from struct import Struct, pack, unpack
from typing import TYPE_CHECKING
from uuid import UUID

from ._abi import read_wide, wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

VIRTUAL_DISK_NAME = "WinEmu Virtual Disk"
_DISK_INTERFACE = UUID("53f56307-b6bf-11d0-94f2-00a0c91efb8b")
_DISK_CLASS = UUID("4d36e967-e325-11ce-bfc1-08002be10318").bytes_le
_DEVICE_PROPERTIES = UUID("a45c254e-df1c-4efd-8020-67d146a850e0").bytes_le
_INSTANCE_ID = UUID("78c34fc8-104a-4aca-9ea4-524d52996e57").bytes_le
_DISK_INSTANCE = r"ROOT\WINEMU_DISK\0000"
_DISK_PATH = wide_z(r"\\?\ROOT#WINEMU_DISK#0000#{" + str(_DISK_INTERFACE) + "}")
_DEVICE_STRUCT = Struct("<I16sIQ")
_PROPERTIES = {
    (_DEVICE_PROPERTIES, 2): (0x12, wide_z(VIRTUAL_DISK_NAME)),
    (_DEVICE_PROPERTIES, 3): (0x2012, wide_z(r"ROOT\WINEMU_DISK") + bytes(2)),
    (_DEVICE_PROPERTIES, 9): (0x12, wide_z("DiskDrive")),
    (_DEVICE_PROPERTIES, 10): (0x0D, _DISK_CLASS),
    (_DEVICE_PROPERTIES, 13): (0x12, wide_z("WinEmu")),
    (_DEVICE_PROPERTIES, 14): (0x12, wide_z(VIRTUAL_DISK_NAME)),
    (_INSTANCE_ID, 256): (0x12, wide_z(_DISK_INSTANCE)),
}


class SetupDevices:
    """每个信息集保留按类与枚举器筛选后的本地虚拟设备视图。"""

    def __init__(self, emulator: Emulator):
        """注册设备接口枚举、属性读回和信息集生命周期 API。"""
        self._next = 0x63000000
        self._sets: dict[int, tuple[bool, bool]] = {}
        for name, hook in {
            "SetupDiGetClassDevsW": self._open,
            "SetupDiEnumDeviceInterfaces": self._enum_interfaces,
            "SetupDiEnumDeviceInfo": self._enum_devices,
            "SetupDiGetDeviceInterfaceDetailW": self._detail,
            "SetupDiGetDevicePropertyW": self._property,
            "SetupDiDestroyDeviceInfoList": self._close,
        }.items():
            emulator.hook_api("setupapi.dll", name)(hook)

    def _open(self, context: CallContext) -> int:
        """按 Setup 类、接口类及枚举器筛选虚拟磁盘。"""
        class_id, enumerator, _, flags = (context.arg(i) for i in range(4))
        flags &= 0xFFFFFFFF
        if flags & ~0x1F or (not class_id and not flags & 4):
            context.last_error = 87
            return 0xFFFFFFFFFFFFFFFF
        with_interfaces = bool(flags & 0x10)
        expected = _DISK_INTERFACE.bytes_le if with_interfaces else _DISK_CLASS
        matches_class = bool(flags & 4) or context.read(class_id, 16) == expected
        source = read_wide(context, enumerator).casefold()
        matches_enumerator = source in ("", "root") or (with_interfaces and source == _DISK_INSTANCE.casefold())
        handle = self._next
        self._next += 1
        self._sets[handle] = (matches_class and matches_enumerator, with_interfaces)
        return handle

    def _enum_interfaces(self, context: CallContext) -> int:
        """返回信息集中的磁盘接口，输出保留当前信息集标识。"""
        handle, device, kind, index, output = (context.arg(i) for i in range(5))
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        if not kind or not self._valid_header(context, output):
            context.last_error = 87
            return 0
        if device and context.read(device, _DEVICE_STRUCT.size) != self._device_data(handle):
            context.last_error = 87
            return 0
        if not all(inventory) or index & 0xFFFFFFFF or context.read(kind, 16) != _DISK_INTERFACE.bytes_le:
            context.last_error = 259
            return 0
        context.write(output, self._interface_data(handle))
        return 1

    def _enum_devices(self, context: CallContext) -> int:
        """枚举经过设备类筛选后的设备信息元素。"""
        handle, index, output = (context.arg(i) for i in range(3))
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        if not self._valid_header(context, output):
            context.last_error = 87
            return 0
        if not inventory[0] or index & 0xFFFFFFFF:
            context.last_error = 259
            return 0
        context.write(output, self._device_data(handle))
        return 1

    def _detail(self, context: CallContext) -> int:
        """按两阶段缓冲区协议返回虚拟接口路径和关联设备。"""
        handle, interface, output, capacity, required, device = (context.arg(i) for i in range(6))
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        if not all(inventory) or not interface or context.read(interface, _DEVICE_STRUCT.size) != self._interface_data(handle):
            context.last_error = 87
            return 0
        if device:
            if not self._valid_header(context, device):
                context.last_error = 87
                return 0
            context.write(device, self._device_data(handle))
        size = len(_DISK_PATH) + 4
        if required:
            context.write(required, pack("<I", size))
        if not output or capacity & 0xFFFFFFFF < size:
            context.last_error = 122
            return 0
        if unpack("<I", context.read(output, 4))[0] != 8:
            context.last_error = 1784
            return 0
        context.write(output + 4, _DISK_PATH)
        return 1

    def _property(self, context: CallContext) -> int:
        """按标准 DEVPROPKEY 查设备属性并返回正确的类型和大小。"""
        handle, device, key, kind, output, size, required, flags = (context.arg(i) for i in range(8))
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        if flags & 0xFFFFFFFF or not device or not key or not kind or not inventory[0]:
            context.last_error = 87
            return 0
        if context.read(device, _DEVICE_STRUCT.size) != self._device_data(handle):
            context.last_error = 87
            return 0
        key_id = unpack("<16sI", context.read(key, 20))
        value = _PROPERTIES.get(key_id)
        if value is None:
            context.last_error = 1168
            return 0
        value_type, data = value
        context.write(kind, pack("<I", value_type))
        if required:
            context.write(required, pack("<I", len(data)))
        if not output or size & 0xFFFFFFFF < len(data):
            context.last_error = 122
            return 0
        context.write(output, data)
        return 1

    def _close(self, context: CallContext) -> int:
        """释放整个设备信息集及其接口上下文。"""
        if self._sets.pop(context.arg(0), None) is None:
            context.last_error = 6
            return 0
        return 1

    @staticmethod
    def _valid_header(context: CallContext, pointer: int) -> bool:
        """校验共同的 Win64 设备信息结构长度。"""
        return pointer != 0 and context.read(pointer, 4) == pack("<I", _DEVICE_STRUCT.size)

    @staticmethod
    def _device_data(handle: int) -> bytes:
        """序列化虚拟盘的 SP_DEVINFO_DATA。"""
        return _DEVICE_STRUCT.pack(_DEVICE_STRUCT.size, _DISK_CLASS, 1, handle)

    @staticmethod
    def _interface_data(handle: int) -> bytes:
        """序列化可访问的虚拟磁盘接口。"""
        return _DEVICE_STRUCT.pack(_DEVICE_STRUCT.size, _DISK_INTERFACE.bytes_le, 1, handle)
