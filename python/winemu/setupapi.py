"""SetupAPI 只读设备与接口枚举，使用 guest 的计算机和虚拟磁盘资料。"""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct, pack, unpack
from typing import TYPE_CHECKING
from uuid import UUID

from ._abi import read_wide, wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

VIRTUAL_DISK_NAME = "WinEmu Virtual Disk"
_DISK_INTERFACE = UUID("53f56307-b6bf-11d0-94f2-00a0c91efb8b")
_DISK_CLASS = UUID("4d36e967-e325-11ce-bfc1-08002be10318").bytes_le
_COMPUTER_CLASS = UUID("4d36e966-e325-11ce-bfc1-08002be10318").bytes_le
_DEVICE_PROPERTIES = UUID("a45c254e-df1c-4efd-8020-67d146a850e0").bytes_le
_INSTANCE_ID = UUID("78c34fc8-104a-4aca-9ea4-524d52996e57").bytes_le
# 虚拟计算机在 guest 的起始时刻安装，属性采用 64 位 FILETIME。
_FIRST_INSTALL_DATE = (UUID("83da6326-97a6-4088-9453-a1923f573b29").bytes_le, 101)
_DISK_INSTANCE = r"ROOT\WINEMU_DISK\0000"
_DISK_PATH = wide_z(r"\\?\ROOT#WINEMU_DISK#0000#{" + str(_DISK_INTERFACE) + "}")
_DEVICE_STRUCT = Struct("<I16sIQ")


@dataclass(frozen=True)
class _Device:
    """给设备类分配固定的 devnode，并保存可查询的设备属性。"""

    setup_class: bytes
    devnode: int
    properties: dict[tuple[bytes, int], tuple[int, bytes]]


_DISK = _Device(
    _DISK_CLASS,
    1,
    {
        (_DEVICE_PROPERTIES, 2): (0x12, wide_z(VIRTUAL_DISK_NAME)),
        (_DEVICE_PROPERTIES, 3): (0x2012, wide_z(r"ROOT\WINEMU_DISK") + bytes(2)),
        (_DEVICE_PROPERTIES, 9): (0x12, wide_z("DiskDrive")),
        (_DEVICE_PROPERTIES, 10): (0x0D, _DISK_CLASS),
        (_DEVICE_PROPERTIES, 13): (0x12, wide_z("WinEmu")),
        (_DEVICE_PROPERTIES, 14): (0x12, wide_z(VIRTUAL_DISK_NAME)),
        (_INSTANCE_ID, 256): (0x12, wide_z(_DISK_INSTANCE)),
    },
)
_COMPUTER = _Device(
    _COMPUTER_CLASS,
    2,
    {
        (_DEVICE_PROPERTIES, 2): (0x12, wide_z("WinEmu Virtual Computer")),
        (_DEVICE_PROPERTIES, 3): (0x2012, wide_z(r"ROOT\WINEMU_COMPUTER") + bytes(2)),
        (_DEVICE_PROPERTIES, 9): (0x12, wide_z("Computer")),
        (_DEVICE_PROPERTIES, 10): (0x0D, _COMPUTER_CLASS),
        (_DEVICE_PROPERTIES, 13): (0x12, wide_z("WinEmu")),
        (_INSTANCE_ID, 256): (0x12, wide_z(r"ROOT\WINEMU_COMPUTER\0000")),
        _FIRST_INSTALL_DATE: (0x10, pack("<Q", 132_223_104_000_000_000)),
    },
)


class SetupDevices:
    """每个信息集保留按类与枚举器筛选后的本地虚拟设备视图。"""

    def __init__(self, emulator: Emulator):
        """注册设备接口枚举、属性读回和信息集生命周期 API。"""
        self._next = 0x63000000
        self._sets: dict[int, tuple[tuple[_Device, ...], bool]] = {}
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
        """按 Setup 类、接口类及枚举器筛选 guest 已建模的设备。"""
        class_id, enumerator, _, flags = (context.arg(i) for i in range(4))
        flags &= 0xFFFFFFFF
        if flags & ~0x1F or (not class_id and not flags & 4):
            context.last_error = 87
            return 0xFFFFFFFFFFFFFFFF
        with_interfaces = bool(flags & 0x10)
        kind = None if flags & 4 else context.read(class_id, 16)
        source = read_wide(context, enumerator).casefold()
        if with_interfaces:
            matches_enumerator = source in ("", "root", _DISK_INSTANCE.casefold())
            devices = (
                (_DISK,) if matches_enumerator and kind in (None, _DISK_INTERFACE.bytes_le) else ()
            )
        else:
            devices = tuple(
                device
                for device in (_DISK, _COMPUTER)
                if source in ("", "root") and kind in (None, device.setup_class)
            )
        handle = self._next
        self._next += 1
        self._sets[handle] = (devices, with_interfaces)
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
        if device and context.read(device, _DEVICE_STRUCT.size) != self._device_data(handle, _DISK):
            context.last_error = 87
            return 0
        devices, interfaces = inventory
        if (
            not interfaces
            or _DISK not in devices
            or index & 0xFFFFFFFF
            or context.read(kind, 16) != _DISK_INTERFACE.bytes_le
        ):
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
        index &= 0xFFFFFFFF
        if index >= len(inventory[0]):
            context.last_error = 259
            return 0
        context.write(output, self._device_data(handle, inventory[0][index]))
        return 1

    def _detail(self, context: CallContext) -> int:
        """按两阶段缓冲区协议返回虚拟接口路径和关联设备。"""
        handle, interface, output, capacity, required, device = (context.arg(i) for i in range(6))
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        devices, interfaces = inventory
        if (
            not interfaces
            or _DISK not in devices
            or not interface
            or context.read(interface, _DEVICE_STRUCT.size) != self._interface_data(handle)
        ):
            context.last_error = 87
            return 0
        if device:
            if not self._valid_header(context, device):
                context.last_error = 87
                return 0
            context.write(device, self._device_data(handle, _DISK))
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
        handle, device, key, kind, output, size, required, flags = (
            context.arg(i) for i in range(8)
        )
        inventory = self._sets.get(handle)
        if inventory is None:
            context.last_error = 6
            return 0
        if flags & 0xFFFFFFFF or not device or not key or not kind:
            context.last_error = 87
            return 0
        data = context.read(device, _DEVICE_STRUCT.size)
        entry = next(
            (entry for entry in inventory[0] if data == self._device_data(handle, entry)), None
        )
        if entry is None:
            context.last_error = 87
            return 0
        key_id = unpack("<16sI", context.read(key, 20))
        value = entry.properties.get(key_id)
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
    def _device_data(handle: int, device: _Device) -> bytes:
        """序列化当前信息集内设备的 SP_DEVINFO_DATA。"""
        return _DEVICE_STRUCT.pack(_DEVICE_STRUCT.size, device.setup_class, device.devnode, handle)

    @staticmethod
    def _interface_data(handle: int) -> bytes:
        """序列化可访问的虚拟磁盘接口。"""
        return _DEVICE_STRUCT.pack(_DEVICE_STRUCT.size, _DISK_INTERFACE.bytes_le, 1, handle)
