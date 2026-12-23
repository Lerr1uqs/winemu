"""装配 guest DLL 和脚本环境提供的进程内 COM 类。"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID, uuid5

from ._winemu import WinEmuError

if TYPE_CHECKING:
    from collections.abc import Callable

    from . import CallContext, Emulator

_IID_CLASS_FACTORY = UUID("00000001-0000-0000-c000-000000000046").bytes_le
_IID_UNKNOWN = UUID("00000000-0000-0000-c000-000000000046").bytes_le


class GuidProvider:
    """用可重放命名空间生成当前 guest 的 COM GUID。"""

    def __init__(self, emulator: Emulator, namespace: UUID):
        """安装 GUID 创建和 UTF-16 格式化接口。"""
        self._namespace = namespace
        self._next = 0
        for library in ("ole32.dll", "combase.dll"):
            emulator.hook_api(library, "CoCreateGuid")(self._create)
            emulator.hook_api(library, "StringFromGUID2")(self._format)

    def _create(self, context: CallContext) -> int:
        """按 COM 的结构布局回写一个可重放的 RFC 9562 GUID。"""
        output = context.arg(0)
        if not output:
            return 0x80070057
        guid = uuid5(self._namespace, str(self._next))
        context.write(output, guid.bytes_le)
        self._next += 1
        return 0

    def _format(self, context: CallContext) -> int:
        """把 GUID 写成含括号和尾部 NUL 的 39 个 UTF-16 单元。"""
        pointer, output, count = (context.arg(i) for i in range(3))
        if not pointer or not output or not 39 <= count & 0xFFFFFFFF <= 0x7FFFFFFF:
            return 0
        guid = UUID(bytes_le=context.read(pointer, 16))
        text = "{" + str(guid).upper() + "}\0"
        context.write(output, text.encode("utf-16-le"))
        return len(text)


class ComServers:
    """显式登记的 guest COM DLL 及其类工厂。"""

    def __init__(self, emulator: Emulator):
        """绑定同一进程的 guest 内存和执行入口。"""
        self._emulator = emulator
        self._factories: dict[bytes, int | Callable[[CallContext, bytes, int], int]] = {}
        for library in ("ole32.dll", "combase.dll"):
            self._emulator.hook_api(library, "CoCreateInstance")(self._create_instance)

    def register(self, clsid: UUID, factory: int) -> None:
        """登记真实 DLL 导出的类工厂地址。"""
        self._factories[clsid.bytes_le] = factory

    def register_provider(self, clsid: UUID, factory: Callable[[CallContext, bytes, int], int]) -> None:
        """登记由 WinEmu 环境提供的本地 COM 类。"""
        self._factories[clsid.bytes_le] = factory

    def _create_instance(self, context: CallContext) -> int:
        """按 COM ABI 调用类工厂，创建实例后释放临时工厂引用。"""
        clsid, outer, scope, iid, output = (context.arg(i) for i in range(5))
        if not (clsid and iid and output):
            return 0x80070057
        context.write(output, bytes(8))
        if outer:
            return 0x80040110
        library_factory = self._factories.get(context.read(clsid, 16))
        if library_factory is None or not scope & 1:
            return 0x80040154
        if callable(library_factory):
            return library_factory(context, context.read(iid, 16), output)
        temporary = self._emulator.allocate(24)
        try:
            context.write(temporary, _IID_CLASS_FACTORY)
            code = context.call(library_factory, clsid, temporary, temporary + 16) & 0xFFFFFFFF
            if code & 0x80000000:
                return code
            factory = int.from_bytes(context.read(temporary + 16, 8), "little")
            if factory == 0:
                raise WinEmuError("DllGetClassObject 成功但没有返回类工厂")
            vtable = int.from_bytes(context.read(factory, 8), "little")
            release = int.from_bytes(context.read(vtable + 16, 8), "little")
            create = int.from_bytes(context.read(vtable + 24, 8), "little")
            code = context.call(create, factory, 0, iid, output) & 0xFFFFFFFF
            context.call(release, factory)
            return code
        finally:
            self._emulator.free(temporary)
