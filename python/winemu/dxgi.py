"""只读 DXGI 工厂和虚拟显示适配器的 COM 接口。"""

from __future__ import annotations

from dataclasses import dataclass
from struct import pack
from typing import TYPE_CHECKING
from uuid import UUID

from .com import _IID_UNKNOWN
from .display import virtual_adapter

if TYPE_CHECKING:
    from . import ApiHook, CallContext, Emulator

_OBJECT_IID = UUID("aec22fb8-76f3-4639-9be0-28eb43a67a2e").bytes_le
_FACTORY_IID = UUID("7b7166ec-21c7-44ae-b21a-c9ae321ae369").bytes_le
_ADAPTER_IID = UUID("2411e7e1-12ac-4ccf-bd14-9798e8534dc0").bytes_le
_NO_INTERFACE = 0x80004002
_INVALID_CALL = 0x887A0001
_NOT_FOUND = 0x887A0002


@dataclass
class _Object:
    """DXGI 对象的接口、外部引用和可选父工厂。"""

    iid: bytes
    parent: int = 0
    references: int = 1


class DxgiInventory:
    """用本地显示清单实现 DXGI 基本工厂与适配器查询。"""

    def __init__(self, emulator: Emulator):
        """注册真实 Win64 COM vtable 可调用的服务跳板。"""
        self._emulator = emulator
        self._objects: dict[int, _Object] = {}
        self._tables: dict[bytes, int] = {}
        common = (
            self._query_interface, self._add_ref, self._release,
            self._unsupported, self._unsupported, self._unsupported, self._get_parent,
        )
        methods: dict[bytes, tuple[ApiHook, ...]] = {
            _FACTORY_IID: (*common, self._enum_adapters) + (self._unsupported,) * 4,
            _ADAPTER_IID: (*common, self._enum_outputs, self._desc, self._unsupported),
        }
        targets: dict[ApiHook, int] = {}
        for iid, table in methods.items():
            slots = []
            for method in table:
                if method not in targets:
                    name = method.__name__
                    emulator.hook_api("winemu.dxgi.dll", name)(method)
                    targets[method] = emulator.resolve("winemu.dxgi.dll", name)
                slots.append(targets[method])
            address = emulator.allocate(len(table) * 8)
            emulator.write(address, pack(f"<{len(slots)}Q", *slots))
            self._tables[iid] = address
        emulator.hook_api("dxgi.dll", "CreateDXGIFactory")(self._create)

    def _object(self, iid: bytes, parent: int = 0) -> int:
        """在 guest 发布 COM 对象，并由子对象持有父工厂引用。"""
        address = self._emulator.allocate(8)
        self._emulator.write(address, pack("<Q", self._tables[iid]))
        self._objects[address] = _Object(iid, parent)
        if parent:
            self._objects[parent].references += 1
        return address

    def _create(self, context: CallContext) -> int:
        """按 IID 创建可枚举本地显示设备的 DXGI 工厂。"""
        iid, output = context.arg(0), context.arg(1)
        if not iid or not output:
            return _INVALID_CALL
        context.write(output, bytes(8))
        if context.read(iid, 16) not in (_FACTORY_IID, _OBJECT_IID, _IID_UNKNOWN):
            return _NO_INTERFACE
        context.write(output, pack("<Q", self._object(_FACTORY_IID)))
        return 0

    def _publish_interface(self, context: CallContext, address: int, iid: int, output: int) -> int:
        """查询自身或父对象的接口并为调用方持有引用。"""
        if not output or not iid:
            return 0x80004003  # E_POINTER
        context.write(output, bytes(8))
        obj = self._objects.get(address)
        if obj is None or context.read(iid, 16) not in (obj.iid, _OBJECT_IID, _IID_UNKNOWN):
            return _NO_INTERFACE
        context.write(output, pack("<Q", address))
        obj.references += 1
        return 0

    def _query_interface(self, context: CallContext) -> int:
        """实现两个 DXGI 对象的 IUnknown::QueryInterface。"""
        return self._publish_interface(context, context.arg(0), context.arg(1), context.arg(2))

    def _add_ref(self, context: CallContext) -> int:
        """增加 DXGI 对象引用。"""
        obj = self._objects[context.arg(0)]
        obj.references += 1
        return obj.references

    def _drop(self, address: int) -> int:
        """释放 DXGI 对象及其内部持有的父引用。"""
        obj = self._objects[address]
        obj.references -= 1
        if not obj.references:
            self._emulator.free(address)
            del self._objects[address]
            if obj.parent:
                self._drop(obj.parent)
        return obj.references

    def _release(self, context: CallContext) -> int:
        """归还调用方持有的 DXGI 引用。"""
        return self._drop(context.arg(0))

    def _get_parent(self, context: CallContext) -> int:
        """返回虚拟适配器的工厂接口。"""
        parent = self._objects[context.arg(0)].parent
        return self._publish_interface(context, parent, context.arg(1), context.arg(2))

    def _enum_adapters(self, context: CallContext) -> int:
        """枚举 guest 的唯一虚拟显示适配器。"""
        factory, index, output = (context.arg(i) for i in range(3))
        if not output:
            return _INVALID_CALL
        context.write(output, bytes(8))
        if index & 0xFFFFFFFF:
            return _NOT_FOUND
        context.write(output, pack("<Q", self._object(_ADAPTER_IID, factory)))
        return 0

    def _desc(self, context: CallContext) -> int:
        """读取同一份 User32 显示清单并生成 DXGI_ADAPTER_DESC。"""
        output = context.arg(1)
        if not output:
            return _INVALID_CALL
        adapter = virtual_adapter(self._emulator, context)
        if adapter is None:
            return _NOT_FOUND
        description, _ = adapter
        # 清单适配器无 PCI 厂商号、渲染资源与专用显存。LUID 仅用于同一 guest 内的引用。
        context.write(output, description + pack("<4I3QII", 0, 0, 0, 0, 0, 0, 0, 1, 0))
        return 0

    def _enum_outputs(self, context: CallContext) -> int:
        """当前适配器是未接到渲染桌面的设备，输出枚举立即结束。"""
        output = context.arg(2)
        if not output:
            return _INVALID_CALL
        context.write(output, bytes(8))
        return _NOT_FOUND

    def _unsupported(self, _context: CallContext) -> int:
        """使用标准 HRESULT 报告渲染对象等未覆盖的接口。"""
        return 0x80004001
