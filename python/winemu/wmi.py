"""只读的本地 WMI 提供程序，数据来自 WinEmu guest。"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum
import re
from struct import pack, unpack
from typing import TYPE_CHECKING, TypeAlias
from uuid import UUID

from ._abi import read_wide_chars as _wide_string
from ._winemu import WinEmuError
from .com import _IID_UNKNOWN
from .display import virtual_adapter
from .setupapi import VIRTUAL_DISK_NAME

if TYPE_CHECKING:
    from . import ApiHook, CallContext, Emulator
    from .com import ComServers

_CLSID_LOCATOR = UUID("4590f811-1d3a-11d0-891f-00aa004b2e24")
_WQL = re.compile(
    r"\s*SELECT\s+(\*|\w+(?:\s*,\s*\w+)*)\s+FROM\s+(\w+)"
    r"(?:\s+WHERE\s+(\w+)\s*=\s*([0-9]{1,10}))?\s*",
    re.IGNORECASE | re.ASCII,
)
_INVALID_ARGUMENT = 0x80041008
_UNSUPPORTED = 0x8004100C
_WBEM_S_FALSE = 0x40001
_RPC_DEFAULT = 0xFFFFFFFF


class _CimType(IntEnum):
    """WMI 属性的 CIM 类型，VARIANT 存储类型由属性读取器投影。"""

    STRING = 8
    UINT16 = 18
    UINT32 = 19
    UINT64 = 21


_Property: TypeAlias = str | tuple[_CimType, int]
_Row: TypeAlias = dict[str, _Property]
_VIRTUAL_DEVICES: dict[str, _Row] = {
    "win32_baseboard": {
        "manufacturer": "WinEmu", "product": "WinEmu Virtual Board", "serialnumber": "WINEMU-BOARD-0",
    },
    "win32_computersystemproduct": {
        # 标准属性在没有系统 UUID 时仍返回固定格式的全零 BSTR。
        "vendor": "WinEmu", "name": "WinEmu Virtual Machine", "uuid": str(UUID(int=0)),
    },
    "win32_systemenclosure": {"manufacturer": "WinEmu", "serialnumber": "WINEMU-ENCLOSURE-0"},
    "win32_diskdrive": {
        "index": (_CimType.UINT32, 0), "model": VIRTUAL_DISK_NAME, "serialnumber": "WINEMU-DISK-0",
    },
}


class _Interface(Enum):
    """本地对象各自的 COM IID 与 vtable 槽数。"""

    LOCATOR = ("dc12a687-737f-11cf-884d-00aa004b2e24", 4)
    SERVICES = ("9556dc99-828c-11cf-a37e-00aa003240c7", 26)
    ENUMERATOR = ("027947e1-d731-11ce-a357-000000000001", 8)
    ROW = ("dc12a681-737f-11cf-884d-00aa004b2e24", 27)

    def __init__(self, iid: str, slots: int):
        """在加载模块时转换成 Windows GUID 内存布局。"""
        self.iid = UUID(iid).bytes_le
        self.slots = slots


@dataclass
class _Object:
    """保存一份 guest COM 对象的引用及可选查询结果。"""

    interface: _Interface
    refs: int = 1
    fields: _Row | None = None
    consumed: bool = False
    forward_only: bool = False
    proxy_settings: tuple[int, int] = (3, 2)


def _bstr(context: CallContext, pointer: int) -> str:
    """按长度读取 BSTR，保留字符串内部的 NUL。"""
    if not pointer:
        return ""
    (byte_length,) = unpack("<I", context.read(pointer - 4, 4))
    return context.read(pointer, byte_length).decode("utf-16-le", errors="surrogatepass")


class WmiInventory:
    """在 guest 中实现本机清单查询，共用 Win32 系统信息和目录模型。"""

    def __init__(self, emulator: Emulator, com: ComServers):
        """为只读 WMI 对象生成稳定的 guest 方法跳板。"""
        self._emulator = emulator
        self._objects: dict[int, _Object] = {}
        self._strings: set[int] = set()
        self._vtables: dict[_Interface, int] = {}
        self._ole_hooks()
        unknown = (self._query_interface, self._add_ref, self._release)
        unimplemented = self._method("Unsupported", self._unsupported)
        methods: dict[_Interface, dict[int, ApiHook]] = {
            _Interface.LOCATOR: {3: self._connect},
            _Interface.SERVICES: {20: self._exec_query},
            _Interface.ENUMERATOR: {3: self._reset, 4: self._next},
            _Interface.ROW: {4: self._property},
        }
        for interface, overrides in methods.items():
            slots = [unimplemented] * interface.slots
            for index, method in enumerate(unknown):
                slots[index] = self._method(f"{interface.name}.{method.__name__}", method)
            for index, method in overrides.items():
                slots[index] = self._method(f"{interface.name}.{method.__name__}", method)
            table = emulator.allocate(len(slots) * 8)
            emulator.write(table, pack(f"<{len(slots)}Q", *slots))
            self._vtables[interface] = table
        for module in ("ole32.dll", "combase.dll"):
            emulator.hook_api(module, "CoSetProxyBlanket")(self._set_local_blanket)
            emulator.hook_api(module, "CoQueryProxyBlanket")(self._query_local_blanket)
        com.register_provider(_CLSID_LOCATOR, self._activate)

    def _method(self, name: str, method: ApiHook) -> int:
        """注册 Python 回调，并取回可由 guest COM 间接调用的地址。"""
        library = "winemu.wmi.dll"
        self._emulator.hook_api(library, name)(method)
        return self._emulator.resolve(library, name)

    def _ole_hooks(self) -> None:
        """接入查询字符串和 VARIANT 使用的 OLE Automation 接口。"""
        methods = (
            (2, "SysAllocString", self._sys_alloc_string),
            (4, "SysAllocStringLen", self._sys_alloc_string_len),
            (6, "SysFreeString", self._sys_free_string),
            (7, "SysStringLen", self._sys_string_len),
            (8, "VariantInit", self._variant_init),
            (9, "VariantClear", self._variant_clear),
        )
        for ordinal, name, method in methods:
            self._emulator.hook_api("oleaut32.dll", name)(method)
            self._emulator.hook_api("oleaut32.dll", ordinal)(method)

    def _allocate_string(self, data: bytes) -> int:
        """将 BSTR 的字节长度、字符串和终止符写到同一 guest 分配。"""
        start = self._emulator.allocate(len(data) + 6)
        self._emulator.write(start, pack("<I", len(data)) + data + b"\0\0")
        pointer = start + 4
        self._strings.add(pointer)
        return pointer

    def _free_string(self, pointer: int) -> None:
        """释放由当前 OLE Automation 路由分配的字符串。"""
        if pointer:
            if pointer not in self._strings:
                raise WinEmuError("OLE Automation 收到不属于当前分配器的 BSTR")
            self._emulator.free(pointer - 4)
            self._strings.remove(pointer)

    def _sys_alloc_string(self, context: CallContext) -> int:
        """从 NUL 结尾的宽字符串构造 BSTR。"""
        pointer = context.arg(0)
        return self._allocate_string(_wide_string(context, pointer)) if pointer else 0

    def _sys_alloc_string_len(self, context: CallContext) -> int:
        """从明确长度构造 BSTR，空源分配初始化为零的字符串。"""
        pointer = context.arg(0)
        size = (context.arg(1) & 0xFFFFFFFF) * 2
        if size > 0xFFFFFFFF:
            return 0
        if pointer:
            return self._allocate_string(context.read(pointer, size))
        # Guest 新分配页已清零，避免在 Python 额外复制字符串主体。
        start = self._emulator.allocate(size + 6)
        self._emulator.write(start, pack("<I", size))
        self._strings.add(start + 4)
        return start + 4

    def _sys_string_len(self, context: CallContext) -> int:
        """获取 BSTR 分配前缀记录的 UTF-16 单元数量。"""
        pointer = context.arg(0)
        return unpack("<I", context.read(pointer - 4, 4))[0] // 2 if pointer else 0

    def _sys_free_string(self, context: CallContext) -> int:
        """释放 guest BSTR。"""
        self._free_string(context.arg(0))
        return 0

    def _variant_init(self, context: CallContext) -> int:
        """将新 VARIANT 初始化为 VT_EMPTY。"""
        context.write(context.arg(0), bytes(24))
        return 0

    def _variant_clear(self, context: CallContext) -> int:
        """释放本提供程序产生的 BSTR，并清空 x64 VARIANT。"""
        address = context.arg(0)
        variant_type, value = unpack("<H6xQ8x", context.read(address, 24))
        if variant_type == 8:
            self._free_string(value)
        elif variant_type not in (0, 1, 3, 19):
            return 0x80020008  # DISP_E_BADVARTYPE
        context.write(address, bytes(24))
        return 0

    def _new_object(self, obj: _Object) -> int:
        """为 COM 对象分配 guest 实例，首字段指向对应 vtable。"""
        address = self._emulator.allocate(8)
        self._emulator.write(address, pack("<Q", self._vtables[obj.interface]))
        self._objects[address] = obj
        return address

    def _activate(self, context: CallContext, iid: bytes, output: int) -> int:
        """激活本地 IWbemLocator，并校验请求的接口类型。"""
        if iid not in (_IID_UNKNOWN, _Interface.LOCATOR.iid):
            return 0x80004002  # E_NOINTERFACE
        context.write(output, pack("<Q", self._new_object(_Object(_Interface.LOCATOR))))
        return 0

    def _query_interface(self, context: CallContext) -> int:
        """对支持的 IID 返回同一对象，增加调用方持有的引用。"""
        address, iid, output = (context.arg(i) for i in range(3))
        if not output:
            return 0x80004003  # E_POINTER
        obj = self._objects[address]
        if context.read(iid, 16) not in (_IID_UNKNOWN, obj.interface.iid):
            context.write(output, bytes(8))
            return 0x80004002
        context.write(output, pack("<Q", address))
        obj.refs += 1
        return 0

    def _add_ref(self, context: CallContext) -> int:
        """增加 guest COM 对象的引用计数。"""
        obj = self._objects[context.arg(0)]
        obj.refs += 1
        return obj.refs

    def _release(self, context: CallContext) -> int:
        """归还引用，最后一个引用退出时释放 guest 对象。"""
        address = context.arg(0)
        obj = self._objects[address]
        obj.refs -= 1
        if obj.refs == 0:
            self._emulator.free(address)
            del self._objects[address]
        return obj.refs

    def _unsupported(self, _context: CallContext) -> int:
        """未实现的只读接口扩展和写操作统一返回 WMI 错误。"""
        return _UNSUPPORTED

    def _connect(self, context: CallContext) -> int:
        """连接虚拟机自身的 ROOT\\CIMV2 命名空间。"""
        output = context.arg(8)
        if not output:
            return _INVALID_ARGUMENT
        context.write(output, bytes(8))
        namespace = _bstr(context, context.arg(1)).casefold()
        if namespace not in (r"root\cimv2", r"\\.\root\cimv2"):
            return 0x8004100E  # WBEM_E_INVALID_NAMESPACE
        flags = context.arg(5) & 0xFFFFFFFF
        if any(context.arg(i) for i in (2, 3, 4, 6, 7)) or flags & ~0x80:
            return _UNSUPPORTED
        context.write(output, pack("<Q", self._new_object(_Object(_Interface.SERVICES))))
        return 0

    def _set_local_blanket(self, context: CallContext) -> int:
        """配置同一 guest 进程内的清单代理，显式远端认证请求保持失败。"""
        proxy, authn, authz, principal, level, impersonation, identity, caps = (context.arg(i) for i in range(8))
        obj = self._objects.get(proxy)
        if obj is None or obj.interface not in (_Interface.SERVICES, _Interface.ENUMERATOR):
            return 0x80004002  # E_NOINTERFACE
        # 本地只读清单受当前 guest 进程约束，支持常见 WMI 客户端的默认和 WINNT 请求。
        # 这里保存本地代理级别，只接受不涉及凭据、委派和报文加密的设置。
        if (
            authn & 0xFFFFFFFF not in (10, _RPC_DEFAULT)
            or authz & 0xFFFFFFFF not in (0, _RPC_DEFAULT)
            or principal or identity or caps & 0xFFFFFFFF
            or level & 0xFFFFFFFF not in (0, 2, 3)
            or impersonation & 0xFFFFFFFF not in (0, 2, 3)
        ):
            return 0x80070057  # E_INVALIDARG
        obj.proxy_settings = (level & 0xFFFFFFFF or 3, impersonation & 0xFFFFFFFF or 2)
        return 0

    def _query_local_blanket(self, context: CallContext) -> int:
        """回读本地代理的实际设置，凭据和服务端名称在本地模型为空。"""
        proxy = self._objects.get(context.arg(0))
        if proxy is None or proxy.interface not in (_Interface.SERVICES, _Interface.ENUMERATOR):
            return 0x80004002
        level, impersonation = proxy.proxy_settings
        outputs = (("<I", 10), ("<I", 0), ("<Q", 0), ("<I", level), ("<I", impersonation), ("<Q", 0), ("<I", 0))
        for index, (layout, value) in enumerate(outputs, start=1):
            pointer = context.arg(index)
            if pointer:
                context.write(pointer, pack(layout, value))
        return 0

    def _exec_query(self, context: CallContext) -> int:
        """执行本地 WQL 投影，实例和字段来自当前 Win32 环境。"""
        language, statement, flags, custom_context, output = (context.arg(i) for i in range(1, 6))
        if not output or not statement or not language:
            return _INVALID_ARGUMENT
        context.write(output, bytes(8))
        if custom_context or (flags & 0xFFFFFFFF) & ~0x30:
            return _UNSUPPORTED
        if _bstr(context, language).casefold() != "wql":
            return 0x80041018  # WBEM_E_INVALID_QUERY_TYPE
        query = _WQL.fullmatch(_bstr(context, statement))
        if query is None:
            return 0x80041017  # WBEM_E_INVALID_QUERY
        projection, classname = (part.casefold() for part in query.groups()[:2])
        filter_name, filter_value = query.groups()[2:]
        fields = self._fields(context, classname)
        if fields is None:
            return 0x80041010  # WBEM_E_INVALID_CLASS
        matches = True
        if filter_name is not None:
            filtered = fields.get(filter_name.casefold())
            if not isinstance(filtered, tuple):
                return 0x80041017  # WBEM_E_INVALID_QUERY
            matches = filtered[1] == int(filter_value)
        if projection != "*":
            selected = [field.strip() for field in projection.split(",")]
            if not all(field in fields for field in selected):
                return 0x80041031  # WBEM_E_INVALID_PROPERTY
            fields = {field: fields[field] for field in selected}
        service = self._objects[context.arg(0)]
        enumerator = _Object(
            _Interface.ENUMERATOR, fields=fields if matches else None, forward_only=bool(flags & 0x20),
            proxy_settings=service.proxy_settings,
        )
        context.write(output, pack("<Q", self._new_object(enumerator)))
        return 0

    def _fields(self, context: CallContext, classname: str) -> _Row | None:
        """从同一 guest 的 Win32 API 读取清单属性。"""
        emu = self._emulator
        if classname == "win32_operatingsystem":
            directory = emu.resolve("kernel32.dll", "GetSystemDirectoryW")
            get_version = emu.resolve("kernel32.dll", "GetVersionExW")
            size = context.call(directory, 0, 0)
            scratch = emu.allocate(max(size * 2, 276))
            try:
                length = context.call(directory, scratch, size)
                path = context.read(scratch, length * 2).decode("utf-16-le")
                context.write(scratch, pack("<I", 276))
                if not context.call(get_version, scratch):
                    raise WinEmuError("无法查询 guest Windows 版本")
                major, minor, build = unpack("<III", context.read(scratch + 4, 12))
            finally:
                emu.free(scratch)
            return {
                "caption": "WinEmu Windows x64 guest",
                "systemdirectory": path,
                "version": f"{major}.{minor}.{build}",
            }
        if classname == "win32_computersystem":
            scratch = emu.allocate(128)
            try:
                name_api = emu.resolve("kernel32.dll", "GetComputerNameExW")
                context.write(scratch, pack("<I", 32))
                if not context.call(name_api, 0, scratch + 8, scratch):
                    raise WinEmuError("无法查询 guest 计算机名称")
                (length,) = unpack("<I", context.read(scratch, 4))
                name = context.read(scratch + 8, length * 2).decode("utf-16-le")
                context.call(emu.resolve("kernel32.dll", "GetNativeSystemInfo"), scratch)
                (processors,) = unpack("<I", context.read(scratch + 32, 4))
            finally:
                emu.free(scratch)
            return {
                "name": name, "numberoflogicalprocessors": (_CimType.UINT32, processors),
                "model": "WinEmu Virtual Machine", "pcsystemtype": (_CimType.UINT16, 0),
            }
        if classname == "win32_physicalmemory":
            scratch = emu.allocate(64)
            try:
                context.write(scratch, pack("<I", 64))
                if not context.call(emu.resolve("kernel32.dll", "GlobalMemoryStatusEx"), scratch):
                    raise WinEmuError("无法读取 guest 内存容量")
                (capacity,) = unpack("<Q", context.read(scratch + 8, 8))
            finally:
                emu.free(scratch)
            return {
                "manufacturer": "WinEmu", "serialnumber": "WINEMU-MEMORY-0", "partnumber": "WINEMU-RAM",
                "capacity": (_CimType.UINT64, capacity),
            }
        if classname == "win32_videocontroller":
            adapter = virtual_adapter(emu, context)
            if adapter is None:
                return None
            description, device_id = (field.decode("utf-16-le").rstrip("\0") for field in adapter)
            return {"description": description, "pnpdeviceid": device_id, "adapterram": (_CimType.UINT32, 0)}
        return _VIRTUAL_DEVICES.get(classname)

    def _reset(self, context: CallContext) -> int:
        """回到清单起点，forward-only 枚举器遵循 WMI 的限制。"""
        obj = self._objects[context.arg(0)]
        if obj.forward_only:
            return _UNSUPPORTED
        obj.consumed = False
        return 0

    def _next(self, context: CallContext) -> int:
        """领取一行清单记录，区分足量返回和枚举结束。"""
        count = context.arg(2) & 0xFFFFFFFF
        output, returned = context.arg(3), context.arg(4)
        if not count or not output or not returned:
            return _INVALID_ARGUMENT
        obj = self._objects[context.arg(0)]
        has_row = not obj.consumed and obj.fields is not None
        context.write(returned, pack("<I", int(has_row)))
        if not has_row:
            return _WBEM_S_FALSE
        context.write(output, pack("<Q", self._new_object(_Object(_Interface.ROW, fields=obj.fields))))
        obj.consumed = True
        return 0 if count == 1 else _WBEM_S_FALSE

    def _property(self, context: CallContext) -> int:
        """将一列 WMI 属性序列化成 VARIANT 和可选 CIMTYPE。"""
        address, name, flags, output, cim_type, flavor = (context.arg(i) for i in range(6))
        if not name or not output or flags & 0xFFFFFFFF:
            return _INVALID_ARGUMENT
        fields = self._objects[address].fields
        assert fields is not None
        field = _wide_string(context, name).decode("utf-16-le", errors="surrogatepass").casefold()
        value = fields.get(field)
        if value is None:
            return 0x80041002  # WBEM_E_NOT_FOUND
        if isinstance(value, str):
            cim, value = _CimType.STRING, value
        else:
            cim, value = value
        if cim in (_CimType.STRING, _CimType.UINT64):
            variant, payload = 8, self._allocate_string(str(value).encode("utf-16-le"))
        else:
            variant, payload = 3, value  # VT_I4 用于 WMI 中的 uint16 和 uint32
        context.write(output, pack("<H6xQ8x", variant, payload))
        if cim_type:
            context.write(cim_type, pack("<I", cim))
        if flavor:
            context.write(flavor, bytes(4))
        return 0
