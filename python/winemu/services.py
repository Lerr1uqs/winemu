"""当前 guest 的只读服务控制管理器和已配置服务。"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from struct import Struct, pack, unpack
from typing import TYPE_CHECKING

from ._abi import read_ansi, read_wide, wide_z

if TYPE_CHECKING:
    from . import CallContext, Emulator

_ENUM_ROW = Struct("<QQ9I4x")
_CONFIG = Struct("<III4xQQI4xQQQ")


@dataclass(frozen=True)
class Service:
    """一条 guest 服务配置，保留 Windows 服务类型、启动类型和状态。"""

    name: str
    display_name: str
    binary_path: str
    service_type: int = 0x10
    start_type: int = 3
    running: bool = False
    process_id: int = 0

    def __post_init__(self) -> None:
        """在脚本输入边界校验服务名和枚举字段。"""
        if not self.name or any("\0" in value for value in (self.name, self.display_name, self.binary_path)):
            raise ValueError("服务名不能为空，字符串不能包含内嵌 NUL")
        if self.service_type not in (1, 2, 0x10, 0x20) or self.start_type not in range(5):
            raise ValueError("无效的服务类型或启动类型")
        if not 0 <= self.process_id <= 0xFFFFFFFF or (self.process_id and not self.running):
            raise ValueError("进程 ID 必须是 DWORD，停止的服务没有进程 ID")


@dataclass(frozen=True)
class _Handle:
    """服务管理器和单个服务句柄共用号码空间，并携带访问权限。"""

    access: int
    service: Service | None = None


class ServiceManager:
    """提供 Win32 SCM 的本地枚举、打开和查询配置路径。"""

    def __init__(self, emulator: Emulator):
        """注册 guest 路由和独立句柄账本。"""
        self._services: dict[str, Service] = {}
        self._handles: dict[int, _Handle] = {}
        self._next = 0x62000000
        for name, hook in {
            "OpenSCManagerW": self._open_manager,
            "OpenSCManagerA": partial(self._open_manager, wide=False),
            "OpenServiceW": self._open,
            "OpenServiceA": partial(self._open, wide=False),
            "QueryServiceStatus": self._status,
            "QueryServiceConfigW": self._query,
            "EnumServicesStatusExW": self._enumerate,
            "CloseServiceHandle": self._close,
        }.items():
            emulator.hook_api("advapi32.dll", name)(hook)

    def configure(self, services: Iterable[Service]) -> None:
        """安装当前 guest 服务清单。Windows 服务名不区分大小写。"""
        entries: dict[str, Service] = {}
        for service in services:
            key = service.name.casefold()
            if key in entries:
                raise ValueError(f"重复的服务名 {service.name}")
            entries[key] = service
        self._services = dict(sorted(entries.items()))

    def _insert(self, handle: _Handle) -> int:
        """返回当前 guest 唯一的 SCM 句柄。"""
        value = self._next
        self._next += 1
        self._handles[value] = handle
        return value

    def _open_manager(self, context: CallContext, *, wide: bool = True) -> int:
        """连接本地服务数据库并授予查询类权限。"""
        read_name = read_wide if wide else read_ansi
        machine = read_name(context, context.arg(0)).casefold()
        name = read_name(context, context.arg(1)).casefold()
        access = context.arg(2) & 0xFFFFFFFF
        if machine not in ("", ".", "winemu", r"\\winemu"):
            context.last_error = 53
            return 0
        if name not in ("", "servicesactive"):
            context.last_error = 1065
            return 0
        if access & ~0x00020005:
            context.last_error = 5
            return 0
        return self._insert(_Handle(access | 1))

    def _open(self, context: CallContext, *, wide: bool = True) -> int:
        """按名称获得服务查询句柄。"""
        manager = self._handles.get(context.arg(0))
        if manager is None or manager.service is not None:
            context.last_error = 6
            return 0
        access = context.arg(2) & 0xFFFFFFFF
        if access & ~0x00020005:
            context.last_error = 5
            return 0
        read_name = read_wide if wide else read_ansi
        name = read_name(context, context.arg(1))
        service = self._services.get(name.casefold())
        if service is None:
            context.last_error = 1060
            return 0
        return self._insert(_Handle(access, service))

    def _status(self, context: CallContext) -> int:
        """按 SERVICE_QUERY_STATUS 权限回写七个 DWORD 的服务状态。"""
        opened = self._handles.get(context.arg(0))
        output = context.arg(1)
        if opened is None or opened.service is None:
            context.last_error = 6
            return 0
        if not opened.access & 4:
            context.last_error = 5
            return 0
        if not output:
            context.last_error = 87
            return 0
        service = opened.service
        context.write(output, pack("<7I", service.service_type, 4 if service.running else 1, 0, 0, 0, 0, 0))
        return 1

    def _query(self, context: CallContext) -> int:
        """回写 x64 QUERY_SERVICE_CONFIGW 和同一缓冲区内的字符串。"""
        handle, output, capacity, needed = (context.arg(i) for i in range(4))
        opened = self._handles.get(handle)
        if opened is None or opened.service is None:
            context.last_error = 6
            return 0
        if not opened.access & 1:
            context.last_error = 5
            return 0
        if not needed:
            context.last_error = 87
            return 0
        service = opened.service
        binary = wide_z(service.binary_path)
        display = wide_z(service.display_name)
        size = _CONFIG.size + len(binary) + len(display)
        context.write(needed, pack("<I", size))
        if not output or (capacity & 0xFFFFFFFF) < size:
            context.last_error = 122
            return 0
        strings = output + _CONFIG.size
        context.write(output, _CONFIG.pack(service.service_type, service.start_type, 1,
                                           strings, 0, 0, 0, 0, strings + len(binary)) + binary + display)
        return 1

    def _enumerate(self, context: CallContext) -> int:
        """筛选服务，并按 ENUM_SERVICE_STATUS_PROCESSW 对结果分页。"""
        handle, level, kind, state, output, capacity, needed, count, resume, group = (
            context.arg(i) for i in range(10)
        )
        manager = self._handles.get(handle)
        if manager is None or manager.service is not None:
            context.last_error = 6
            return 0
        if not manager.access & 4:
            context.last_error = 5
            return 0
        kind &= 0xFFFFFFFF
        state &= 0xFFFFFFFF
        capacity = min(capacity & 0xFFFFFFFF, 256 * 1024)
        if level & 0xFFFFFFFF or not kind or state not in (1, 2, 3) or not needed or not count:
            context.last_error = 87
            return 0
        group_name = read_wide(context, group)
        rows = [
            (service, wide_z(service.name), wide_z(service.display_name))
            for service in self._services.values()
            if service.service_type & kind and state & (1 if service.running else 2) and not group_name
        ]
        start = unpack("<I", context.read(resume, 4))[0] if resume else 0
        if start > len(rows):
            context.last_error = 87
            return 0
        remaining = rows[start:]
        sizes = [_ENUM_ROW.size + len(name) + len(display) for _, name, display in remaining]
        copied, total = 0, 0
        if output:
            for size in sizes:
                if total + size > capacity:
                    break
                copied += 1
                total += size

        headers, strings = bytearray(), bytearray()
        string_base = output + copied * _ENUM_ROW.size
        for service, name, display in remaining[:copied]:
            name_ptr = string_base + len(strings)
            headers.extend(_ENUM_ROW.pack(
                name_ptr, name_ptr + len(name), service.service_type, 4 if service.running else 1,
                0, 0, 0, 0, 0, service.process_id, 0,
            ))
            strings.extend(name)
            strings.extend(display)
        if copied:
            context.write(output, bytes(headers + strings))
        context.write(count, pack("<I", copied))
        context.write(needed, pack("<I", sum(sizes[copied:])))
        if resume:
            context.write(resume, pack("<I", start + copied if copied < len(remaining) else 0))
        if copied < len(remaining):
            context.last_error = 234
            return 0
        return 1

    def _close(self, context: CallContext) -> int:
        """释放 SCM 或服务句柄，保持服务数据库不变。"""
        if self._handles.pop(context.arg(0), None) is None:
            context.last_error = 6
            return 0
        return 1
