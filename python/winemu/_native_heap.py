"""从同一次 guest 执行提取原生堆的地址和系统调用证据。"""

from typing import NotRequired, TypedDict

from . import Emulator, EventRecord, Instruction


class HeapBinding(TypedDict):
    """堆导出的解析地址、所属映像和执行记录。"""

    address: int
    module: str | None
    executed: bool


class HeapSyscall(TypedDict):
    """来自 guest 的系统调用指令和返回状态。"""

    service: str
    address: int
    status: int


class HeapEvidence(TypedDict):
    """原生堆执行的结构化报告字段。"""

    asset: str
    modules: dict[str, dict[str, int]]
    bindings: dict[str, HeapBinding]
    native_heap_executed: bool
    syscalls: list[HeapSyscall]
    dropped_instructions: NotRequired[int]


def heap_evidence(
    emu: Emulator, instructions: list[Instruction], events: list[EventRecord], asset: str,
) -> HeapEvidence:
    """核对解析地址所在的映像，并标记本次 trace 实际命中的入口。"""
    modules = [module for module in emu.modules if module.name in ("kernel32.dll", "kernelbase.dll", "ntdll.dll")]
    executed = {instruction.address for instruction in instructions}
    bindings: dict[str, HeapBinding] = {}
    for library, symbols in (
        ("kernel32.dll", ("GetProcessHeap", "HeapAlloc", "HeapFree")),
        ("ntdll.dll", ("RtlAllocateHeap", "RtlFreeHeap")),
    ):
        for symbol in symbols:
            address = emu.resolve(library, symbol)
            module = next((module for module in modules if module.base <= address < module.base + module.size), None)
            bindings[f"{library}!{symbol}"] = {
                "address": address, "module": module.name if module else None, "executed": address in executed,
            }

    native_entries = ("ntdll.dll!RtlAllocateHeap", "ntdll.dll!RtlFreeHeap")
    heap_names = {name.rsplit("!", 1)[1] for name in bindings}
    fallback = any(event.kind == "api" and event.name and event.name.rsplit("!", 1)[-1] in heap_names
                   for event in events)
    return {
        "asset": asset,
        "modules": {module.name: {"base": module.base, "size": module.size} for module in modules},
        "bindings": bindings,
        "native_heap_executed": not fallback and all(
            bindings[name]["module"] == "ntdll.dll" and bindings[name]["executed"] for name in native_entries
        ),
        "syscalls": [
            {"service": event.name, "address": event.address, "status": event.value}
            for event in events
            if event.kind == "syscall" and event.name is not None and event.address is not None and event.value is not None
        ],
    }
