"""来回暂停与恢复的 guest 调试会话，以及可序列化的执行现场。"""

from dataclasses import dataclass
from threading import Event
from typing import Literal, TYPE_CHECKING

from ._winemu import NativeMemoryAccess, NativeSnapshot, NativeRuntime, StopKind

if TYPE_CHECKING:
    from . import Emulator

StopReason = Literal["entry", "pause", "step", "breakpoint", "watchpoint", "returned", "exited"]


@dataclass(frozen=True)
class MemoryAccess:
    """触发监视或故障的 guest 指令及访存范围。"""

    thread: int
    pc: int
    address: int
    size: int
    kind: str

    @classmethod
    def from_native(cls, record: NativeMemoryAccess) -> "MemoryAccess":
        """将后端现场投影成可以序列化的记录。"""
        return cls(record.thread, record.pc, record.address, record.size, record.kind)


@dataclass(frozen=True)
class StackFrame:
    """调用帧的实际地址、栈地址以及 PE 符号定位。"""

    address: int
    stack_pointer: int
    module: str | None
    rva: int | None
    symbol: str | None


@dataclass(frozen=True)
class GuestSnapshot:
    """一次 guest 停点或失败的寄存器、回溯及故障访存。"""

    thread: int
    registers: dict[str, int]
    frames: tuple[StackFrame, ...]
    unwind_end: str
    access: MemoryAccess | None

    @classmethod
    def from_native(cls, snapshot: NativeSnapshot) -> "GuestSnapshot":
        """把 Rust 调试记录复制成 Python 数据。"""
        return cls(
            snapshot.thread,
            dict(snapshot.registers),
            tuple(
                StackFrame(f.address, f.stack_pointer, f.module, f.rva, f.symbol)
                for f in snapshot.frames
            ),
            snapshot.unwind_end,
            MemoryAccess.from_native(snapshot.access) if snapshot.access is not None else None,
        )

    @classmethod
    def from_error(cls, error: BaseException) -> "GuestSnapshot | None":
        """获取执行失败时保留在异常上的 guest 现场。"""
        snapshot = getattr(error, "guest_snapshot", None)
        return cls.from_native(snapshot) if isinstance(snapshot, NativeSnapshot) else None


@dataclass(frozen=True)
class DebugStop:
    """当前暂停原因、guest 现场或已完成调用的返回值。"""

    reason: StopReason
    snapshot: GuestSnapshot | None = None
    access: MemoryAccess | None = None
    result: int | None = None


class DebugSession:
    """在同一宿主线程控制一次 guest 调用，其他线程可请求暂停。"""

    def __init__(self, emulator: "Emulator", native: NativeRuntime):
        """保存准备好的入口现场，首次继续由调用者控制。"""
        self._emulator = emulator
        self._native = native
        self._pause = Event()
        self._done = False
        self.stop = DebugStop("entry", GuestSnapshot.from_native(native.debug_snapshot()))

    def request_pause(self) -> None:
        """请求在下一次调试指令片边界暂停，不访问后端线程状态。"""
        self._pause.set()

    def resume(self) -> DebugStop:
        """从当前现场运行到断点、监视、暂停请求或返回。"""
        return self._advance(step=False)

    # 兼容使用原方法名的调试脚本。
    continue_ = resume

    def step(self) -> DebugStop:
        """执行一条 guest 指令或到达更早发生的调试停点。"""
        return self._advance(step=True)

    def cancel(self) -> None:
        """结束当前 guest 调用，保留最近的现场供检查。"""
        if not self._done:
            self._native.cancel()
            self._done = True

    def _advance(self, *, step: bool) -> DebugStop:
        """处理普通回调，在调试控制停点才交回调用者。"""
        if self._done:
            raise ValueError("guest 调试会话已结束")
        try:
            while True:
                if self._pause.is_set():
                    self._pause.clear()
                    return self._snapshot("pause")
                stop = self._native.advance_debug(step)
                if stop.kind in (StopKind.Returned, StopKind.Exited):
                    self._done = True
                    self.stop = DebugStop(
                        "returned" if stop.kind == StopKind.Returned else "exited",
                        result=stop.value,
                    )
                    return self.stop
                if stop.kind == StopKind.Breakpoint:
                    self._emulator._dispatch_callback(stop)
                    return self._snapshot("breakpoint")
                if stop.kind == StopKind.Watchpoint:
                    access = MemoryAccess.from_native(stop.access) if stop.access else None
                    return self._snapshot("watchpoint", access)
                if stop.kind == StopKind.DebugLimit:
                    if step:
                        return self._snapshot("step")
                else:
                    self._emulator._dispatch_callback(stop)
                    if step:
                        return self._snapshot("step")
        except BaseException as error:
            self._emulator._capture_callback_failure(error)
            self.cancel()
            raise

    def _snapshot(self, reason: StopReason, access: MemoryAccess | None = None) -> DebugStop:
        """更新会话公开的暂停现场。"""
        self.stop = DebugStop(
            reason, GuestSnapshot.from_native(self._native.debug_snapshot()), access
        )
        return self.stop
