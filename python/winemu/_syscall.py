"""原生 syscall 的声明、参数和替代返回值。"""

from collections.abc import Callable
from dataclasses import dataclass
from inspect import Parameter, signature
from typing import TYPE_CHECKING, TypeAlias

from ._debug import GuestSnapshot
from ._winemu import NativeRuntime

if TYPE_CHECKING:
    from . import Register

SyscallHook: TypeAlias = Callable[..., bool]


class SyscallContext:
    """在原生 syscall 停点读写 guest，按需设置替代返回值。"""

    def __init__(self, native: NativeRuntime, number: int, name: str | None, argc: int) -> None:
        """将本次 syscall 和底层停点关联。"""
        self._native = native
        self.number = number
        self.name = name
        self._argc = argc
        self._return_value: int | None = None

    @property
    def thread(self) -> int:
        """返回触发拦截的 guest 线程号。"""
        return self._native.thread()

    def reg(self, register: "Register") -> int:
        """读取 syscall 停点的寄存器。"""
        return self._native.register(register)

    def snapshot(self) -> GuestSnapshot:
        """读取当前 guest 寄存器和调用栈。"""
        return GuestSnapshot.from_native(self._native.debug_snapshot())

    def read(self, address: int, size: int) -> bytes:
        """读取当前 guest 地址空间。"""
        return self._native.read(address, size)

    def write(self, address: int, data: bytes) -> None:
        """写入 syscall 的输出缓冲区等 guest 内存。"""
        self._native.write(address, data)

    def set_arg(self, index: int, value: int) -> None:
        """修改一个已声明的 syscall 参数。后续回调可读取新值。"""
        if not 0 <= index < self._argc:
            raise IndexError("syscall 参数索引超出回调声明")
        self._native.change_syscall_argument(index, value)

    def set_retval(self, value: int) -> None:
        """指定接管时 guest RAX 的无符号 64 位值。"""
        if type(value) is not int or not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF:
            raise ValueError("syscall 返回值必须是无符号 64 位整数")
        self._return_value = value


@dataclass(frozen=True)
class SyscallDeclaration:
    """装饰阶段只保存 ABI 信息，服务号在实例注册时解析。"""

    target: str | int
    library: str
    argc: int

    @classmethod
    def decorator(
        cls,
        target: str | int,
        library: str,
        argc: int | None,
    ) -> Callable[[SyscallHook], SyscallHook]:
        """检查回调的固定位置参数并保存声明。"""

        def declare(callback: SyscallHook) -> SyscallHook:
            """保留原函数，供当前或后续 guest 注册。"""
            params = tuple(signature(callback).parameters.values())
            if not params or any(
                param.kind not in (Parameter.POSITIONAL_ONLY, Parameter.POSITIONAL_OR_KEYWORD)
                or param.default is not Parameter.empty
                for param in params
            ):
                raise TypeError("syscall 回调需要固定的位置参数，第一个为 SyscallContext")
            count = len(params) - 1
            if argc is not None and argc != count:
                raise TypeError(f"syscall 回调需要 SyscallContext 和 {argc} 个 syscall 参数")
            setattr(callback, "_winemu_syscall", cls(target, library, count))
            return callback

        return declare


@dataclass(frozen=True)
class BoundSyscall:
    """一个 guest 上已经解析、可以调用的 syscall 回调。"""

    callback: SyscallHook
    number: int
    name: str | None
    argc: int

    def invoke(self, native: NativeRuntime) -> int | None:
        """交付 ABI 参数，返回替代值或继续原分派。"""
        context = SyscallContext(native, self.number, self.name, self.argc)
        args = tuple(native.argument(index) for index in range(self.argc))
        result = self.callback(context, *args)
        if type(result) is not bool:
            raise TypeError("syscall 回调必须返回 bool")
        if result and context._return_value is None:
            raise ValueError("接管 syscall 时必须调用 set_retval()")
        return context._return_value if result else None
