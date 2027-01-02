# delta

## [ADDED] [registration] 声明与注册

`Interceptor.syscall(name, library="ntdll.dll")` 声明按服务名的回调，参数数量由回调的固定位置参数确定。`Interceptor.raw_syscall(number, argc)` 按 DWORD 服务号和显式参数数量声明。服务名从当前映像或同一 System32 的原版 ntdll 或 win32u 导出解析。脚本在 guest 空闲时通过 `emu.interceptor.register([...])` 安装到单个实例，以返回的句柄或回调移除，也可清理该实例的 syscall 注册。

## [ADDED] [dispatch] 接管与内置分派

拦截发生在 guest 的实际 SYSCALL 指令处，先于内置分派，也适用于没有内置实现的编号。回调收到 `SyscallContext` 和 Windows x64 ABI 参数，包括用户栈上的后续参数。回调可以查看线程、寄存器和调用栈，访问 guest 内存，并通过 `set_arg()` 修改后续回调及内置分派读取的参数。

同一服务号的回调按注册顺序运行。首个返回 `True` 的回调通过 `set_retval()` 提供 RAX 结果，runtime 按 syscall ABI 恢复用户态，并记录 `syscall_intercepted` 事件。每个回调都返回 `False` 时，内置分派继续执行并记录自身结果。内置完成端口等待被唤醒后可在内核内重试，同一次调用只进入脚本一次。回调必须返回布尔值，接管时必须设置返回值。普通执行与调试执行使用同一套回调和错误记录。

## [ADDED] [verification] 验收

`cases/syscall_interceptor.py` 使用同一个原版 NT 导出触发替代回复和内置回复，报告记录两种事件。测试覆盖 win32u 提前绑定、未知服务号、回调链、寄存器和栈参数、取消注册及错误现场。完成端口通过原版等待和定时器验证恢复执行时不会再次拦截。
