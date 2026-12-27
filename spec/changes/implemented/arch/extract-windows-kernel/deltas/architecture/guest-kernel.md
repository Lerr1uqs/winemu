# delta

## [ADDED] [windows-kernel] Windows guest 内核

`emulator/kernel` 提供 Windows guest 的页管理、进程与句柄状态和系统服务处理。内核依赖 CPU 后端提供寄存器、执行停点和页映射操作。系统调用表按已装载的 `ntdll` 入口生成，处理时使用当前 guest 的状态并按 Windows x64 ABI 恢复执行。

## [ADDED] [runtime-orchestration] Guest Runtime 装配边界

`guest-runtime` 装载 PE 和系统库、启动真实用户态堆、管理执行与脚本回调，并将 CPU 系统调用停点交给内核。Win32 兼容入口复用内核提供的地址空间和系统状态。Rust 和 Python 的执行入口、原生堆与兼容堆的选择及事件输出继续使用现有接口。
