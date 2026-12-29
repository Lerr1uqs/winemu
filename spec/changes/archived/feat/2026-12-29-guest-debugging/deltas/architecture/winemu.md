# delta

## [MODIFIED] [observability] 执行事件、指令追踪与报告

- `GuestRuntime` 向控制循环交付 API、命令、断点、返回和退出停点，同时以 `EventRecord` 记录可采集的模块、API、syscall、线程和标准输出等事件。记录带 guest 线程 ID。
- Unicorn 指令 trace 记录线程、地址和指令长度，可设置地址范围与条数上限。原生 DLL 的调用可能直接执行，指令 trace 可用于核对实际运行过的 PE 地址。
- Python 用例消费事件与 trace，默认写入 `build/reports/` 并打印报告路径。`--human/-m` 将所选结果显示在终端。

- SDK 调试会话复用执行停点，提供逐条执行、读写范围监视和线程现场。调用栈使用 PE x64 unwind 元数据，故障访存由 Unicorn 记录。功能见 @[capability:guest-debugging:execution-control] 和 @[capability:guest-debugging:stack-and-fault]。
