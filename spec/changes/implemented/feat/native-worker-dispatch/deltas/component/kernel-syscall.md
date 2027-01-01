# delta

## [MODIFIED] [native-worker-factory] 原生 worker factory

`NtCreateWorkerFactory` 根据实际 `ntdll.dll` 服务号分派，在当前 guest 进程创建无名工厂，引用已有 I/O 完成端口并保存线程入口、参数和上下限。工厂持有的完成端口在公开端口句柄关闭后继续存在。`NtQueryInformationWorkerFactory` 查询基础信息，`NtSetInformationWorkerFactory` 支持设置上下限并由现有调度器执行工厂入口。

`NtWorkerFactoryWorkerReady` 登记所属工作线程的就绪状态。`NtWaitForWorkViaWorkerFactory` 支持不带延迟操作的完成队列等待，按 FIFO 报告实际取出的标识、上下文和 I/O 状态，空队列由 guest 调度器挂起。原版线程池链接到 PEB 中初始化的工作线程链表。工作线程退出时从工厂计数移除。
