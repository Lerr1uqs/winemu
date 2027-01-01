# delta

## [ADDED] [native-worker-factory] 原生 worker factory

`NtCreateWorkerFactory` 根据实际 `ntdll.dll` 服务号分派，在当前 guest 进程中创建无名对象。工厂验证并引用已有 I/O 完成端口，记录启动入口和参数、线程数量上限及栈配置。完成端口公开句柄关闭后，队列由剩余工厂引用持有。`NtClose` 释放工厂句柄及其端口引用。

`NtQueryInformationWorkerFactory` 支持 `WorkerFactoryBasicInformation` 固定长度输出。`NtSetInformationWorkerFactory` 支持设置线程数量的上下限。提高最低数量时，runtime 用现有 guest 调度器运行工厂的入口并传递启动参数。工厂计数根据真正启动和退出的线程更新。线程栈沿用 runtime 的固定映射范围。空闲补充、工厂关闭协议和工作项等待入口待后续支持。
