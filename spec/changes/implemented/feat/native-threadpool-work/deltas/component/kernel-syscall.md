# delta

## [MODIFIED] [native-completion] 原生完成对象和线程池查询

`NtCreateWaitCompletionPacket` 为无名且尚未关联的等待完成包创建 guest 句柄。`NtCreateIoCompletion` 为无名完成端口创建 guest 句柄。两类对象保留请求的具体访问权，`NtClose` 释放其公开句柄。

`NtAssociateWaitCompletionPacket` 关联事件或 Timer2。对象已有信号时立即入队并回写 `AlreadySignaled`，其他情况下由对象下一次触发时投递。完成包在出队前只能有一个关联。`NtCancelWaitCompletionPacket` 支持撤销等待以及按参数从端口撤回已触发记录。`NtSetEvent`、`NtResetEvent`、`NtClearEvent` 与 Win32 入口操作同一套事件。

`NtSetIoCompletion` 向端口排入完成键、上下文与 x64 `IO_STATUS_BLOCK`。`NtRemoveIoCompletion` 取出队首。空队列支持零超时轮询、非零超时或无限等待。由完成记录唤醒时重走取包入口，超时时返回 `STATUS_TIMEOUT`。关联的定时器可以推动当前进程的虚拟时钟。文件 I/O 与端口的关联留在文件服务范围。

`NtQuerySystemInformation` 支持 `SystemNumaProcessorMap`，按缓冲区长度返回最高节点号或包含组掩码的映射。`NtQuerySystemInformationEx` 按 `RelationGroup`、`RelationNumaNode` 和 `RelationNumaNodeEx` 请求类型返回各自的记录，并支持长度查询。单处理器组、NUMA 节点和活动掩码与基本系统信息及 `KUSER_SHARED_DATA` 的活动计数一致。

## [MODIFIED] [native-worker-factory] 原生 worker factory

`NtCreateWorkerFactory` 根据实际 `ntdll.dll` 服务号分派，在当前 guest 进程创建无名工厂，引用已有 I/O 完成端口并保存线程入口、参数和上下限。工厂持有的完成端口在公开端口句柄关闭后继续存在。`NtQueryInformationWorkerFactory` 查询基础信息，`NtSetInformationWorkerFactory` 支持设置上下限并由现有调度器执行工厂入口。

进程引导执行匹配资产的 `TpInitializePackage`，由原版 ntdll 初始化拓扑和 PEB 工作线程链表。`NtReleaseWorkerFactoryWorker` 根据句柄权限在完成端口排入唤醒记录，并在工厂没有线程时启动原版 worker。待领取的唤醒记录计入工厂基础信息，取包时扣减。

`NtWorkerFactoryWorkerReady` 登记所属工作线程的就绪状态。`NtWaitForWorkViaWorkerFactory` 按 FIFO 取出完成记录，空队列由 guest 调度器挂起。完成回调后的普通等待支持恢复默认容器身份的标志。工作线程退出时从工厂计数移除。
