# delta

## [ADDED] [native-completion] 原生完成对象和线程池查询

`NtCreateWaitCompletionPacket` 为无名且尚未关联的等待完成包创建 guest 句柄。`NtCreateIoCompletion` 为无名完成端口创建 guest 句柄。两类对象各自保留请求的具体访问权，`NtClose` 释放其句柄。

`NtSetIoCompletion` 按调用顺序向完成端口排入完成键、上下文与 x64 `IO_STATUS_BLOCK`。`NtRemoveIoCompletion` 取出队首，空队列且超时为零时返回 `STATUS_TIMEOUT`。空队列上的阻塞等待、文件关联、等待包关联及取消尚未实现。

`NtQuerySystemInformationEx` 支持 `SystemLogicalProcessorAndGroupInformation` 的 `RelationGroup` 请求。标准长度查询返回 `STATUS_INFO_LENGTH_MISMATCH` 与需要的长度。返回的单处理器组及活动掩码，与基本系统信息和 `KUSER_SHARED_DATA` 的活动计数一致。
