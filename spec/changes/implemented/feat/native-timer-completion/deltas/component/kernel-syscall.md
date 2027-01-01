# delta

## [MODIFIED] [native-completion] 原生完成对象和线程池查询

`NtCreateWaitCompletionPacket` 为无名且尚未关联的等待完成包创建 guest 句柄。`NtCreateIoCompletion` 为无名完成端口创建 guest 句柄。两类对象保留请求的具体访问权，`NtClose` 释放其公开句柄。

`NtAssociateWaitCompletionPacket` 关联事件或 Timer2。对象已有信号时立即入队并回写 `AlreadySignaled`，其他情况下由对象下一次触发时投递。完成包在出队前只能有一个关联。`NtCancelWaitCompletionPacket` 支持撤销等待以及按参数从端口撤回已触发记录。`NtSetEvent`、`NtResetEvent`、`NtClearEvent` 与 Win32 入口操作同一套事件。

`NtSetIoCompletion` 向端口排入完成键、上下文与 x64 `IO_STATUS_BLOCK`。`NtRemoveIoCompletion` 取出队首。空队列支持零超时轮询、非零超时或无限等待。由完成记录唤醒时重走取包入口，超时时返回 `STATUS_TIMEOUT`。关联的定时器可以推动当前进程的虚拟时钟。文件 I/O 与端口的关联留在文件服务范围。

`NtQuerySystemInformationEx` 支持 `SystemLogicalProcessorAndGroupInformation` 的 `RelationGroup` 请求。标准长度查询返回 `STATUS_INFO_LENGTH_MISMATCH` 与需要的长度。返回的单处理器组及活动掩码，与基本系统信息和 `KUSER_SHARED_DATA` 的活动计数一致。

## [ADDED] [native-timer2] 原生可等待定时器

`NtCreateTimer2` 创建未启动的无名 Timer2。支持通知或同步复位方式，基础、高分辨率和低唤醒属性共用 guest 毫秒时钟。`NtSetTimer2` 以 Windows 100 纳秒为单位接受绝对或相对到期时间及可选周期。`NtCancelTimer2` 取消后续到期并保留已经到期的信号。`NtClose` 释放句柄。可通过现有 Win32 `WaitForSingleObject` 等待，也可通过等待完成包投递到 I/O 完成端口。

## [ADDED] [native-etw] 进程内 ETW 注册

`NtTraceControl` 接受通知事件登记 `0x1B`、provider 注册 `0x0F` 和通知接收 `0x10`。provider 注册返回可关闭的 guest 句柄。当前模型启动时没有活动 ETW 会话，通知接收在空队列上返回 `STATUS_NO_MORE_ENTRIES`。其它控制操作返回 `STATUS_INVALID_DEVICE_REQUEST`。

## [ADDED] [native-license] 产品策略查询

`NtQueryLicenseValue` 校验原生查询输入。未配置产品策略的 guest 返回 `STATUS_OBJECT_NAME_NOT_FOUND`，不写入查询输出。
