# delta

## [MODIFIED] [expanded-services] 跨组件原生系统服务

这里列出基础服务之外的原生入口。既有七个服务见 @[component:kernel-syscall:services]。

| 对象 | 入口 | 在 guest 内的行为 |
| --- | --- | --- |
| 虚拟内存 | `NtQueryVirtualMemory`、`NtFlushInstructionCache` | 查询基本页区间与权限，或刷新 Unicorn 的指令翻译缓存。 |
| 注册表 | `NtQueryValueKey`、`NtSetValueKey` | 读取键值的部分信息或写入同一 guest 注册表。 |
| 文件 | `NtOpenFile`、`NtCreateFile`、`NtReadFile`、`NtQueryInformationFile`、`NtQueryVolumeInformationFile`、`NtQueryAttributesFile`、`NtQueryFullAttributesFile` | 同步打开、读取和查询已挂载文件。设备类型查询区分文件、管道和标准输出。 |
| 同步对象 | `NtCreateEvent` | 在调度器中创建无名事件。事件句柄与 Win32 接口互通。 |
| 句柄 | `NtClose` | 关闭 guest 文件、注册表、进程对象、同步对象及调度器线程句柄。 |
| 时间和调度 | `NtQueryPerformanceCounter`、`NtDelayExecution`、`NtYieldExecution` | 共用虚拟时钟，执行非 alertable 延时和线程让出。 |
| 按线程 ID 通知 | `NtWaitForAlertByThreadId`、`NtAlertThreadByThreadId`、`NtAlertThreadByThreadIdEx` | 在当前 guest 进程内匹配 TID，消费已登记的信号，或等待其他线程发出通知。虚拟时钟处理相对和绝对超时。报告在等待完成时记录 `STATUS_ALERTED` 或 `STATUS_TIMEOUT`。 |

`NtQueryInformationProcess` 支持当前进程的 `ProcessBasicInformation` 和 `ProcessCookie`。当前资产的 `NtQuerySystemTime` 在 ntdll 用户态快路径读取共享页，虚拟时钟更新时同时发布中断时间和系统时间。文件、注册表、同步对象和线程句柄沿用 Win32 入口使用的 guest 对象。

## [ADDED] [event-create] 原生无名事件

`NtCreateEvent` 根据当前 guest 的 `ntdll.dll` 导出绑定服务号。该入口支持空 `ObjectAttributes`，`NotificationEvent` 使用手动复位，`SynchronizationEvent` 使用自动复位。初始信号状态来自第五个栈参数的 `BOOLEAN` 值。成功时按请求的事件访问掩码打开句柄，把 x64 句柄写回 guest，并返回 `STATUS_SUCCESS`。

不可写的输出地址返回 `STATUS_ACCESS_VIOLATION`，未知事件类型返回 `STATUS_INVALID_PARAMETER`。非空对象属性和超出 `EVENT_ALL_ACCESS` 的特殊访问位返回 `STATUS_NOT_SUPPORTED`。失败的调用不会发布事件句柄。创建后的事件使用现有 Win32 等待、设置、复位和关闭逻辑，`NtClose` 也可关闭同表中的同步对象句柄。
