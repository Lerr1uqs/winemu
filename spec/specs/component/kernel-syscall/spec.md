# contract

## [dispatch] Syscall 入口与分派

本组件位于 `emulator/kernel/src/syscall.rs` 与 `syscall/`。原生堆引导加载真实系统 DLL 后，`SyscallTable` 从当前 guest 的 `ntdll.dll` 导出读取 x64 thunk 中的服务号，按 guest 实际装载的资产建立分发表。thunk 从进程启动时准备的 `KUSER_SHARED_DATA` 读取分派标志，进入 x64 `SYSCALL` 路径。

`GuestRuntime` 收到 Unicorn 报告的 syscall 停点后，将指令地址、CPU 和相关 guest 状态交给分发表。分发表核对指令，从 `EAX` 读取服务号。服务的前四个参数依次来自 `R10`、`RDX`、`R8`、`R9`，后续参数从 `RSP + 0x28` 开始读取。

服务返回 `NTSTATUS` 后，分发表更新 `RAX`、`RCX`、`R11` 和 `RIP`，把服务名和状态交给 runtime 记录事件。runtime 从 syscall 的下一条指令继续执行。对未知服务号或分发表无法处理的指令，组件返回 `Unsupported`，由 runtime 报告执行错误。

原生堆的完整调用链见 @[architecture:winemu:syscall-path]。

## [services] Windows 原生系统服务

分发表将服务号映射为 `NativeSystemService` 枚举，并调用对应模块。处理模块读取参数、访问 guest 缓冲区，并将处理结果转换为 `NTSTATUS`。

| 模块 | NT 服务 | 职责与依赖 |
| --- | --- | --- |
| `syscall/memory.rs` | `NtAllocateVirtualMemory`、`NtAllocateVirtualMemoryEx`、`NtFreeVirtualMemory`、`NtProtectVirtualMemory` | 处理当前进程的页预留、提交、释放、反提交和权限变更，复用 guest `Memory`。变更已装载映像的页权限时，使用 runtime 提供的映像范围查询。 |
| `syscall/system.rs` | `NtQuerySystemInformation` | 支持 `SystemBasicInformation` 与 `SystemEmulationBasicInformation`，将 guest 地址范围、分配粒度和内存容量写入 x64 系统信息结构。 |
| `syscall/process.rs` | `NtQueryInformationProcess` | 支持当前进程的 `ProcessCookie`，根据 guest 进程与线程标识生成结果。 |
| `syscall/registry.rs` | `NtOpenKey` | 将已有句柄的相对路径或 `\REGISTRY\MACHINE\` 绝对路径交给 guest `Registry`，返回键句柄。 |

虚拟内存和注册表服务复用 Win32 兼容入口使用的内核状态。原生堆的堆块管理由 guest DLL 执行，内存服务处理的是进程虚拟页。各状态组件的归属见 @[architecture:winemu:kernel-components]。

## [verification] 验收

使用配置好的原生堆 DLL 运行 `uv run python cases/native_heap.py`。验收报告需显示真实 `HeapAlloc` 执行成功，列出堆引导的 NT 服务名，以及用例运行期间的 NT 服务名与返回状态。再运行 `uv run python cases/turing_sdk.py --item 3014 --native-heap -m`，核对原生堆与 Win32 兼容调用能够在同一个 guest 内完成。

## [expanded-services] 跨组件原生系统服务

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

## [event-create] 原生无名事件

`NtCreateEvent` 根据当前 guest 的 `ntdll.dll` 导出绑定服务号。该入口支持空 `ObjectAttributes`，`NotificationEvent` 使用手动复位，`SynchronizationEvent` 使用自动复位。初始信号状态来自第五个栈参数的 `BOOLEAN` 值。成功时按请求的事件访问掩码打开句柄，把 x64 句柄写回 guest，并返回 `STATUS_SUCCESS`。

不可写的输出地址返回 `STATUS_ACCESS_VIOLATION`，未知事件类型返回 `STATUS_INVALID_PARAMETER`。非空对象属性和超出 `EVENT_ALL_ACCESS` 的特殊访问位返回 `STATUS_NOT_SUPPORTED`。失败的调用不会发布事件句柄。创建后的事件使用现有 Win32 等待、设置、复位和关闭逻辑，`NtClose` 也可关闭同表中的同步对象句柄。

## [native-completion] 原生完成对象和线程池查询

`NtCreateWaitCompletionPacket` 为无名且尚未关联的等待完成包创建 guest 句柄。`NtCreateIoCompletion` 为无名完成端口创建 guest 句柄。两类对象各自保留请求的具体访问权，`NtClose` 释放其句柄。

`NtSetIoCompletion` 按调用顺序向完成端口排入完成键、上下文与 x64 `IO_STATUS_BLOCK`。`NtRemoveIoCompletion` 取出队首，空队列且超时为零时返回 `STATUS_TIMEOUT`。空队列上的阻塞等待、文件关联、等待包关联及取消尚未实现。

`NtQuerySystemInformationEx` 支持 `SystemLogicalProcessorAndGroupInformation` 的 `RelationGroup` 请求。标准长度查询返回 `STATUS_INFO_LENGTH_MISMATCH` 与需要的长度。返回的单处理器组及活动掩码，与基本系统信息和 `KUSER_SHARED_DATA` 的活动计数一致。
