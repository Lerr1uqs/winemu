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

`NtCreateWaitCompletionPacket` 为无名且尚未关联的等待完成包创建 guest 句柄。`NtCreateIoCompletion` 为无名完成端口创建 guest 句柄。两类对象保留请求的具体访问权，`NtClose` 释放其公开句柄。

`NtAssociateWaitCompletionPacket` 关联事件或 Timer2。对象已有信号时立即入队并回写 `AlreadySignaled`，其他情况下由对象下一次触发时投递。完成包在出队前只能有一个关联。`NtCancelWaitCompletionPacket` 支持撤销等待以及按参数从端口撤回已触发记录。`NtSetEvent`、`NtResetEvent`、`NtClearEvent` 与 Win32 入口操作同一套事件。

`NtSetIoCompletion` 向端口排入完成键、上下文与 x64 `IO_STATUS_BLOCK`。`NtRemoveIoCompletion` 取出队首。空队列支持零超时轮询、非零超时或无限等待。由完成记录唤醒时重走取包入口，超时时返回 `STATUS_TIMEOUT`。关联的定时器可以推动当前进程的虚拟时钟。文件 I/O 与端口的关联留在文件服务范围。

`NtQuerySystemInformation` 支持 `SystemNumaProcessorMap`，按缓冲区长度返回最高节点号或包含组掩码的映射。`NtQuerySystemInformationEx` 按 `RelationGroup`、`RelationNumaNode` 和 `RelationNumaNodeEx` 请求类型返回各自的记录，并支持长度查询。单处理器组、NUMA 节点和活动掩码与基本系统信息及 `KUSER_SHARED_DATA` 的活动计数一致。

## [native-worker-factory] 原生 worker factory

`NtCreateWorkerFactory` 根据实际 `ntdll.dll` 服务号分派，在当前 guest 进程创建无名工厂，引用已有 I/O 完成端口并保存线程入口、参数和上下限。工厂持有的完成端口在公开端口句柄关闭后继续存在。`NtQueryInformationWorkerFactory` 查询基础信息，`NtSetInformationWorkerFactory` 支持设置上下限并由现有调度器执行工厂入口。

进程引导执行匹配资产的 `TpInitializePackage`，由原版 ntdll 初始化拓扑和 PEB 工作线程链表。`NtReleaseWorkerFactoryWorker` 根据句柄权限在完成端口排入唤醒记录，并在工厂没有线程时启动原版 worker。待领取的唤醒记录计入工厂基础信息，取包时扣减。

`NtWorkerFactoryWorkerReady` 登记所属工作线程的就绪状态。`NtWaitForWorkViaWorkerFactory` 按 FIFO 取出完成记录，空队列由 guest 调度器挂起。完成回调后的普通等待支持恢复默认容器身份的标志。工作线程退出时从工厂计数移除。

## [native-timer2] 原生可等待定时器

`NtCreateTimer2` 创建未启动的无名 Timer2。支持通知或同步复位方式，基础、高分辨率和低唤醒属性共用 guest 毫秒时钟。`NtSetTimer2` 以 Windows 100 纳秒为单位接受绝对或相对到期时间及可选周期。`NtCancelTimer2` 取消后续到期并保留已经到期的信号。`NtClose` 释放句柄。可通过现有 Win32 `WaitForSingleObject` 等待，也可通过等待完成包投递到 I/O 完成端口。

## [native-etw] 进程内 ETW 注册

`NtTraceControl` 接受通知事件登记 `0x1B`、provider 注册 `0x0F` 和通知接收 `0x10`。provider 注册返回可关闭的 guest 句柄。当前模型启动时没有活动 ETW 会话，通知接收在空队列上返回 `STATUS_NO_MORE_ENTRIES`。其它控制操作返回 `STATUS_INVALID_DEVICE_REQUEST`。

## [native-license] 产品策略查询

`NtQueryLicenseValue` 校验原生查询输入。未配置产品策略的 guest 返回 `STATUS_OBJECT_NAME_NOT_FOUND`，不写入查询输出。

## [native-semaphore] 原生信号量与单对象等待

`NtCreateSemaphore` 建立无名信号量，校验初始计数、最大计数及访问掩码。`NtQuerySemaphore` 返回当前计数和上限。`NtReleaseSemaphore` 增加计数并返回旧值，超出上限时保留计数。`NtClose` 可关闭信号量。原生与 Win32 等待从同一对象消费计数。

`NtWaitForSingleObject` 支持非 alertable 的轮询、定时及无限等待。事件、信号量、定时器和线程沿用现有调度对象，超时由 guest 时钟决定。

## [native-key-notification] 原生键路径与变更通知

`NtQueryKey(KeyNameInformation)` 以不含终止符的 UTF-16 返回绝对键名，按需要的长度报告缓冲区过小及部分输出。`NtOpenKeyEx` 支持常规非事务打开，名称映射使用 guest 的 Machine、Users 和当前用户根。

`NtNotifyChangeKey` 与 `NtNotifyChangeMultipleKeys` 支持事件式异步注册。允许零或一个从键及比较子树的过滤方式。符合条件的键创建或键值写入完成一次通知，同时写回 `IO_STATUS_BLOCK` 并置位事件。主键关闭时以 `STATUS_NOTIFY_CLEANUP` 完成未处理通知。

## [native-token] 当前进程和有效线程令牌

`NtOpenProcessToken`、`NtOpenProcessTokenEx` 与 Win32 入口共用当前 guest 的主令牌对象及只读权限。`NtQueryInformationToken` 支持 `TokenUser`、`TokenType`、`TokenElevationType` 和 `TokenElevation`。当前线程没有模拟令牌时，查询有效线程令牌回退到主令牌。

## [native-cng-notifications] CNG 配置通知

`NtOpenFile` 可打开当前 guest 的 `\Device\KsecDD`。`NtDeviceIoControlFile` 支持该设备的同步配置事件注册和注销，并以 `IO_STATUS_BLOCK` 报告成功完成。事件必须在 guest 同步对象表中拥有修改权限。当前 guest 的 CNG 配置为只读，事件只在配置发生变化时才会触发。

`NtQueryWnfStateData` 验证查询缓冲区。当前 guest 没有发布的 WNF 状态时，返回 `STATUS_OBJECT_NAME_NOT_FOUND`。

## [native-object-inspection] 进程内存、atom 和命名 section

`NtQueryVirtualMemory(MemoryImageInformation)` 返回映射的 PE 基址和长度。

`NtReadVirtualMemory` 与 Win32 读取入口访问当前 guest 的实际映射和权限，设置实际成功复制的长度。`NtAddAtom`、`NtAddAtomEx`、`NtFindAtom` 和 `NtDeleteAtom` 在同一 guest 会话内按名称分配、查询和引用计数字符串 atom。

`NtOpenSection` 可打开已有的命名 section，复用 Win32 文件映射对象、访问权限和视图生命周期。`NtClose` 关闭公开的 section 句柄，已映射视图继续持有对象。

`NtCreateSection` 支持匿名页文件 section。`NtMapViewOfSection` 将共享对象视图映射到当前进程并回写实际范围，`NtUnmapViewOfSection` 解除视图。

## [native-multiple-wait] 原生多对象等待

非 alertable 的 `NtWaitForMultipleObjects` 支持 1 至 64 个已验证的等待对象，沿用单对象等待的 guest 时钟和对象存储。WaitAny 返回首个可用对象的输入索引。WaitAll 等到所有对象可用后才消费状态。原生调用保留实际等待结果供执行报告使用。

## [native-thread-tls] 原生动态 TLS 清理

`NtSetInformationThread(ThreadZeroTlsCell)` 根据索引清空当前 guest 进程存活线程上的动态 TLS 槽。TEB 分别保存基本槽和扩展槽引用。索引位图继续由原版 ntdll 管理。

## [native-process-version] 用户态进程版本和处理器状态

PEB、只读共享用户数据页及 Win32 版本查询使用同一 guest 系统版本。PEB 和共享页描述同一组 guest 逻辑处理器，共享页发布锁代码读取的非零自旋校准值。
