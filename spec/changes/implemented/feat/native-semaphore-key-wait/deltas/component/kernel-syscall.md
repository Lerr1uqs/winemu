# delta

## [ADDED] [native-semaphore] 原生信号量与单对象等待

`NtCreateSemaphore` 建立无名信号量，校验初始计数、最大计数及访问掩码。`NtQuerySemaphore` 返回当前计数和上限。`NtReleaseSemaphore` 增加计数并返回旧值，超出上限时保留计数。`NtClose` 可关闭信号量。原生与 Win32 等待从同一对象消费计数。

`NtWaitForSingleObject` 支持非 alertable 的轮询、定时及无限等待。事件、信号量、定时器和线程沿用现有调度对象，超时由 guest 时钟决定。

## [ADDED] [native-key-notification] 原生键路径与变更通知

`NtQueryKey(KeyNameInformation)` 以不含终止符的 UTF-16 返回绝对键名，按需要的长度报告缓冲区过小及部分输出。`NtOpenKeyEx` 支持常规非事务打开，名称映射使用 guest 的 Machine、Users 和当前用户根。

`NtNotifyChangeKey` 与 `NtNotifyChangeMultipleKeys` 支持事件式异步注册。允许零或一个从键及比较子树的过滤方式。符合条件的键创建或键值写入完成一次通知，同时写回 `IO_STATUS_BLOCK` 并置位事件。主键关闭时以 `STATUS_NOTIFY_CLEANUP` 完成未处理通知。

## [ADDED] [native-token] 当前进程和有效线程令牌

`NtOpenProcessToken`、`NtOpenProcessTokenEx` 与 Win32 入口共用当前 guest 的主令牌对象及只读权限。`NtQueryInformationToken` 支持 `TokenUser`、`TokenType`、`TokenElevationType` 和 `TokenElevation`。当前线程没有模拟令牌时，查询有效线程令牌回退到主令牌。

## [ADDED] [native-cng-notifications] CNG 配置通知

`NtOpenFile` 可打开当前 guest 的 `\Device\KsecDD`。`NtDeviceIoControlFile` 支持该设备的同步配置事件注册和注销，并以 `IO_STATUS_BLOCK` 报告成功完成。事件必须在 guest 同步对象表中拥有修改权限。当前 guest 的 CNG 配置为只读，事件只在配置发生变化时才会触发。

`NtQueryWnfStateData` 验证查询缓冲区。当前 guest 没有发布的 WNF 状态时，返回 `STATUS_OBJECT_NAME_NOT_FOUND`。

## [ADDED] [native-object-inspection] 进程内存、atom 和命名 section

`NtQueryVirtualMemory(MemoryImageInformation)` 返回映射的 PE 基址和长度。

`NtReadVirtualMemory` 与 Win32 读取入口访问当前 guest 的实际映射和权限，设置实际成功复制的长度。`NtAddAtom`、`NtAddAtomEx`、`NtFindAtom` 和 `NtDeleteAtom` 在同一 guest 会话内按名称分配、查询和引用计数字符串 atom。

`NtOpenSection` 可打开已有的命名 section，复用 Win32 文件映射对象、访问权限和视图生命周期。`NtClose` 关闭公开的 section 句柄，已映射视图继续持有对象。

`NtCreateSection` 支持匿名页文件 section。`NtMapViewOfSection` 将共享对象视图映射到当前进程并回写实际范围，`NtUnmapViewOfSection` 解除视图。
