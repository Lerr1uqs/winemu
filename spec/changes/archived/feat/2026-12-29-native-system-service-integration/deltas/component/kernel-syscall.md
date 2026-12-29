# delta

## [ADDED] [expanded-services] 跨组件原生系统服务

分发表共有 22 个服务。既有七个服务见 @[component:kernel-syscall:services]。新增入口如下。

| 对象 | 入口 | 在 guest 内的行为 |
| --- | --- | --- |
| 虚拟内存 | `NtQueryVirtualMemory`、`NtFlushInstructionCache` | 查询基本页区间与权限，或刷新 Unicorn 的指令翻译缓存。 |
| 注册表 | `NtQueryValueKey`、`NtSetValueKey` | 读取键值的部分信息或写入同一 guest 注册表。 |
| 文件 | `NtOpenFile`、`NtCreateFile`、`NtReadFile`、`NtQueryInformationFile`、`NtQueryVolumeInformationFile`、`NtQueryAttributesFile`、`NtQueryFullAttributesFile` | 同步打开、读取和查询已挂载文件。设备类型查询区分文件、管道和标准输出。 |
| 句柄 | `NtClose` | 关闭 guest 文件、注册表、进程对象及调度器线程句柄。 |
| 时间和调度 | `NtQueryPerformanceCounter`、`NtDelayExecution`、`NtYieldExecution` | 共用虚拟时钟，执行非 alertable 延时和线程让出。 |

`NtQueryInformationProcess` 支持当前进程的 `ProcessBasicInformation` 和 `ProcessCookie`。当前资产的 `NtQuerySystemTime` 在 ntdll 用户态快路径读取共享页，虚拟时钟更新时同时发布中断时间和系统时间。文件、注册表和线程句柄沿用 Win32 入口使用的 guest 对象。
