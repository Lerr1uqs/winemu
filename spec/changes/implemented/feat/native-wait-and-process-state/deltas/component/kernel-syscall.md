# delta

## [ADDED] [native-multiple-wait] 原生多对象等待

非 alertable 的 `NtWaitForMultipleObjects` 支持 1 至 64 个已验证的等待对象，沿用单对象等待的 guest 时钟和对象存储。WaitAny 返回首个可用对象的输入索引。WaitAll 等到所有对象可用后才消费状态。原生调用保留实际等待结果供执行报告使用。

## [ADDED] [native-thread-tls] 原生动态 TLS 清理

`NtSetInformationThread(ThreadZeroTlsCell)` 根据索引清空当前 guest 进程存活线程上的动态 TLS 槽。TEB 分别保存基本槽和扩展槽引用。索引位图继续由原版 ntdll 管理。

## [ADDED] [native-process-version] 用户态进程版本和处理器状态

PEB、只读共享用户数据页及 Win32 版本查询使用同一 guest 系统版本。PEB 和共享页描述同一组 guest 逻辑处理器，共享页发布锁代码读取的非零自旋校准值。
