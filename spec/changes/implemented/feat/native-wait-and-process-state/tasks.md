# tasks

## 1. Implementation

- [x] 1.1 统一 PEB、共享用户数据页与 Win32 返回的 guest 系统版本，提供锁使用的 CPU 配置。
- [x] 1.2 补全 ThreadZeroTlsCell，验证原版 TlsFree 清理槽后可重新分配。
- [x] 1.3 接入原版多对象等待，验证 WaitAny 的索引、WaitAll 的消费条件和阻塞恢复。
