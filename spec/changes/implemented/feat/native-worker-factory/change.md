# 支持 Windows 原生 worker factory

Turing 和 QM 用原版 System32 初始化 RPC 通知时，加载的 `ntdll.dll` 创建 I/O 完成端口，并通过 `NtCreateWorkerFactory` 建立线程池工厂。WinEmu 需要在内核分派表接入该对象和进程内线程管理。

创建无名工厂时验证当前进程、完成端口、访问权和 guest 入口，成功后发布真实句柄。关闭端口的公开句柄后，工厂保留它的队列引用。支持原生基础信息查询与最低、最高工作线程数设置。需要补足最低数时，通过 WinEmu 既有调度器启动实际 guest 代码并跟踪退出。线程执行使用 runtime 的固定栈布局。工作项等待、空闲线程补充和工厂关闭协议由其他原生入口负责。

回归测试从真实 `ntdll` 创建和查询工厂，触发其最低数量请求，检查实际 guest worker 写入及退出，并验证工厂与完成端口的句柄生命周期。原版用例报告分别记录两份样本的下一处实际停点。

## 实测

Rust workspace 与 83 个 Python 测试通过。QM 记录 `NtCreateWorkerFactory` 返回 `STATUS_SUCCESS`。两份样本均推进到 `NtCreateTimer2`，原版路径仍在初始化期并返回非零退出码。报告为 `build/reports/self-testcase-qm-raw-after-worker-factory.json` 与 `build/reports/turing-items-raw-after-worker-factory.json`。
