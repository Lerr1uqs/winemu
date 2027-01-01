# 原版线程池提交与回调执行

进程引导需要执行匹配 System32 的 `TpInitializePackage`。原版 ntdll 依赖该入口建立 NUMA 队列和 PEB 工作线程链表。缺少初始化时，`TpAllocWork` 以零个队列为容量建立线程池，`TpPostWork` 在入队前触发链表一致性检查。

`SystemNumaProcessorMap`、`RelationGroup` 和 `RelationNumaNodeEx` 使用同一份 guest 拓扑，按各自的 x64 结构返回。工厂通过已有完成端口接收工作通知，由调度器启动原版 worker。工作线程执行回调后直接复用工厂完成队列。

使用原版 `TpAllocWork`、`TpPostWork`、`TpWaitForWork` 和 `TpReleaseWork` 验证首次与批量提交。回调在 guest worker 中写回实际执行次数和线程 ID。复跑 Turing 与 QM 的原版 System32 用例。
