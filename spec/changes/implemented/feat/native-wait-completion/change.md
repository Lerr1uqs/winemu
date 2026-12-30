# 原版系统库线程池与 DLL 验收

## 需求

为 QM 与 Turing 提供可重复的原版 System32 验收。两条 CLI 在 `--raw-system32` 下装入真实 guest EXE 作为主映像，再装入目标 DLL 并执行原有业务测试。报告记录模式与原生停点，初始化或业务入口失败时返回非零状态。

## 实现

- 从当前 `ntdll` 绑定 `NtCreateWaitCompletionPacket`，维护尚未关联的等待完成包对象和句柄生命周期。
- 支持无名 I/O 完成端口，提供入队、取队首、空队列零超时轮询与关闭语义。
- 为每个线程在 TEB 中初始化空激活上下文栈，让原版 `ntdll` 可查询当前状态。
- 在线程池请求的 `NtQuerySystemInformationEx` 处理器组视图、现有系统信息与共享页上提供一致的单逻辑 CPU 拓扑。

## 实测

在原版 System32 与真实宿主 EXE 下，两份样本均跨过活动上下文查询。QM 报告记录 `NtCreateWaitCompletionPacket` 与 `NtCreateIoCompletion` 返回成功，`NtQuerySystemInformationEx` 两阶段长度查询返回预期状态。两份样本随后都停在 `NtCreateWorkerFactory`。命令均返回非零状态，尚未进入样本业务入口。
