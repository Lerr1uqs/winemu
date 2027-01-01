# 补齐原生定时器、完成通知和 ETW 初始化

## 需求

原版 RPC 通知启动涉及无名 Timer2、等待完成包、I/O 完成端口及 ETW 通知事件。用真实系统 DLL 驱动这组服务，覆盖创建、启动、取消、通知、取包和句柄回收。

## 实现

- 将 `NtCreateTimer2`、`NtSetTimer2` 与 `NtCancelTimer2` 接入 guest 虚拟时钟，复用 `NtClose` 和 Win32 句柄等待。
- 让 `NtAssociateWaitCompletionPacket` 关联已装载的事件或定时器。信号触发后排入真实完成记录。`NtCancelWaitCompletionPacket` 支持撤销等待或从端口撤回已触发记录。
- `NtRemoveIoCompletion` 支持轮询、限时等待及无限等待。定时器可以推动正在等待的线程和完成端口前进。
- 原生事件置位、重置和清除复用 Win32 同步对象。`NtTraceControl` 增加当前 guest 的通知事件和 provider 注册模型。
- 为当前 KernelBase 资产补齐 CRT 退出表的原生锁初始化。`NtQueryLicenseValue` 在 guest 未提供授权描述符时按不存在返回。

## 验收

从真实 `ntdll` 调用整组服务，验收定时器触发、取消、事件通知、完成包的字段及端口阻塞和超时。两份样本继续执行 `--raw-system32` 原版路径并记录实际停点。

## 实测

原版 System32 路径中，两份样本都越过 RPC、ETW 通知及系统库 CRT 的已知停点。Turing 在 bcrypt 初始化中遇到 `NtCreateSemaphore`，QM 遇到 `NtQueryKey`。两条命令仍以非零退出码结束。报告分别位于 `build/reports/turing-items-raw-after-timer-completion.json` 和 `build/reports/self-testcase-qm-raw-after-timer-completion.json`。
