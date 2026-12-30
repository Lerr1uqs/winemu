# 初始化 guest PEB 加载器状态

QM 和 Turing 使用原版 System32 初始化 RPC 时，`NtCreateEvent` 成功后进入 `TpAllocWait`。真实 `ntdll` 从 `PEB.Ldr` 查询 `ShutdownInProgress`，当前 guest 的 `Ldr` 为空，导致读取地址 `0x48`。

在 guest 进程启动时发布 x64 `PEB_LDR_DATA`，提供有效的列表表头和初始关闭状态。宿主的 PE 加载器仍维护实际映像索引。验收包括真实 `ntdll` 读取关闭字段，以及两份样本直接装载后的实际停点。

## 实测

两份样本均越过 `TpAllocWait` 的关闭标志读取，继续到原生系统服务 `NtCreateWaitCompletionPacket`。当前资产的服务号为 `0xd2`，分发表尚未实现该服务。报告位于 `build/reports/system32-raw-load-after-peb-loader-state.json`。
