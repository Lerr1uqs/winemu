# 支持原生 NtCreateEvent

## 需求

QM 和 Turing 直接加载原版 System32 时，RPC 初始化经 `EtwNotificationRegister` 请求创建无名同步事件。加载的 `ntdll.dll` 已执行 `SYSCALL`，需要为这个服务号接入 guest 事件模型。

## 实现

从当前 `ntdll.dll` 的导出绑定 `NtCreateEvent`。校验 guest 输出缓冲区、事件类型和访问掩码，将新句柄写回调用者。原生入口与 Win32 入口共享调度器的事件对象表，`NtClose` 可关闭同一张表上的句柄。

本次覆盖 `ObjectAttributes == NULL` 的无名事件，支持两种复位方式和两种初始状态。

## 验收

从真实 `ntdll` 创建事件，用 Win32 入口观察初始状态、复位方式和访问权，交叉验证原生与 Win32 关闭同一个对象表上的句柄。分别直接装载 QM 与 Turing，记录 `NtCreateEvent` 的返回和实际到达的下一阶段。

## 实测

两份样本的原版 System32 初始化均记录 `NtCreateEvent` 返回 `STATUS_SUCCESS`。随后，`TpAllocWait` 读取 `PEB.Ldr` 所指结构的 `0x48` 偏移。此时 `PEB.Ldr` 为空，产生对地址 `0x48` 的未映射读。报告位于 `build/reports/system32-raw-load-after-native-create-event.json`。
