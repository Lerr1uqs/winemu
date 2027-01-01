# 原生桌面会话引导

## 需求

Turing 与 QM 以原版 System32 运行时，均在 `user32.dll` 的进程附加阶段返回失败。当前 guest 的虚拟桌面只提供 Win32 查询入口，没有 User32 客户端初始化所需的 CSRSS 和 Win32k 会话。

## 实测

- 在 WinEmu 中，`ntdll!CsrClientConnectToServer` 打开 `\Windows\SharedSection`，当前对象表返回 `STATUS_OBJECT_NAME_NOT_FOUND`。
- 本机 Windows 的实际客户端起始连接使用 `NtConnectPort`，连接信息是 48 字节，客户端 section 视图为 64 KiB。本机交互会话使用 `\Sessions\1\Windows\ApiPort`。当前 WinEmu 是单 guest 会话，客户端请求 `\Windows\ApiPort`。
- 本机构建的最小 GUI 测试程序随后使用 `NtAlpcSendWaitReceivePort` 发送 CSR 连接请求。用户服务编号为 3，连接数据为 584 字节。回复写入了实际共享信息。随后测试捕获了 `NtUserGetThreadDesktop` 和 `NtUserGetThreadState`。
- WinEmu 的原版路径需完整接通这些依赖后再继续验证两个样本的业务导出。

## 实现范围

用 guest 会话提供者持有命名共享段、CSR 端口、用户服务连接回复和桌面对象。共享段沿用 kernel 的 section 对象表。按匹配系统资产绑定真实 `win32u.dll` 的服务号，并通过同一个会话状态提供所需的 Win32k 操作。接口输出使用类型化 x64 结构和有效 guest 指针。当前阶段以一个虚拟会话的原版用户态初始化为验收目标。

## 验收

通过内置会话主映像加载原版 User32，验证 CSRSS 握手、共享视图和 Win32k 查询。执行 Turing 的原版 item 枚举及 QM 的全部导出，报告记录原版 DLL 的初始化与查询覆盖。
