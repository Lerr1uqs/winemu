## ADDED Requirements

### Requirement: 在暂停现场开启 GDB 监听

WinEmu MUST 允许脚本显式为暂停中的 Windows x64 `DebugSession` 监听一个环回 TCP 端口。脚本 MUST 能在等待 GDB 前取得实际监听地址。一个监听 MUST 对应一个活动的 guest 执行和一个 GDB 连接。

#### Scenario: 在已有断点开放监听

- **WHEN** 脚本把 DLL 调用推进到 SDK 断点后请求 GDB 监听
- **THEN** 标准 GDB CLI 以 `target remote` 连接后在同一条 guest 指令处取得暂停现场
- **AND** 开启监听和连接均保持停点处的指令与寄存器现场

#### Scenario: 在调用入口开放监听

- **WHEN** 脚本在 `debug_call()` 或 `debug_run()` 创建会话后，以端口 `0` 开启监听
- **THEN** 脚本在等待连接前得到非零的端口，GDB 首次停在该会话的入口

### Requirement: 在同一条连接内反复控制 guest

监听 MUST 使用标准 GDB RSP 提供当前暂停线程的寄存器读取、guest 内存读取、地址断点增删、指令单步、继续和中断。`monitor bt` MUST 返回当前停点由 WinEmu 展开的 Windows x64 PE 调用栈。guest 恢复期间 MUST 沿用同一执行和现有 SDK 回调。

#### Scenario: 通过 GDB CLI 检查现场和推进执行

- **WHEN** 同一 GDB 进程依次读取寄存器、反汇编、执行 `monitor bt`、单步、设置之后的地址断点并继续
- **THEN** 命令均使用同一条连接，单步报告执行一条指令后的停点，继续报告新断点的地址
- **AND** PE 栈与该停点的 SDK 回溯一致

#### Scenario: 中断继续中的 guest

- **WHEN** 客户端在 guest 继续运行时发出 GDB 中断
- **THEN** 同一连接报告暂停，随后仍可读寄存器或继续执行

### Requirement: 结束监听时归还 guest 执行状态

WinEmu MUST 将 GDB 释放控制权时的暂停现场或 guest 已结束时的终止现场返回给调用者。WinEmu MUST 清理当前连接添加的断点并保留 SDK 注册的断点。DLL 调用的返回值 MUST 以宿主脚本取得的原始 `DebugStop.result` 表示。

#### Scenario: GDB 在暂停时 detach

- **WHEN** GDB 在调试停点执行 `detach`
- **THEN** 脚本拿回当前暂停现场，能继续同一个调用
- **AND** 之后只命中仍有效的 SDK 断点

#### Scenario: GDB 继续到 DLL 调用返回

- **WHEN** GDB 在 Turing 的 `ntdll!NtPowerInformation` 停点检查 PE 栈，单步后继续到 DLL 调用完成
- **THEN** GDB 收到目标结束通知，脚本收到 `returned` 和原始返回值
- **AND** CLI 验收报告包含实际连接地址、初始停点和调用结果
