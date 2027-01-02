## Why

WinEmu 已能暂停 guest 调用并恢复 Windows x64 调用栈。接入 GDB Remote Serial Protocol 后，开发者和 Agent 能用标准 GDB CLI 反复检查和推进同一次 PE 或 DLL 执行。

## What Changes

- 为暂停中的 `DebugSession` 增加显式开启 GDB 监听的入口，支持在调用入口或命中 SDK 断点后交给 GDB。
- 用 Rust `gdbstub` 提供标准 RSP。在同一条连接内查看寄存器和内存、设断点、单步、继续、请求暂停，并用 `monitor bt` 查看 WinEmu 的 PE 栈。
- 允许 GDB 交回暂停现场，或者由 GDB 继续到调用返回，将原始结果交回宿主脚本。
- 用真实 Turing DLL 和标准 GDB CLI 验证完整流程。

## Capabilities

### New Capabilities

- `gdb-remote-debugging` 提供绑定到一个 guest 调试会话的 RSP 监听与执行控制。

### Modified Capabilities

本变更依赖现有 `spec/specs/capability/guest-debugging/spec.md` 中约定的执行控制与回溯能力。

## Impact

- SDK 在 `DebugSession` 下增加远程调试入口。Rust 侧引入 `gdbstub` 与 x86-64 目标描述，接入现有 guest 调试能力。
- `cases/` 增加 GDB 验收入口，并按项目约定报告监听地址和调用结果。
