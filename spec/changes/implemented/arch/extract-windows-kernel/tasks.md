# 实施任务

## 1. 模块调整

- [x] 1.1 将 `os/windows` 替换成 `emulator/kernel`，将 Win32 兼容模型移到 runtime。
- [x] 1.2 迁移页管理和 syscall 分派，让 runtime 负责装载、引导和日志。
- [x] 1.3 更新项目设计，验证原生堆、Turing SDK 和现有测试。
