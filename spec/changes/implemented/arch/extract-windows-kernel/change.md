# 整理 Windows guest 内核边界

## 背景

WinEmu 只模拟 Windows。调整前，原生堆引导和系统调用处理位于同一个 runtime 文件，页账本位于 runtime 的内存模块，进程和注册表状态位于独立的 `os/windows` crate。这三个位置共同承担了同一条 guest 内核路径。

## 结构

- 用 `emulator/kernel` 承载 guest 内核。页预留、提交、保护与释放放在 `src/memory.rs`，Windows x64 系统服务表、参数解码与处理放在 `src/syscall.rs`。进程、注册表和句柄等系统状态继续由内核模块提供。
- `guest-runtime` 负责 PE 装载、真实 DLL 引导、调度停点和事件投影。Win32 兼容入口及其 COM、显示和路径等模型一起留在 runtime。系统库引导用映像导出给内核提供 syscall 表的入口。
- Unicorn 负责执行指令、报告 CPU 停点和执行页映射操作。内核 syscall 处理程序以宿主 Rust 运行，操作当前 guest 的内存和系统状态。

## 验收

- 原生堆 fixture 退出码为 0，记录了真实 `ntdll` 堆入口和成功的 `NtAllocateVirtualMemory`。
- Turing SDK 3014 使用真实堆正常返回。兼容模式 75 项全部正常返回。
- Rust workspace 通过 6 项测试。Python 使用同一份 Windows x64 资产通过 49 项，证书签名测试因缺少外部工具跳过。
