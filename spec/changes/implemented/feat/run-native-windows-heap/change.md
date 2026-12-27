# 执行真实 Windows 用户态堆

## 背景

当前 WinEmu 先绑定内置 API。SDK 调用 `kernel32.dll!HeapAlloc` 时会进入 Rust 堆兼容实现，再按页分配 guest 内存。进程堆是固定句柄，已装载的真实 `ntdll.dll` 则在独立 guest 中提供指针编解码。当前系统库缓存只有 `ntdll.dll` 和可选的 `apisetschema.dll`，PE 装载和系统调用接管也需要补齐这条原生路径实际命中的依赖。 [导入解析](../../../../../emulator/guest-runtime/src/loader.rs) · [当前堆](../../../../../emulator/guest-runtime/src/windows.rs) · [系统库资源](../../../../../README.md)

## 需求

应用自带的分配器、CRT 和 Windows 用户态堆各自管理分配状态。WinEmu 给它们提供 guest 虚拟地址空间和内核侧的页服务。首个交付目标是 Windows x64 的堆调用链，从真实 `kernel32.dll` 的导出解析到真实 `ntdll.dll` 的堆代码，并在 guest 执行到 `syscall` 时接管已支持的虚拟内存服务。

## 设计

1. **直接使用资产中的 PE 导出。** 用户提供同一 Windows x64 安装中的 `kernel32.dll`、`ntdll.dll` 及该路径实际依赖的系统 DLL 和 API-set 数据。沿资产所记录的导出和转发绑定允许的堆入口。有些导出只有转发记录，执行证据应落在它转发到的目标模块。允许实际路径经过 `kernelbase.dll` 或 API-set。
2. **在应用的 guest 中初始化真实进程堆。** `GetProcessHeap` 可见的句柄来源于该 guest 的真实堆初始化。初始化需要的 PEB、TEB 和依赖按所支持的资产准备，堆句柄和指针在同一个 guest 地址空间传递。首个支持版本用微软公开 PDB 定位 `RtlInitializeHeapManager`，运行时按 `ntdll.dll` 的 CodeView 身份确认入口。原生堆管理器实际预留了数 GiB 地址空间，因此预留只记地址，提交才建立 backing。
3. **在执行 `syscall` 时接管页操作。** 按选定资产识别该路径实际使用的 NT 虚拟内存服务，复用现有 guest 页管理器，按 x64 ABI 回写返回状态和输出参数，再恢复 DLL 的用户态指令。支持集以实测路径为准，验收至少要看到一个来自真实 `ntdll.dll` 的页服务调用。
4. **让原生路径可以独立验收。** 原生路径遇到资产缺失、解析失败或未支持的系统调用时应停止并报告具体缺口。现有兼容路径仍供未选择原生堆的用例使用。Turing 的 WMI 等无关补环境可以随回归用例继续启用，要求其堆调用链走原生路径。

## 验收

- 自建可重复的 x64 PE fixture，从 `kernel32` 导入 `GetProcessHeap`、`HeapAlloc`、`HeapFree`，完成分配、写入、读回和释放。用足以触发堆取页的分配序列，取得实际 PE 导出解析结果、`ntdll` 堆代码执行记录和来自 `ntdll` 的页服务停点。释放结果以真实堆返回值为准，允许堆保留页以供复用。
- 在同一资产配置下重跑 Turing SDK item 3014。回调按 ABI 返回，原来由内置兼容实现处理的堆入口需要在报告中体现真实转发和执行来源。
- 记录公开执行入口的结果。默认将 JSON 写入 `build/reports/` 且标准输出只给报告路径，支持 `--report PATH` 和 `--human/-m`。遇到兼容堆跳板、缺失的资产或未支持的系统调用时，原生验收应明确失败。 [项目约定](../../../../../AGENTS.md)

这次交付聚焦堆路径所需的装载、进程堆初始化和内存服务。整套 NT syscall 覆盖、其他 Windows 子系统和 CRT 替换另行评审。

## 验收资产

本次使用本机 Windows x64 `10.0.26100.7705` 的 System32，四文件资产清单 SHA-256 为 `23b3a132ec23e445695c645c86f4123e19d958749d1232ae1bd051c69080c0ec`。

## 实测结果

- 该资产的 `kernel32!HeapAlloc` 转发到 `ntdll!RtlAllocateHeap`，`kernel32!HeapFree` 执行真实包装代码后进入 `ntdll!RtlFreeHeap`。原生 fixture 退出码为 0，运行期间记录到 2 次成功的 `NtAllocateVirtualMemory`。报告在 `build/reports/native-heap.json`。
- Turing SDK item 3014 在同一资产上按 ABI 返回，指令记录覆盖两个真实 ntdll 堆入口。报告在 `build/reports/turing-item-3014-native-heap.json`。兼容模式的 75 项回调均按 ABI 返回。
- 缺失原生系统库时，CLI 返回非零退出码并在标准错误中列出文件。未支持的 `NtYieldExecution` 到达系统调用边界时，自动化验收确认错误包含服务号和指令地址。
