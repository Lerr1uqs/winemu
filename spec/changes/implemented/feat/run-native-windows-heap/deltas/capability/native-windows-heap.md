# delta

## [ADDED] [resolve-heap-exports] 按真实系统库解析堆入口

选择原生堆路径时，WinEmu 将用户提供的同一 Windows x64 安装中的系统库映射进目标 guest。应用从 `kernel32.dll` 导入的堆函数按该 PE 的真实导出和转发解析，允许途经该资产实际使用的 `kernelbase.dll` 或 API-set。无论导出直接转发还是经真实包装代码进入目标函数，验收都必须证明 `HeapAlloc` 和 `HeapFree` 执行到了真实 `ntdll.dll` 的堆代码。

缺失或不匹配的系统库、无法解析的导出及依赖应报告具体文件或符号。原生堆路径上命中内置或脚本堆替代实现时，原生验收失败。

## [ADDED] [share-native-process-heap] 在应用地址空间中使用真实堆

`GetProcessHeap` 返回该 guest 真实初始化的进程堆句柄。应用、由应用装载的 DLL、可用的真实 CRT 和 Windows 堆代码在同一 guest 地址空间执行。分配块由各自的用户态分配器管理，Windows 堆调用使用相应的堆句柄完成分配和释放。

## [ADDED] [service-virtual-memory-syscalls] 在系统调用边界提供虚拟内存

真实用户态堆代码执行到 x64 `syscall` 时，WinEmu 为所支持的资产识别该路径实际使用的虚拟内存服务，处理所需的页预留、提交、保护和释放操作。WinEmu 按服务约定返回 NTSTATUS 和输出参数，随后继续执行同一 guest 的用户态代码。

遇到尚未支持的系统服务时，执行以可诊断的失败结束，报告对应资产、系统调用指令位置和服务标识。原生验收以实际的 `syscall` 接管事件为证据。

## [ADDED] [verify-native-heap-flow] 验证真实转发、分配和释放

用导入 `kernel32` 堆接口的 x64 fixture 验证分配、写入、读回和释放，并触发至少一次真实 `ntdll.dll` 指令发起的虚拟内存系统调用。在相同资产上验证 Turing SDK item 3014 按 ABI 返回并走原生堆路径。验收报告应可区分系统库映射、实际导出转发、原生代码执行和系统调用处理。
