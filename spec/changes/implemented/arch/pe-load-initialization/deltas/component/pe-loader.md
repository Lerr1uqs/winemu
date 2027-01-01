# delta

## [ADDED] [process-bootstrap] 原生进程引导

创建 guest 时建立主线程 TEB、栈、PEB、进程参数、`PEB.Ldr` 和只读 `KUSER_SHARED_DATA`。Python SDK 从选定的同一套 System32 装载 `ntdll.dll`、`KernelBase.dll`、`kernel32.dll` 和 API-set 数据。runtime 把 API-set 数据发布到 `PEB.ApiSetMap`，从实际映像绑定 Nt 系统服务。原生引导配置按 ntdll 的 CodeView 身份匹配。

runtime 执行原版 `RtlInitializeHeapManager` 和 `RtlCreateHeap`，将进程堆写入 `PEB.ProcessHeap`。随后执行原版 `TpInitializePackage`，让 ntdll 根据 guest 拓扑建立线程池状态及 PEB 中的工作线程链表。引导还准备动态 TLS 位图、加载器临界区和匹配 KernelBase 资产的 CRT 退出表锁。匹配的原生引导例程失败时，SDK 报告例程及失败状态。

`start_session()` 建立桌面会话共享对象。在匹配 KernelBase 且存在 `locale.nls` 时，它映射可用语言数据并执行原版 `NlsProcessInitialize`。已有主 EXE 时复用主映像，否则装载内置 x64 `winemu-host.exe`。会话入口见 @[architecture:winemu:dll-session]，桌面共享对象见 @[component:desktop-session:csr-session-bootstrap]。

## [ADDED] [image-mapping] 映像与重定位

解析 `emulator/pe` 支持的 AMD64 PE32+ 映像并验证文件结构。装载器优先选择合法且未被占用的首选基址。显式基址使用 64 KiB 对齐，必须落在 guest 映像区且没有地址冲突。映像从首选基址移动时应用 `DIR64` 重定位，缺少重定位数据时报告错误。

完成静态依赖解析后再映射，写入 PE 头、节数据、重定位结果和 IAT。映射发布时头部只读，节权限来自 PE 节标志，节间空洞关闭访问权限。

## [ADDED] [import-binding] 依赖与导入绑定

根 PE 的依赖可从其所在目录和已配置的搜索目录发现。固定为原版资产的引导库从选定 System32 装载。静态导入支持名称和序号，结合 API-set、导出转发及既有 API 路由解析。转发目标与实际静态依赖都参与装载计划。循环导出转发报告错误。

延迟导入在首次使用时绑定。此时发现的真实 DLL 走同一装载计划，先完成初始化再提交延迟 IAT。运行时按名称或序号查询已装载导出时，复用同一模块账本。延迟绑定协议见 @[capability:pe-delay-imports:lazy-binding]。

## [ADDED] [loader-publication] 模块状态发布

成功映射的模块以稳定的 guest 地址登记到 `PEB.Ldr`。主映像的基址写入 `PEB.ImageBaseAddress`，同时作为装载顺序链首项。内存顺序按基址排列，初始化顺序链按照装载计划登记 DLL。计划中的记录在初始化入口执行前可见，执行完成由运行时的初始化状态和事件记录。字段见 @[architecture:winemu:peb-loader-state]。

## [ADDED] [initialization] 进程与线程通知

新映像带有静态 TLS 时，装载器分配模块索引，为存活线程复制模板并清零补齐区，经 TEB 发布 TLS 向量。待处理初始化按依赖优先执行，同一映像先运行 TLS 回调，再调用 DLL 的 `DllMain(DLL_PROCESS_ATTACH)`。EXE 的 TLS 回调在 EXE 入口之前执行。当前通知的保留参数为零。DLL 的进程附加返回零时报告失败并停止该次执行。

Python 的 `load()` 和 `dlopen()` 默认立即执行待处理初始化。使用 `initialize=False` 时可显式调用 `initialize()`，后续执行 EXE 入口或调用函数也会先处理初始化队列。`dlopen()` 为单个 DLL 准备会话，同一路径重复打开复用映像和初始化状态。

新 guest 线程获得独立的静态 TLS 副本，并在其用户入口前接收已初始化模块的线程附加通知。线程退出时按相反模块顺序发送线程分离通知，再回收它的静态 TLS。

## [ADDED] [verification] 验收

用仓库的 x64 PE 测试验证显式基址和重定位、静态和延迟导入、主映像与 PEB 模块链、TLS 和重复装载。线程池验收由原版 ntdll 完成工作项提交、等待与回调，用回写的线程 ID 核对真实 guest worker。

使用配套 System32 运行 Turing 与 QM 的 `--raw-system32` 用例。报告应记录会话引导路径、回调是否返回和发现的查询覆盖。桌面依赖的具体验收见 @[component:desktop-session:desktop-verification]。
