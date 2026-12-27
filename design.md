# WinEmu Design

WinEmu 是 Windows x64 用户态模拟器。`GuestRuntime` 装配 PE 装载、线程调度、系统库引导与 Win32 兼容入口，Python 门面负责脚本配置与回调。PE 装载遵循 Microsoft 的 [PE 格式说明](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)，入口和跳板沿用 [Microsoft x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)。

- `emulator/kernel` 维护 guest 的虚拟地址空间、进程、文件和注册表状态。`memory.rs` 管理预留、提交、页权限和回收。`syscall.rs` 按已装载的 ntdll 入口建立服务表，按 Windows x64 ABI 处理 syscall。
- `emulator/guest-runtime` 装载真实 DLL 并运行其用户态代码。运行时在 syscall 停点调用内核，按当前 guest 线程记录事件。Win32 兼容入口复用内核状态。
- `emulator/backends/unicorn` 执行机器码，捕获停点并提供寄存器与页映射操作。guest 内核的处理器作为宿主 Rust 代码运行。

## impl

### PE parsing and loading

- `Image::parse(&[u8]) -> Result<Image, Error>` 提取 PE32+ 节、入口、导入、导出、重定位和静态 TLS。导入符号以 `Symbol::Name` 和 `Symbol::Ordinal` 表示。
- `Modules` 持有已发布映像。`LoadPlan` 从显式目录按 Windows DLL 名查找，为新增映像选择首选基址或固定区域内的 64 KiB 对齐基址。遍历已引用的 PE 和导出转发，先确定全部 IAT 地址，再写入映像、重定位和 IAT，并按节的 COFF 标记设置 Unicorn 页权限。初始化遍历对同一模块只入队一次。
- `DllMain` 及 TLS 回调通过独立返回跳板串接。调用来源可以是外部装载、EXE 启动，也可以是 guest 调用 `LoadLibraryA/W`。真实系统依赖可以放在独立的 System32 目录。API-set 默认宿主由版本 6 命名空间解析。
- 系统库 CLI 用清单哈希标识缓存版本。Release 下载验证整包、清单和逐文件哈希，通过后发布完整 System32 目录。资源准备独立于 PE 装载，运行用例时只读取本地缓存。

### Execution and reentry

- `Machine` 持有一个 Unicorn 实例。全局执行 hook 产生可恢复停点并计数。API 和返回跳板均从 Unicorn 返回 Rust 后派发。
- `abi::FrameArgs` 指定入口、栈界限、参数与返回跳板。进入函数时 `RSP + 8` 按 16 字节对齐，四个整数寄存器参数后有 32 字节 shadow space，剩余参数按参数顺序写入栈。
- `GuestRuntime::start_nested(addr, args, original)` 保存当前线程的 Unicorn CPU context、暂停原因和断点恢复标记，从已暂停的 SP 以下建立新帧。嵌套返回跳板恢复那份状态。内存、Windows 对象和本次调用的指令预算在整个调用链共享。按 guest 线程保存上下文使另一工作线程可在外层脚本回调期间运行。
- Interceptor 在函数入口将当前返回地址换成返回跳板，并以线程为单位记录真实返回地址。入口替代结果以及原函数正常返回都进入同一条 on_leave 路径。脚本回调抛错停止当前运行，寄存器和内存仍可用于诊断。

### Windows process model

- `Scheduler` 按线程号循环调度，默认时间片为 1000 指令。不同线程有独立的 CPU context、栈和 TEB。等待使用虚拟毫秒时间。没有就绪线程时推进到最近计时器，有无限等待且没有可触发的条件时报出死锁。
- `Process` 的 PEB、TEB 前缀由 `zerocopy` 写入。静态 TLS 模板由 loader 安装到每个线程，索引和 TLS 向量通过 guest 内存提供给真实编译代码。线程创建和退出会派发已初始化模块的 TLS 与 DLL 线程通知。
- `Memory` 维护用户分配范围及页状态，供 Python、Win32 兼容入口和 NT 内存服务共享。文件、环境变量和注册表状态按 guest 实例保存。文件字节由脚本显式挂载，标准输出产生带字节内容的事件。
- `EventRecord` 保存模块活动、API 入口和同步返回、断点、Interceptor、线程调度、进程退出和输出。同步 API 返回事件携带原始 64 位 RAX，`CallContext.record_provider_status` 用于设备协议状态。指令 trace 另有地址过滤和容量限制。

### Virtual device inventory

- `Emulator.enable_wmi_inventory()` 为本地 COM 激活登记 `WbemLocator`。IUnknown 引用由 Python 对象表持有，原生 PE 通过 guest 内存中的 vtable 派发。WQL 查询产生只读行，属性使用 x64 VARIANT 暴露。查询名称、CPU 和目录时用 `CallContext.call` 执行已有 Win32 API，配置通过同一 guest 路径生效。
- `FirmwareTable::query(provider, id)` 解析 RSMB provider 和唯一的表 ID。`GuestRuntime` 根据调用方地址和容量决定返回长度或写入 `RawSMBIOSData`。表包含虚拟 BIOS 和表尾记录。
- `Emulator.enable_tpm_inventory()` 发布当前进程的 TBS 句柄。提交时验证 TBS 参数及大端 TPM 头，固定属性按 TPM property ID 分页。`Tbsip_Submit_Command` 分别报告传输错误与测试设备返回的 TPM 错误码。

### Local services and certificates

- 本地事件日志把 `EventLogEntry` 序列化成包含尾部长度的 `EVENTLOGRECORD`。日志句柄持有自己的读取快照和游标，缓冲区中只写入完整记录。SCM 使用 `Service` 行作为只读数据库，按类型、状态、容量和 resume handle 分页。枚举行、配置结构和字符串共用调用者缓冲区。
- `Processes` 把主令牌放进现有句柄表，由 `CloseHandle` 释放。`GetTokenInformation` 把用户 SID 写到调用者缓冲区，转换后的 Unicode SID 通过局部分配器返回。
- SetupAPI 用信息集绑定磁盘设备和接口，查询结果使用 Win64 的设备结构及 `DEVPROPKEY`。DXGI 的 COM 对象读取同一份 User32 虚拟显示适配器描述。
- `CryptQueryObject` 使用 guest VFS 与 ASN.1 库获取真正的 PKCS#7 字节，按原始签名者和证书序列化 CryptoAPI 数据。`WinVerifyTrust` 使用 guest 的 `ROOT` 存储及显式配置的离线验证器，状态句柄由调用方关闭。
- `CryptCATAdmin` 在 guest 文件句柄上计算 Authenticode 成员摘要，保持文件游标，并枚举脚本配置的本地目录索引。
- `InitOnceBeginInitialize` 将竞争线程停在 API 入口，发布完成状态后恢复这些线程。同步初始化失败会重置对象，由可运行线程重新接手。
- 指针编解码用单独的 `GuestRuntime` 执行系统库导出。宿主组件只为该实例生成进程 cookie，正常的应用 PE 导入图由原有装载器维护。

### Native Windows heap

- 原生堆路径从同一 System32 映射 `kernel32`、`KernelBase` 和 `ntdll`，静态导入沿 API-set v6 的哈希名称及导入方宿主规则链接。当前堆路径用不到的系统库延迟导入保留 PE 自带的 thunk。堆相关导出绕过兼容跳板并按 PE 转发绑定。
- 根据 `ntdll` 的 CodeView 身份选择真实堆管理器引导入口，执行它和 `RtlCreateHeap` 后把句柄写入 guest 的 PEB。该流程只建立堆路径需要的系统库状态。应用 DLL 仍按常规机制执行 TLS 和 DllMain。
- 后端在真实 x64 `syscall` 指令处交还控制权。运行时把停点交给内核，内核按该版 `ntdll` 的导出 thunk 识别服务、更新 guest 状态，并按 ABI 恢复用户态。虚拟预留在内核页账本中登记，提交时才建立 Unicorn 页映射。

### Verification

`scripts/full_test.py` 走正常 PyO3 安装及 Rust workspace 测试路径。C fixture 由 Clang 和 LLD 现场编译。组合用例验证冲突基址、按序号和转发导入、嵌套 DllMain、每线程静态 TLS、注册表缓冲区重试、文件游标、页保护和多线程退出。在 API hook 中嵌套调用原生分配函数，断言外层寄存器、栈参数和返回后的内存。可选系统库用例通过真实 Windows `ntdll.dll` 的导出执行机器码。

原生 WMI fixture 验证 COM 激活、代理参数回读、错误类、枚举结束、BSTR 释放，以及 `SYSTEMROOT` 在 WMI 行中的实际值。固件和 TBS 测试验证长度探测、短缓冲区保护、返回结构和关闭后的句柄错误。
