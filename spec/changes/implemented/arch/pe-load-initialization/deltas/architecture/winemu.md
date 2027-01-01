# delta

## [MODIFIED] [user-components] 用户侧与用户态组件

| 位置 | 组件 | 职责 |
| --- | --- | --- |
| 宿主脚本 | `cases/`、`examples/`、`python/winemu/__init__.py` | 装载与调用 PE，挂载文件、配置注册表和虚拟进程，注册 API 回调和 Interceptor。运行用例默认写 JSON 报告，`--human/-m` 打开终端视图。 |
| 宿主资产 | `python/winemu/system_libraries.py` | 从本地 System32 导入并验证真实 DLL，维护分版本的缓存。每次 guest 启动需要同一份 System32 的 `kernel32.dll`、`KernelBase.dll`、`ntdll.dll` 和 API-set 数据。 |
| 宿主桥接 | `emulator/bindings/python` | 通过 PyO3 把 Python 入口接到 Rust runtime，传递回调、执行事件和错误。 |
| Guest 用户态 | 应用 EXE、应用 DLL 和真实系统 DLL | 执行 x64 机器码。应用自带分配器在本层运行，Windows 用户态堆由真实系统库实现。 |
| PE 装载 | `emulator/pe`、`guest-runtime/src/loader.rs`、`loader_state.rs`、`tls.rs` | 解析和映射 PE32+，绑定依赖，发布 PEB 加载器状态，安排 TLS 和 DllMain。见 @[component:pe-loader:image-mapping] 与 @[component:pe-loader:initialization]。 |
| 原生系统库引导 | `guest-runtime/src/native_heap.rs` | 按资产身份执行原版系统库初始化，建立进程堆、线程池和加载器状态。见 @[component:pe-loader:process-bootstrap]。 |
| 执行编排 | `guest-runtime/src/lib.rs`、`abi.rs` | 建立 Windows x64 调用帧，处理脚本停点、断点和 Interceptor，恢复嵌套调用。 |
| CPU 后端 | `emulator/backends/unicorn` | 执行 x64 指令，提供寄存器、上下文和页映射，报告跳板、syscall、时间片和预算等执行停点。 |
| Win32 兼容 | `guest-runtime/src/windows.rs`、`windows/` 和 Python API 提供者 | 用 Rust 内置实现或 Python 回调处理已建模的 Win32 入口。文件、注册表等入口复用 kernel 状态，脚本缓冲区通过 kernel 页分配器提供。 |
