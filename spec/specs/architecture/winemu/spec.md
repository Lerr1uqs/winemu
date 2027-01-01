# contract

## [layers] WinEmu 分层与依赖

WinEmu 在同一个 guest 地址空间里执行 Windows x64 EXE 和 DLL。Python 是宿主侧配置和脚本入口，应用与真实系统 DLL 是 guest 用户态。Windows kernel 语义由宿主 Rust 实现，每个 `GuestRuntime` 保存自己的虚拟内存和系统状态。

```pele
architecture-beta
    group control(cloud)[宿主用户侧]
    service scripts(disk)[用例与脚本] in control
    service python_api(server)[Python SDK 与 PyO3] in control

    group guest(cloud)[Guest 用户态]
    service app(disk)[应用 PE] in guest
    service dll(disk)[真实 Windows DLL] in guest

    group execution(server)[宿主执行层]
    service runtime(server)[GuestRuntime] in execution
    service compat(server)[Win32 跳板 kernel32.dll] in execution
    service machine(server)[Unicorn] in execution
    service scheduler(server)[线程调度 Rust] in execution

    group kernel(server)[Guest Kernel]
    service syscall(server)[Syscall 表] in kernel
    service memory(database)[虚拟内存] in kernel
    service state(database)[进程与注册表] in kernel
    service files(database)[虚拟文件] in kernel

    scripts:R --> L:python_api
    python_api:B --> T:runtime
    app:R --> L:dll
    runtime:L --> R:compat
    runtime:R --> L:machine
    scheduler:L --> R:machine
    machine:T --> B:app
    compat:B --> T:memory
    compat:B --> T:files
    runtime:B --> T:syscall
    syscall:L --> R:memory
    syscall:B --> T:state
    align row compat runtime machine scheduler
```

图中箭头表示调用或执行关系。Unicorn 执行整个 guest 的指令，包括导入的真实系统 DLL。Rust 依赖方向是 Python binding → `winemu-guest-runtime` → `winemu-kernel`，runtime 和 kernel 都使用 Unicorn 提供的底层操作。

**线程入口**以 `kernel32.dll!CreateThread` 为例，`KernelBase.dll` 也注册同名入口。调用跳板后由 `GuestRuntime` 创建线程并交给宿主 Rust `Scheduler`，寄存器保存和恢复由 Unicorn 执行。完整路径见 @[architecture:thread:win32-entry]。

| Guest 调用 | WinEmu 当前路径 |
| --- | --- |
| `CreateFileW`、`ReadFile` | Win32 兼容入口 → kernel 虚拟文件系统。真实 `ntdll` 的 `NtCreateFile` 和 `NtReadFile` 通过 syscall 表访问同一只读文件系统。 |
| `VirtualAlloc`、`VirtualProtect`、`VirtualFree` | Win32 兼容入口 → kernel 虚拟内存。 |
| 原生堆的 `NtAllocateVirtualMemory` | 真实 `ntdll` → syscall 表 → 同一个 kernel 虚拟内存组件。 |

宿主脚本通过 `Emulator.mount_file()` 预置单个文件，或使用 `Emulator.mount_filesystem()` 挂载 YAML 配置的只读文件树。guest 的 Win32 与 NT 文件 API 共用该文件树和元数据，见 @[component:filesystem:mounts]。

## [user-components] 用户侧与用户态组件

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

## [api-routing] 从 PE 导入到执行入口

装载时，解析器结合 API-set 映射和 `ApiRegistry`，将导入地址写到 IAT。地址可以落到真实 DLL 的导出，也可以落到 Win32 兼容跳板。进程堆导出使用真实 PE 入口。

兼容跳板按 DLL 名和导出注册。例如 `kernel32.dll` / `KernelBase.dll` 提供线程、文件和内存入口，`advapi32.dll` 提供注册表和令牌入口，`ole32.dll` / `combase.dll` 提供 COM 入口。

| 执行时命中 | 处理路径 |
| --- | --- |
| 真实 PE 地址 | Unicorn 直接执行机器码。执行到原生 `syscall` 时，runtime 将停点交给 kernel 的 `SyscallTable`。 |
| Rust 内置跳板 | runtime 解析 Windows x64 参数，调用内置 Win32 实现，并把结果和必要的 `LastError` 写回 guest。线程入口见 @[architecture:thread:win32-entry]。 |
| Python API 跳板 | runtime 暂停在 API 入口，Python 回调通过 `CallContext` 读写 guest 参数和内存、发起嵌套调用，随后返回结果。 |
| 已设置的断点或 Interceptor | runtime 按地址暂停。Interceptor 还能替换返回地址，在原函数或替代实现结束时交付返回回调。 |

## [environment] 补环境能力与状态归属

| 领域 | 当前组件与覆盖 |
| --- | --- |
| 文件和注册表 | kernel 保存挂载的只读文件、句柄和游标，以及虚拟注册表键和值。脚本可用 `mount_file()` 和 `set_registry()` 预置数据。 |
| 进程身份与命令 | kernel 保存虚拟进程、线程枚举数据、令牌和管道。`guest-runtime/src/command.rs` 将 `CreateProcess`、`WinExec` 投影成脚本请求及虚拟退出结果。每个 `GuestRuntime` 执行一个 guest 进程。 |
| 环境与桌面 | runtime 保存环境变量和命令行，建模 Shell 路径、COM apartment、显示与网络接口信息。当前目录由 kernel 虚拟文件系统保存。 |
| 设备与固件 | `windows/firmware.rs` 提供虚拟 SMBIOS。Python 的 `wmi.py` 处理本地 WQL 查询与 COM 对象。`winemu.wmi.dll` 是回调跳板的逻辑模块名。TPM、SetupAPI 和 DXGI 由各自的 Python 提供者处理。 |
| 服务与信任 | Python 模块提供 SCM、事件日志、证书库、目录和 Authenticode 验证。信任验证使用 guest `ROOT` 以及显式配置的离线工具。 |

## [kernel-components] Guest Kernel 组件

这些模块位于 `emulator/kernel/src/`。

| 组件 | 代码 | 职责 |
| --- | --- | --- |
| Syscall 表 | `syscall.rs` | 从已装载的 `ntdll` 导出入口读取服务号，按 Windows x64 syscall ABI 取参、写回 NTSTATUS 并恢复用户态。 |
| 虚拟内存 | `memory.rs` | 管理 guest 地址范围的预留、提交、保护、反提交及释放。内核记录状态，Unicorn 提供实际页映射。Win32 兼容入口、Python 缓冲区和 NT 虚拟内存服务共用这份页账本。 |
| 进程与对象 | `lib.rs`、`processes.rs`、`snapshot.rs` | 编码 PEB、TEB 与进程参数头，保存虚拟进程记录、句柄、令牌、管道、事件和快照所需的数据。guest 线程的实际调度由 runtime 管理。 |
| 用户态共享数据 | `shared_data.rs` | 创建 guest 进程时在 `0x7ffe0000` 映射只读 `KUSER_SHARED_DATA` 页。普通堆和原生堆均在恢复 guest 执行前发布虚拟时钟的中断时间和系统时间。 |
| 文件与注册表 | `files.rs`、`registry.rs` | 保存 guest 虚拟文件和游标，以及注册表键、值和打开的键句柄。Win32 注册表入口和原生 `NtOpenKey` 读同一个注册表实例。 |
| 系统信息 | `system.rs` | 把 guest 地址范围、页大小和内存账本投影成 Windows 查询结构，供 Win32 与 NT 系统信息路径使用。 |

Syscall 表沿真实 ntdll 接入虚拟内存、系统与进程信息、注册表、文件以及计时与调度服务。服务范围见 @[component:kernel-syscall:services] 和 @[component:kernel-syscall:expanded-services]。

## [observability] 执行事件、指令追踪与报告

- `GuestRuntime` 向控制循环交付 API、命令、断点、返回和退出停点，同时以 `EventRecord` 记录可采集的模块、API、syscall、线程和标准输出等事件。记录带 guest 线程 ID。
- Unicorn 指令 trace 记录线程、地址和指令长度，可设置地址范围与条数上限。原生 DLL 的调用可能直接执行，指令 trace 可用于核对实际运行过的 PE 地址。
- Python 用例消费事件与 trace，默认写入 `build/reports/` 并打印报告路径。`--human/-m` 将所选结果显示在终端。

- SDK 调试会话复用执行停点，提供逐条执行、读写范围监视和线程现场。调用栈使用 PE x64 unwind 元数据，故障访存由 Unicorn 记录。功能见 @[capability:guest-debugging:execution-control] 和 @[capability:guest-debugging:stack-and-fault]。

## [syscall-path] 原生堆如何进入 Kernel

```pele
sequenceDiagram
    participant App as Guest 应用
    participant DLL as 真实系统 DLL
    participant CPU as Unicorn
    participant RT as GuestRuntime
    participant K as Guest Kernel

    App->>DLL: 调用 HeapAlloc，按真实导出转发到 RtlAllocateHeap
    Note over DLL: 已有堆页时直接在用户态分配
    DLL->>CPU: 需要扩展时执行 NtAllocateVirtualMemory 的 syscall
    CPU-->>RT: 停在 syscall，交出 guest RIP
    RT->>K: 将停点交给 SyscallTable
    K->>CPU: 提交虚拟页时建立映射，写回状态和寄存器
    K-->>RT: 返回服务名与 NTSTATUS
    RT->>CPU: 记录 syscall 事件并继续执行
    CPU-->>DLL: 从 syscall 下一条指令继续
    DLL-->>App: 返回堆块地址
```

堆块粒度的分配和释放留在 DLL 的堆管理器里。内核面向进程地址空间和页，决定虚拟页状态。兼容模式的 `HeapAlloc` 由 runtime 内置入口处理，通过同一套内核页管理提供缓冲区。

## [peb-loader-state] 用户态加载器启动状态

初始化 guest 进程时，runtime 分配 x64 `PEB_LDR_DATA` 并写入 `PEB.Ldr`。初始化标志和关闭状态供真实 ntdll 查询。装载 PE 后，模块账本发布具有稳定 guest 地址的 `LDR_DATA_TABLE_ENTRY`，包含基址、入口、映像大小及 UTF-16 模块路径。加载顺序链的首项为进程主映像，内存顺序按基址排列，初始化顺序沿用依赖图。后续装载使用同一组记录。

从原生和 Win32 入口查询已加载模块及导出时，共用实际 PE 映像表并解析转发依赖。PEB 发布由原版 ntdll 初始化的加载器临界区。

## [dll-session] 单 DLL 会话与默认主映像

`Emulator.start_session()` 在当前 guest 发布会话状态及主映像。已有 EXE 时复用其进程身份。缺少主映像时，WinEmu 在内存中生成 x64 PE 并通过公共加载器发布 `PEB.ImageBaseAddress`。同一会话只有一个主映像。

`Emulator.dlopen(path)` 验证目标是 x64 DLL，准备会话，再使用普通 PE 加载和初始化路径。重复打开同一个 DLL 文件复用映像和初始化状态。可延迟执行初始化或为目标映像指定基址。原版 Turing 和 QM 默认直接使用此入口，用户可以选择另外提供宿主 EXE。
