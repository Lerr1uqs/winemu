# delta

## [MODIFIED] [layers] WinEmu 分层与依赖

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

宿主脚本通过 `Emulator.mount_file()` 预置只读虚拟文件，guest 再用文件 API 打开和读取。

## [MODIFIED] [kernel-components] Guest Kernel 组件

这些模块位于 `emulator/kernel/src/`。

| 组件 | 代码 | 职责 |
| --- | --- | --- |
| Syscall 表 | `syscall.rs` | 从已装载的 `ntdll` 导出入口读取服务号，按 Windows x64 syscall ABI 取参、写回 NTSTATUS 并恢复用户态。 |
| 虚拟内存 | `memory.rs` | 管理 guest 地址范围的预留、提交、保护、反提交及释放。内核记录状态，Unicorn 提供实际页映射。Win32 兼容入口、Python 缓冲区和 NT 虚拟内存服务共用这份页账本。 |
| 进程与对象 | `lib.rs`、`processes.rs`、`snapshot.rs` | 编码 PEB、TEB 与进程参数头，保存虚拟进程记录、句柄、令牌、管道、事件和快照所需的数据。guest 线程的实际调度由 runtime 管理。 |
| 文件与注册表 | `files.rs`、`registry.rs` | 保存 guest 虚拟文件和游标，以及注册表键、值和打开的键句柄。Win32 注册表入口和原生 `NtOpenKey` 读同一个注册表实例。 |
| 系统信息 | `system.rs` | 把 guest 地址范围、页大小和内存账本投影成 Windows 查询结构，供 Win32 与 NT 系统信息路径使用。 |

Syscall 表沿真实 ntdll 接入虚拟内存、系统与进程信息、注册表、文件以及计时与调度服务。服务范围见 @[component:kernel-syscall:services] 和 @[component:kernel-syscall:expanded-services]。
