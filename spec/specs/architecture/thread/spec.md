# contract

## [components] 线程组件与数据结构

一个 `GuestRuntime` 对应一个 guest 进程。多个 guest 线程轮流使用同一个 Unicorn 实例，共享进程地址空间、已装载模块和对象。每个线程有独立的 CPU 上下文、用户栈、TEB 和静态 TLS。

| 组件 | 代码 | 管理的数据和职责 |
| --- | --- | --- |
| Win32 线程入口 | `emulator/guest-runtime/src/windows.rs`、`windows/builtin.rs` | 注册 `CreateThread` 等入口，读取 guest ABI 参数，准备新线程或将等待交给调度器。 |
| `Scheduler` | `emulator/guest-runtime/src/scheduler.rs` | 以 TID 为键保存 `BTreeMap<u32, Thread>`，维护当前 TID、下一个候选 TID 和虚拟毫秒时钟。按线程号轮转。 |
| `Thread`、`State` 和 `Wait` | `scheduler.rs` | `Thread` 保存状态、句柄是否打开、TEB 地址与栈顶。状态按需携带 `CpuState`、等待条件、同步对象地址或退出码。`Wait` 保存目标、截止时间与恢复方式。 |
| 执行驱动和回调 | `emulator/guest-runtime/src/lib.rs`、`abi.rs`、`init_once.rs` | 派发 CPU 停点、构造调用帧，把线程创建、切换和退出写入事件。DLL 通知、嵌套调用和 Interceptor 的帧按 TID 保存。 |
| Guest 布局与静态 TLS | `emulator/kernel/src/lib.rs`、`emulator/guest-runtime/src/tls.rs` | kernel 的 `Process::install_thread` 写 x64 TEB，包含栈界限、PID/TID 和 PEB 指针。runtime 为每个线程分配静态 TLS 并写入 TEB 中的 TLS 向量指针。 |
| CPU 上下文 | `emulator/backends/unicorn/src/lib.rs` | `CpuState` 封装 Unicorn context。`snapshot` 保存寄存器、标志和段基址，`restore` 恢复它们，新线程通过 `fresh` 设置 GS 基址指向该线程的 TEB。 |
| 进程与线程清单 | `emulator/guest-runtime/src/process_info.rs`、`emulator/kernel/src/processes.rs` | Toolhelp 将真实调度线程和脚本配置的虚拟线程投影成快照。脚本配置的虚拟线程只参与查询或枚举，调度器为 `CreateThread` 分配 TID 时避开这些记录。 |

关闭线程句柄会清掉 `handle_open`。线程仍由调度器管理，并可继续运行。线程退出后，仍打开的句柄可读取退出码。

## [win32-entry] 从 Win32 兼容入口进入

以 guest PE 导入 `kernel32.dll!CreateThread` 为例。`ApiRegistry` 默认在 `kernel32.dll` 和 `KernelBase.dll` 都注册这个 Win32 入口。装载器将 IAT 项指向相应的兼容跳板。Unicorn 执行到跳板，返回 `Stop::Trap`。runtime 根据地址拿到 `Route::Builtin(CreateThread)`，调用 `create_thread`。Python 也可以用 `Emulator.resolve("kernel32.dll", "CreateThread")` 取得同一个入口地址。

```pele
sequenceDiagram
    participant Guest as Guest 调用线程
    participant CPU as Unicorn
    participant Win32 as Runtime Win32 入口
    participant S as Scheduler

    Guest->>CPU: 通过 IAT 调用 CreateThread
    CPU-->>Win32: Stop::Trap，携带跳板地址
    Win32->>Win32: 读取入口地址、参数和标志，建立栈、TEB 与 TLS
    Win32->>CPU: 保存调用者上下文，构造新线程的初始上下文
    Win32->>CPU: 恢复调用者上下文
    Win32->>S: 线程以 Ready 或 Suspended 登记
    Win32-->>Guest: 返回线程句柄，可选写出 TID
    Note over CPU,S: 新线程在被选中后执行 DLL_THREAD_ATTACH 通知和用户入口
```

| Win32 入口 | 当前行为 |
| --- | --- |
| `CreateThread`、`ResumeThread` | 创建线程并返回句柄。带 `CREATE_SUSPENDED` 的线程由 `ResumeThread` 放入就绪状态。 |
| `Sleep` | `Sleep(0)` 让出 CPU。正数进入虚拟时间等待，`INFINITE` 没有定时唤醒。 |
| `WaitForSingleObject` | 支持线程句柄、事件和互斥体。满足时立即返回。阻塞时保存上下文，在等待对象就绪或到期后返回。 |
| 临界区、条件变量、定时队列 | 临界区由持有线程释放，条件等待在返回前重新取得临界区。定时回调由到期的 guest worker 执行。 |
| `ExitThread`、`GetExitCodeThread`、`CloseHandle` | 工作线程主动退出或从入口返回后执行退出流程。句柄可查询退出码，也可独立关闭。 |
| `GetCurrentThreadId`、`GetTickCount64` | 读取当前调度线程的 TID 和调度器的虚拟时间。 |

当前线程入口在 Win32 兼容层。kernel syscall 表尚未接入 `NtCreateThreadEx` 等线程服务。当前挂起行为覆盖创建时的 `CREATE_SUSPENDED`，运行中挂起和外部读写线程上下文的 Win32 入口仍待实现。

## [state-machine] 调度状态机

```pele
stateDiagram-v2
    [*] --> Inactive: 主线程建立
    [*] --> Ready: 创建工作线程
    [*] --> Suspended: CREATE_SUSPENDED
    Inactive --> Running: 宿主开始一次调用
    Suspended --> Ready: ResumeThread
    Ready --> Running: 调度选中
    Running --> Ready: 时间片结束或 Sleep 0
    Running --> Waiting: 等待对象或定时唤醒
    Waiting --> Running: 条件满足且被选中
    Running --> Parked: INIT_ONCE 或临界区竞争
    Parked --> Ready: 同步对象状态变更
    Running --> Inactive: 主线程调用返回
    Running --> Exited: 工作线程退出并完成通知
```

`Scheduler::select` 从当前 TID 后开始查找，末尾回绕。`Ready` 可直接选中，`Waiting` 等待对象信号、目标线程退出或虚拟截止时间到达。等待满足后直接进入 `Running`。`Parked` 由完成 INIT_ONCE 或释放临界区的线程唤醒。

有就绪或等待中的同伴线程时，执行驱动给 Unicorn 设置 1,000 条指令的时间片。耗尽时间片时虚拟时钟推进 1 毫秒，当前线程让出执行机会。没有可运行线程时，调度器跳到最近的等待截止时间。也没有截止时间时，返回死锁错误。

`Scheduler::State` 表示每个线程能否运行。`GuestRuntime::Phase` 表示整个执行驱动是否在运行、空闲或停在 API、命令、断点及 Interceptor 回调。工作线程可以在外层脚本回调发起的嵌套调用里继续参与调度。

## [context-switch] 保存、恢复与退出

- 当前线程被换出时，`Scheduler::suspend` 保存 Unicorn context。运行中的线程寄存器在 Unicorn 中，就绪、等待和挂起的线程将寄存器保存在自己的状态里。
- 选中下一条线程后，`Machine::restore` 恢复它的 RIP、RSP、标志和 GS 基址。等待结束时，调度器先恢复原 API 停点，再通过 `abi::return_to_caller` 写返回值并回到调用者。INIT_ONCE 解封时恢复到原 API 入口重试。
- 创建线程时，runtime 暂存父线程上下文，构造子线程的 x64 入口帧并保存，再恢复父线程。子线程首次获调度时，runtime 在同一个 guest 线程上运行 TLS 与 `DllMain` 线程附加通知。退出时先派发线程分离通知，再记录退出码、释放 TLS、解除栈及 TEB 映射。
- 脚本回调内的嵌套调用另存当前 TID 的上下文、runtime 暂停阶段和断点恢复标记。在嵌套返回跳板原样恢复。线程切换和嵌套返回都共享这一轮执行的 guest 内存与指令预算。

现有验收包括 Rust 的多线程 EXE 集成用例，以及 Python 的静态 TLS、线程快照、INIT_ONCE 唤醒和重试用例。
