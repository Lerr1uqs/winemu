## Context

`Emulator.debug_call()` 和 `Emulator.debug_run()` 创建一个暂停在入口的 `DebugSession`。`session.resume()` 可将同一个执行推进到 SDK 断点。Python 在宿主执行线程上处理回调，Rust guest runtime 提供指令片、寄存器、内存和 PE 栈展开。

## Goals

- 脚本明确选择开放监听的停点，拿到实际端口后再等待客户端。
- 一个 GDB 进程通过一条 RSP 连接调试一个活动的 Windows x64 guest 调用或 EXE 执行。首版调试当前暂停线程，guest 继续运行时沿用现有调度。
- GDB 释放控制权后，脚本可检查现场、继续调用或取消调用。执行完成时脚本收到原始 `DebugStop`。

## Decisions

### 在停点显式开启监听

建议公开 `DebugSession.gdb_server(*, port: int = 0)`。进入上下文时绑定 `127.0.0.1`，`port=0` 由系统分配，`remote.address` 返回实际 `host:port`。`remote.serve()` 在调用线程阻塞并处理一个客户端。这两个阶段让脚本在阻塞前发布连接地址，也能在已有 SDK 断点和入口停点采用同一种写法。

以下示例中的 `invoke` 和 `invoke_args` 是脚本原本用于发起 DLL 调用的地址和参数。若要在 DLL 入口停住，创建会话后直接开启监听。EXE 入口使用 `debug_run()`。

```python
address = emu.resolve("ntdll.dll", "NtPowerInformation")
emu.breakpoint(address)
session = emu.debug_call(invoke, *invoke_args)
stop = session.resume()
assert stop.reason == "breakpoint" and stop.snapshot is not None
assert stop.snapshot.registers["rip"] == address

with session.gdb_server(port=1234) as remote:
    print(f"GDB listening on {remote.address}", flush=True)
    stop = remote.serve()
```

另一个终端启动 `gdb -q -nx`。以下命令在这一个 GDB 进程中执行。

```gdb
target remote 127.0.0.1:1234
info registers rip rsp
x/8i $pc
monitor bt
stepi
info registers rip
continue
```

验收用例在等待连接前把实际地址和初始停点写入报告，并立即向 stdout 输出并刷新一行报告路径。连接结束后更新同一报告，记录最后的停点及适用的调用返回值。交互提示写到 stderr。

### 由现有调试执行线程驱动 RSP

Rust 侧由 `gdbstub` 处理 RSP 报文和 x86-64 目标描述。执行命令复用 `DebugSession` 的暂停、单步和继续路径，沿用同一线程上的 Python 回调。继续运行期间在现有指令片边界检查远端中断。地址断点使用 guest 执行断点，GDB 安装和移除的断点归当前连接管理，与 SDK 断点共享底层停点。

`monitor bt` 使用当前停点的 PE 栈展开结果，显示地址、模块、RVA 和可用符号。GDB 的内建 `bt` 由调试器及它加载的调试信息决定。

### 连接结束时交回现场

`detach` 或客户端断开会结束该次监听，把暂停现场交回脚本。若断开时仍在执行，在调试指令片边界暂停。客户端自己的断点随连接清理。若 guest 返回或 EXE 退出，向 GDB 报告目标结束，`serve()` 返回带原始结果的终止停点。DLL 返回值以 WinEmu 的 `DebugStop.result` 为准。

## Risks / Trade-offs

远端继续会跨越 Python 回调和 guest 线程切换。验收以同一个调用只执行一次、回调按原有顺序发生、单步和继续期间连接持续有效为准。WinEmu 和 GDB 在同一台机器时直接使用环回地址，跨主机连接使用端口转发。
