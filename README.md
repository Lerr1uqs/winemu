# WinEmu

WinEmu 是一个用 Python 编写补环境脚本、由 Rust 和 Unicorn 执行 Windows x64 PE 的用户态模拟器。它沿用 Rundroid 的装配思路，将 PE 装载、CPU、Windows 环境和脚本接口分开。PE 依赖解析及 Windows API 模拟参考 [Qiling](https://github.com/qilingframework/qiling)。

## 安装和验收

宿主需要 Rust 1.85 或更新版本、uv、CMake、可用的 C/C++ 工具链和 libclang。构造测试 PE 另外需要 LLVM 的 `clang`、`lld-link` 和 `llvm-dlltool`。它们通过 `PATH` 查找，也可以分别设置 `WINEMU_CLANG`、`WINEMU_LLD_LINK`、`WINEMU_DLLTOOL`。Python 扩展使用 CPython 3.11+ 的稳定 ABI，项目默认用 uv 选择 3.13。

全量测试还需要宿主的 `openssl` 和 `osslsigncode`，用于生成测试证书、签名 PE 和验证 `WinVerifyTrust`。Ubuntu 24.04 可以通过系统包管理器安装这两个工具。

```sh
sudo apt install openssl osslsigncode
```

`scripts/full_test.py` 会在开始构建前检查签名测试所需工具。手动安装的 `osslsigncode` 可以通过 `PATH` 或 `WINEMU_TRUST_VERIFIER` 指定。

```sh
uv sync --locked
uv run python scripts/build_fixtures.py
uv run python examples/run_fixture.py --human
uv run python scripts/full_test.py --keep-logs
```

全量测试会用 Ruff 检查 `cases/` 的格式和 100 字符行宽。多行调用每个参数占一行，保留末尾逗号。用 `uv run ruff format cases` 整理格式。

执行示例默认把 JSON 写到 `build/reports/`，标准输出只打印一行报告路径，便于 Agent 直接读取文件。加 `--human` 或 `-m` 会在终端显示结果，并用颜色区分 API、返回值和执行状态。两种模式都可以用 `--report PATH` 指定 JSON 输出路径。

### Windows 系统库资源

WinEmu 启动需要同一份 Windows x64 System32 的 `ntdll.dll`、`kernel32.dll`、`kernelbase.dll` 和 `apisetschema.dll`。默认导入会把这四个文件安装到本地资源缓存。

```sh
uv run winemu-system-libs import --system32 /mnt/c/Windows/System32
uv run winemu-system-libs check
uv run python scripts/full_test.py --keep-logs
```

Windows 上用 `C:\Windows\System32` 作为导入路径。导入检查 AMD64 PE32+ 和逐文件 SHA-256，并按清单身份安装缓存。Linux/macOS 缓存位于 `$XDG_CACHE_HOME/winemu/assets`，默认 `~/.cache/winemu/assets`。Windows 缓存位于 `%LOCALAPPDATA%\winemu\assets`，也可以用 `WINEMU_ASSETS_DIR` 覆盖。用例和 SDK 依次查找显式 System32 路径、`WINEMU_SYSTEM32` 和已校验缓存。旧的精简缓存需要重新导入。

对具备分发权的资产，用 `uv run winemu-system-libs pack --output build/windows-x64-system32.zip --release-url <最终的 HTTPS Release URL>` 生成 ZIP 和锁。用 `uv run winemu-system-libs download --lock windows-x64-system32.lock.json` 安装 Release 资产，可用 `install --lock <锁文件> --bundle <ZIP>` 离线安装。锁文件固定 ZIP 大小、ZIP SHA-256 和清单 SHA-256，清单固定逐文件 SHA-256。`download` 是联网入口。

微软系统 DLL 的公开发布以适用授权为准。默认从本地授权安装导入。Visual C++ Redistributable DLL 随实际样本需求按微软 REDIST 清单评估。[Windows 授权条款](https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-%28pre-installed%29/UseTerms_OEM_Windows_11_English.pdf) · [Visual C++ 分发说明](https://learn.microsoft.com/en-us/cpp/windows/determining-which-dlls-to-redistribute)

本地 wheel 可用 `uv build --wheel` 构建。发行前需要确认 WinEmu 自身的发布许可和其 [Unicorn 依赖的许可证](https://github.com/unicorn-engine/unicorn/blob/master/COPYING)。

### 原生 Windows 堆

每个 guest 启动时通过真实 `kernel32.dll`、`KernelBase.dll` 和 `ntdll.dll` 引导原生堆。WinEmu 按真实 PE 导出和转发绑定 `GetProcessHeap`、`HeapAlloc`、`HeapFree`。原生 `ntdll.dll` 初始化并维护堆，WinEmu 在实际执行 x64 `syscall` 时处理引导和虚拟内存服务。

```sh
uv run python scripts/build_fixtures.py
uv run python cases/native_heap.py
uv run python cases/turing_sdk.py --item 3014 -m
```

两个用例都支持 `--system32` 指定授权资产目录、`-m` 查看终端结果、`--report` 指定 JSON 路径。默认报告为 `build/reports/native-heap.json` 和 `build/reports/turing-item-3014-native-heap.json`。前者记录真实导出目标、堆代码执行与 syscall，后者还记录 SDK 回调的 Windows API。小块分配可能直接复用堆页，因此 syscall 证据由大块分配 fixture 验收。

当前验证的 `ntdll.dll` 来自 Windows x64 `10.0.26100.7705`。堆管理器的原生引导入口由 CodeView PDB 身份选择。其他版本需要对应引导配置，未覆盖的 syscall 会报告服务号和地址。Python 脚本可用 `Emulator(system32=...)` 显式选择资产目录。

## 验证项目资产

本地有 `assets/TestcaseCtfTuringSDK.dll` 时，运行以下用例。它实际执行 TLS/DllMain 和按名称、序号调用的 `createTSObject`，检查有效 ID、未知 ID 与单例对象。第二组调用先占用首选基址，验证目标重定位后仍可返回对象。

```sh
uv run python cases/turing_sdk.py --human
uv run python scripts/build_fixtures.py
uv run python cases/turing_sdk.py --occupy-with build/fixtures/leaf.dll --human
```

此用例用 `TuringGuestFactory` 创建独立 guest，并在 Python 中补齐 SDK 启动所调用的 Win32 接口，包括环境块、UTF-8 转换和 FLS。临界区与事件由 WinEmu 调度器处理。用例的 CRT 启动时间由宿主时钟提供，Base64 转换由 `crypt32.dll` 的兼容入口提供。其余缺失导入若被实际调用会报告 DLL、符号和调用方。

在同一个脚本里可以逐项运行 DLL 注册的回调，检查实际触发的 Windows 接口。

```sh
uv run python cases/turing_sdk.py --items
```

每项在独立 guest 中运行。默认报告 `build/reports/turing-items.json` 包含 item ID、正常返回或故障状态、实际 API 调用以及首个缺失的导入。正常返回表示函数按 ABI 完成，业务数据有效性需要单独验证。审计记录只包含执行状态和 API 元数据。

只运行一项时用 `--item` 指定 ID。例如 item 3014 会访问固件和 WMI，默认报告为 `build/reports/turing-item-3014.json`。加 `-m` 可在终端查看实际调用的 API 和已记录的设备返回值。

```sh
uv run python cases/turing_sdk.py --item 3014
uv run python cases/turing_sdk.py --item 3014 -m
```

### QM DLL

```sh
uv run python cases/self_testcase_qm.py
uv run python cases/self_testcase_qm.py --system32 /path/to/System32
```

`SelfTestcaseProjectQm.dll` 的 10 个导出分别在独立 guest 中调用。用例执行 `DllMain`，核对名称和序号导出，验证 `e` 与 PE 版本资源，并用 `z` 释放 DLL 分配的缓冲区。默认在 `a/a1/a2` 返回后推进 86,411,000 毫秒 guest 时间，跨过首次周期定时回调，同时验证 19 类查询的调用覆盖。

用 `--export a` 指定导出，用 `--settle-ms` 和 `--budget` 调整观察窗口和指令预算。`--settle-ms 0` 只验证导出调用。默认报告 `build/reports/self-testcase-qm.json` 包含系统库清单身份、各查询点的触发导出和 API 返回值、NT 服务返回码及动态装载失败。查询报错或返回空值时，报告保留 guest 实际观察到的结果。WinINet 使用 `configure_http_response` 配置的响应，未配置的目标会收到连接失败。

### 原版系统库路径验收

`--raw-system32` 通过 `Emulator.dlopen()` 装载样本和它的原生系统 DLL 依赖。WinEmu 在会话里提供内置主映像，并使用 SDK 的默认 API 路由。`--host-exe` 可覆盖内置映像。

```sh
uv run python cases/turing_sdk.py --raw-system32 --items --system32 /path/to/System32
uv run python cases/self_testcase_qm.py --raw-system32 --system32 /path/to/System32
```

默认报告分别为 `build/reports/turing-items-raw.json` 和 `build/reports/self-testcase-qm-raw.json`。JSON 中的 `raw_system32` 标识验收路径。初始化或业务入口失败时，命令返回非零状态。

### YAML 文件系统挂载

`source` 可以是文件或目录。相对路径从 YAML 文件的位置解析。`props` 的键相对于源，`.` 表示源本身。时间字段使用 Windows FILETIME 整数。文件长度由实际字节数决定。

```yaml
mounts:
  - source: ./qm-data
    target: 'C:\ProgramData\Tencent\qimei'
    props:
      .:
        attributes: [hidden]
      Global.db:
        attributes: [readonly, archive]
        last_write_time: 132223104000000000
```

QM 和 Turing 均支持 `--filesystem filesystem.yaml`。Python 中使用 `emu.mount_filesystem("filesystem.yaml")`。

## Python 入口

```python
from winemu import CallContext, Emulator, Hive

emu = Emulator(
    dll_dirs=["./application-dlls"],
    system32="./windows-x64-system32",
    environment={"MODE": "test"},
    command_line="app.exe --check",
    current_directory=r"C:\app",
)
emu.mount_file("settings.ini", b"mode=test\n")
emu.set_registry(Hive.CURRENT_USER, r"Software\WinEmu", "Score", 23)

@emu.hook_api("kernel32.dll", "GetCurrentProcessId")
def process_id(ctx: CallContext) -> int:
    # 也可把 emu.resolve(某模块, 某导出) 的实际地址传给 ctx.call。
    address = emu.resolve("ucrtbase.dll", "malloc")
    buffer = ctx.call(address, 64)
    ctx.write(buffer, b"guest")
    return 4242

exe = emu.load("app.exe")
with emu.trace(exe.base, exe.base + exe.size) as trace:
    status = emu.run(exe)
events, dropped = emu.take_events()
```

| Python API | 用法 |
| --- | --- |
| `load(path)`、`modules`、`resolve(module, symbol)` | 自动解析静态导入、映射 DLL、执行进程初始化。导出支持名字和序号 |
| `run(exe)`、`call(address, *args)` | 运行 EXE 入口，或用 Microsoft x64 整数 ABI 调用函数 |
| `hook_api(dll, symbol)` | 装载前注册可替代真实导入的 Python API。内置 API 的跳板保持地址稳定 |
| `interceptor.attach(address, on_enter=..., on_leave=...)` | 观察实际函数的参数与返回。入口回调返回整数可替代函数，返回回调返回整数可改写 RAX |
| `ctx.call(addr, *args)`、`ctx.call_original(*args)` | 在当前线程和原调用的预算下执行嵌套调用。恢复寄存器和停点，保留 guest 内存修改 |
| `allocate`、`protect`、`free`、`read`、`write` | 操作虚拟地址。脚本内存读写用于调试，可访问 guest 指令权限禁止直接访问的已映射页 |
| `breakpoint`、`trace`、`take_events` | 指令前断点、按地址过滤的指令轨迹，以及模块、API、线程和输出事件 |
| `mount_file`、`set_environment`、`set_registry` | 每个实例拥有独立的只读文件、环境变量和注册表 |

API hook 里的 `ctx.call` 会在 Unicorn 停止后开启另一段执行。调用原 Interceptor 对应的函数时用 `ctx.call_original`。这会跳过本次入口拦截，允许回调先拿到原函数结果，再决定是否替代外层调用。

## 拦截原生系统调用

`Interceptor.syscall("NtQueryPerformanceCounter")` 按当前 System32 的导出绑定。Win32k 服务可指定 `library="win32u.dll"`。已知实际服务号的脚本也可用 `Interceptor.raw_syscall(number, argc)`。声明回调后，用 `emu.interceptor.register([callback])` 安装到当前实例。

回调收到 `SyscallContext` 和实际参数，可以读写 guest 内存，也可以用 `ctx.set_arg()` 修改参数。返回 `False` 会继续尝试同号回调或运行内置实现。返回 `True` 前用 `ctx.set_retval()` 设置替代结果。用注册句柄或回调调用 `emu.interceptor.remove()` 即可移除。[完整用例](cases/syscall_interceptor.py)

## 拦截 guest 命令

`CreateProcessA/W` 和 `WinExec` 在 Win32 入口暂停，再将原始 guest 命令行交给脚本。脚本可以返回退出码、标准输出、标准错误或 Windows 启动错误。进程和管道句柄属于 guest，支持等待、退出码查询及同步读取重定向结果。

```python
from winemu import CommandRequest, CommandResult, Emulator

emu = Emulator()

@emu.intercept_commands
def command(request: CommandRequest) -> CommandResult:
    if request.command_line == "fixture-tool --check":
        return CommandResult(exit_code=0, stdout=b"ready\n")
    return CommandResult(error_code=2)
```

已装载的 guest COM DLL 可用 `emu.register_com_server(clsid, module)` 注册进程内类。注册后，`CoCreateInstance` 实际执行对应 DLL 的 `DllGetClassObject` 和 `IClassFactory::CreateInstance`。同时支持从 `USERPROFILE`、`APPDATA` 等 guest 配置解析 Known Folder，文件属性、目录创建和枚举使用虚拟文件系统，文件内容由 `mount_file` 提供的虚拟节点决定。

电脑名称和静态 UTC 时区来自虚拟 Windows，`GlobalMemoryStatusEx` 统计 guest 分配池的预留与提交。用 `emu.configure_volume("C:", capacity)` 为虚拟盘设置真实挂载配额，`GetDiskFreeSpaceEx` 根据已挂载字节报告剩余空间。SDK 用例的 C 盘配额为 64 MiB。

### 虚拟进程清单

```python
from winemu import Emulator, VirtualProcess

emu = Emulator()
emu.configure_processes([
    VirtualProcess(6000, r"C:\demo\worker.exe", thread_ids=(6100, 6101)),
    VirtualProcess(6001, r"C:\demo\helper.exe", parent_pid=6000, thread_ids=(6102,)),
])
```

Tool Help 进程与线程快照包含当前 guest 的实际调度状态和配置的只读条目。`EnumProcesses` 返回同一清单的 PID。虚拟进程可用 `OpenProcess` 打开查询句柄，再用 `GetProcessId` 或 `QueryFullProcessImageNameW` 读取身份和路径。`ReadProcessMemory` 读取当前进程实际映射且可读的 guest 页。

在仓库根目录运行 `uv run python examples/run_windows_apis.py -m` 可查看进程树、线程归属和映像路径，以及文件和签名接口的返回值。省略 `-m` 时，结果和 API 清单会写入 `build/reports/windows-apis.json`。

### 虚拟设备清单

```python
from winemu import Emulator, InventoryConfig

emu = Emulator(
    environment={"SYSTEMROOT": r"D:\WinEmu"},
    inventory=InventoryConfig(wmi=True, tpm=True),
)
```

- WMI 支持本地 `ROOT\CIMV2` 的只读 `SELECT … FROM …` 和数字等值过滤。可查询虚拟计算机、系统目录、主板、机箱、磁盘和内存清单。`SYSTEMROOT` 同时影响 WMI 和 `GetSystemDirectoryW`。WMI COM 对象支持引用计数、枚举和属性 VARIANT，OLE Automation 的字符串和 VARIANT 接口支持名称与序号导入。
- `GetSystemFirmwareTable` 的 `RSMB` 表报告 WinEmu 虚拟 BIOS，遵循探测长度和短缓冲区重试约定。固件、电脑名称和 WMI 使用虚拟机自身的标识。
- TPM 清单支持 TBS 上下文、设备版本和 `TPM2_GetCapability` 的固定属性查询。测试设备厂商标识为 `WEMU`，其它 TPM 指令按协议返回错误。
- `EnumDisplayDevicesW` 提供虚拟显示适配器和显示器，`GetKeyboardLayoutList` 提供预装的 en-US 输入区域。
- 本地桌面提供只读句柄、线程桌面查询和名称回读，用 `CloseDesktop` 释放应用打开的句柄。
- `GetAdaptersAddresses` 枚举 WinEmu 的 IPv4 回环设备，按标志提供地址和前缀链表。
- `InventoryConfig(setupapi=True)` 提供虚拟磁盘接口和设备属性。`InventoryConfig(dxgi=True)` 用同一份 User32 显示模型提供 DXGI 工厂和适配器描述。
- `configure_event_log()` 和 `configure_services()` 从脚本配置本地事件及服务。Win32 事件句柄保留独立读位置，服务管理器支持状态枚举和配置查询。内置进程令牌提供当前虚拟账户的 SID 和提权状态。
- `enable_deterministic_guids()` 为该虚拟机设置可重放 GUID 命名空间。原生指针编解码使用当前 guest 装载的 `ntdll.dll` 和进程 cookie。
- `configure_certificate_store()` 管理 guest 证书存储。内嵌 PKCS#7 解析只读取 guest 文件，签名解析结果来自实际数据。`configure_authenticode_verifier()` 可配置 `osslsigncode` 对实际 PE 文件做离线验证，信任锚来自 `ROOT` 存储。
- `configure_catalogs()` 可配置虚拟证书目录成员。旧版 WinTrust 目录 API 对真实 guest 文件计算成员摘要，按本地索引查找目录路径。

```bash
uv run python cases/turing_sdk.py --items --system32 /path/to/System32 --report build/turing-items.json
```

脚本执行 DLL 注册的全部回调。用 `--system32` 可指定当前 guest 的真实系统库目录。报告包含堆入口、首个缺失 API、相关返回值和 TPM 指令状态。`returned` 表示回调按 ABI 返回，业务结果需要查看具体查询和协议返回值。

用 `--base 0x200000000` 在相同 DLL 图中验证重定位。`--occupy-with` 会额外加载一个 DLL，用于验证冲突地址及多模块场景。进程触发 fast-fail 时，报告保留 guest 的原始失败原因。

## 支持范围

- PE32+ AMD64 用户态 EXE/DLL。支持基址冲突后的 DIR64 修正、静态导入的多 DLL 装载、导出转发、静态 TLS 和 DLL 初始化。默认从目标目录、`dll_dirs` 和 `system32` 查找 DLL。
- Win32 API 覆盖进程身份、命令行、环境变量、模块查询和动态装载、COM apartment、页分配和进程堆、注册表、只读文件、INI、文件版本资源和标准输出。A 版字符串按 UTF-8 投影，W 版按 UTF-16LE 投影。页文件映射支持共享读写视图。
- 线程在一个宿主线程内按指令时间片调度，使用独立的栈、TEB、LastError 和 TLS。等待支持线程句柄、事件、互斥体和临界区条件变量。定时队列在虚拟时钟到期后运行 guest 回调。
- 静态加载遇到缺失导入会给出 DLL 和符号名。普通 DLL 可用 Python 补环境或从已配置的目录取得。真实系统库验收覆盖 `ntdll.dll!RtlCompareMemory` 和上述 Windows 堆路径。
- 当前接入的 NT 服务见 [syscall 组件 spec](spec/specs/component/kernel-syscall/spec.md)。Guest 调试支持基于 x64 PE 元数据的栈回溯。Windows x64 PE 延迟导入在首次调用时绑定。SEH 的异常交付、PEB 模块链表和完整 GUI 仍待实现。系统 COM 服务当前覆盖进程内类和本地 WMI 清单。脚本调用约定覆盖整数、指针和相应的返回，浮点和聚合 ABI 留待后续。
- 验收宿主为 Linux/WSL。Windows 和 macOS 宿主的发行构建与验证仍待完成。

[设计说明](design.md) · [结构和执行流程](visualized/index.html)

## 原生系统服务集成验收

```bash
uv run python scripts/build_fixtures.py
uv run python cases/native_integration.py --system32 /path/to/System32 -m
uv run python cases/public_dll.py --system32 /path/to/System32 --sample sqlite --download -m
```

集成 DLL 从真实 `ntdll.dll` 执行虚拟内存、系统和进程信息、文件、注册表与调度用例。SQLite 样本加载官方公开的 x64 发布物，并在内存数据库执行查询。下载选项校验发布包和 DLL 的固定摘要，保存到 `build/public-dll/`。用例也可选择 `--sample libdeflate` 检查原生 CRT 依赖并报告实际停点。

## 调试和宿主日志

`emu.debug_call(address, *args)` 在函数入口建立调试会话，`emu.debug_run(module)` 用于 EXE。用 `session.step()` 单步，`session.resume()` 恢复执行，`session.request_pause()` 请求暂停。可以用 `emu.breakpoint(address)` 和 `emu.watchpoint(address, size)` 设置停点，随后分别调用 `remove_breakpoint` 和 `remove_watchpoint` 移除。内存监视在访问指令执行后返回访问记录和当前线程快照。

```bash
uv run python cases/native_integration.py --system32 /path/to/System32 --fault -m
uv run python cases/native_integration.py --system32 /path/to/System32 --log-level debug \
  --log-file build/logs/winemu.log --log-rotation '100 MB' \
  --log-rotation '1 day' --log-retention '7 days'
```

`--fault` 以非零状态结束并交付 guest 调用栈与故障访存。默认 Agent 模式写 JSON 并输出一行报告路径，`-m` 显示终端视图。

诊断日志默认关闭。开启后默认写 stderr，或通过 `--log-file` 追加到 UTF-8 文件。`--log-retention` 也可用数字指定保留文件数。需要裁剪 Rust 的 debug 和 trace 时，运行 `uv build --wheel -C 'build-args=--features strip-native-debug-logs'`。
