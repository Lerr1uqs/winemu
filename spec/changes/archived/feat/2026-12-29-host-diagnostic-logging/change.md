# WinEmu 宿主诊断日志

## 背景

现有执行报告记录用户提供的程序在 guest 中发生的 API 调用、syscall 等事件，也可以包含指令 trace。Agent 模式将报告写入 `build/reports/`，在 `stdout` 输出一行报告路径。`--human/-m` 用终端视图显示同一份执行结果。调试 WinEmu 自身时，还需要知道 Python 用例编排、Rust 模块装载和宿主侧运行控制为何走到某条分支。 [项目约定](../../../../../AGENTS.md) · [执行事件与报告](../../../../specs/architecture/winemu/spec.md#observability-执行事件指令追踪与报告)

## 首期需求

- 增加 WinEmu 宿主诊断日志。接入的 Python 和 Rust 模块共用一次运行的级别和输出配置，首期覆盖代表性的装载和执行入口。每条日志包含时间、级别、来源模块和消息。
- CLI 建议使用 `--log-level off|debug|info|warning|error|fatal`，默认 `off`。选择某级别时，输出该级别及更严重的记录。诊断日志关闭时，现有错误信息和退出码依旧按各入口的错误处理规则交付。
- 启用日志后默认写 `stderr`。同时指定 `--log-file PATH` 时，改为向指定文件追加 UTF-8 文本。选择 `off` 时无需打开日志文件。启用日志时，日志路径与报告路径冲突或日志文件无法打开，应在运行 guest 前指出对应参数和路径，并以非零退出码结束。
- `--report` 和 `--human/-m` 继续控制执行报告及其展示。Agent 模式成功时，`stdout` 仍只输出一行报告路径。Guest 的标准输出、返回值、执行事件和指令 trace 继续由现有采集与报告机制处理。

## 文件轮转和保留

| 建议参数 | 配置行为 |
| --- | --- |
| `--log-rotation RULE` | 可重复指定。`'100 MB'` 按单文件大小轮转，`'1 day'` 按时间间隔轮转。两项同时配置时，任一条件触发即可。 |
| `--log-retention RULE` | 指定 `'7 days'` 按文件年龄清理，或指定 `5` 按文件数量保留。一次选择一种规则。 |

两个参数用于文件输出。未配置轮转时持续追加，未配置保留规则时保留历史文件。Loguru 在写入日志时检查轮转条件，在轮转时执行清理。只启用保留规则时，清理在关闭日志输出时执行。建议将启用自动清理的日志放在独立目录，例如 `build/logs/winemu.log`，因为库会按日志文件名匹配历史文件。 [Loguru 文件输出](https://loguru.readthedocs.io/en/stable/api/logger.html#the-file-sinks)

## 开源库和 WinEmu 封装

- Python 命令入口使用 Loguru `0.8.0` 或兼容版本提供 `stderr`、追加写入、轮转和保留。WinEmu 封装命令行参数和默认值，在入口校验路径和配置组合，并将规则交给库。Loguru 从 `0.8.0` 起原生支持组合多个轮转条件。 [Loguru 发布说明](https://loguru.readthedocs.io/en/stable/project/changelog.html#id1)
- Rust 用 `log` 生成诊断记录，经与现有 PyO3 `0.24` 兼容的 `pyo3-log 0.12.4` 转发到 Python 标准 `logging`。Python 入口为 WinEmu 的 logger 接上 Loguru，保留记录的来源模块，由同一个输出后端写文件。 [pyo3-log 版本依赖](https://docs.rs/crate/pyo3-log/0.12.4) · [Loguru 标准日志接入](https://loguru.readthedocs.io/en/stable/overview.html#entirely-compatible-with-standard-logging)

## 级别语义

| 级别 | 用途 |
| --- | --- |
| `debug` | 装载决策、分派分支等排查细节。 |
| `info` | 初始化完成、映像装载等运行阶段。 |
| `warning` | 可继续执行的异常情况，例如走了兼容回退。 |
| `error` | 操作失败，错误通过调用方已有的错误处理路径交付。 |
| `fatal` | 宿主故障使本次运行无法继续。终止执行由原有错误传播决定。 |

CLI 的 `fatal` 映射到库的 `CRITICAL`。Rust 的 `log` 最高级别为 `Error`，需要标记 `fatal` 时，由 Python 运行入口在判定本次执行必须结束时记录。 [Rust 日志级别](https://docs.rs/log/latest/log/enum.Level.html) · [Loguru 日志级别](https://loguru.readthedocs.io/en/stable/api/logger.html#the-severity-levels)

## 编译期开关

普通构建默认保留所有级别，便于现场开启 `debug`。Rust 的高频路径在构造调试消息前使用 `log` 的级别过滤，指令级数据继续使用现有 trace。

提议由 WinEmu 的原生扩展构建入口提供可选 Cargo feature `strip-native-debug-logs`，封装 `log/max_level_info`，编译时裁掉 Rust 的 `debug` 和 `trace` 调用。该设置作用于产物中共享 `log` 的 Rust 依赖。裁剪后的构建仍可在运行时调整剩余级别，恢复 Rust `debug` 需要换用普通构建。Python 日志继续使用运行时阈值。 [Rust 编译期过滤](https://docs.rs/log/latest/log/#compile-time-filters)

## 验收

- 使用同一 PE fixture 分别运行默认关闭、`debug` 和 `warning` 配置。确认关闭时没有诊断日志，`debug` 可看到 Python 和 Rust 的诊断记录，`warning` 只允许 `warning` 及更高级别。用含各级别的固定输入核对所有阈值。
- 分别验证 `stderr` 和文件输出，确认落盘时能读到预期级别与来源，且文件和 `stderr` 各自按所选目标输出。验证关闭时指定路径也无需创建文件，并覆盖路径冲突和无法打开文件的错误。
- 用小文件和短时间间隔分别验证按大小与按时间轮转，以及组合配置时任一条件可触发。用临时日志目录分别验证按文件年龄、按文件数量清理和默认保留历史文件。
- 对比普通构建和启用 `strip-native-debug-logs` 的构建。使用同一个 `--log-level debug`，确认裁剪构建保留 Python `debug` 和 Rust `info`，普通构建还能输出 Rust `debug`。
- 核对每次成功运行的 Agent 模式只在 `stdout` 打印报告路径，报告中的执行事件和 guest 返回值一致。再使用 `--human/-m` 验证终端报告视图，并验证关闭日志时，既有失败入口仍提供错误信息和非零退出码。

## 实现入口

共享 Click 装饰器负责解析选项、验证报告路径及配置单次命令的输出。Rust 装载、syscall 和执行错误使用 `log`，由 PyO3 接入同一个 Loguru sink。集成用例和现有 PE 运行入口采用同一配置。Rust 扩展发布可选的 `strip-native-debug-logs` feature。
