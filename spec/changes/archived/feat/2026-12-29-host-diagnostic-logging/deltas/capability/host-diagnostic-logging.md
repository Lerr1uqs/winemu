# delta

## [ADDED] [host-log-output] 宿主诊断日志

运行命令支持 `--log-level off|debug|info|warning|error|fatal`，默认关闭。Python 和 Rust 记录共用时间、级别、来源模块和消息格式，启用后默认输出到 stderr，指定 `--log-file` 时追加到 UTF-8 文件。启用时在执行 guest 前检查路径及报告冲突。日志输出独立于报告和 guest 执行事件。

## [ADDED] [rotation] 文件轮转与保留

日志文件支持重复指定按大小或时间的轮转条件，任一条件触发即轮转。支持按文件年龄或数量清理历史记录。未配置轮转时追加，未配置保留时保留历史。原生扩展的 `strip-native-debug-logs` feature 裁剪 Rust 的 debug 和 trace，Python 的运行时阈值仍可独立控制。
