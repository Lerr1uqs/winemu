# delta

## [ADDED] [mounts] FileSystem 文件和目录挂载

`FileSystem.from_yaml` 读取只读文件快照。`Emulator.mount_filesystem` 接收快照或 YAML 路径。配置的 `mounts` 列表内，每项用 `source` 指定宿主文件或目录，用 `target` 指定带盘符的 guest Windows 绝对路径。相对源路径从 YAML 所在目录解析。目录按源树挂载，包括空目录。符号链接、重复目标及无法定位源条目的属性配置会被拒绝。

每个挂载项可使用 `props` 配置以源为基准的相对路径。`.` 对应源条目自身。`attributes` 接受 `readonly`、`hidden`、`system`、`archive` 和 `normal`。目录自动带目录标志。`creation_time`、`last_access_time`、`last_write_time` 接受无符号 64 位 Windows FILETIME。省略属性时沿用文件或目录的默认属性，省略时间时回读 0。

## [ADDED] [file-query] 文件数据与属性查询

Win32 的文件属性查询、文件枚举与原生 NT 文件属性查询读取同一份元数据。文件长度由实际内容决定，NT 更改时间使用配置的最后写入时间。打开后的文件只读，各句柄拥有独立读取游标。批量挂载遇到路径冲突或容量限制时保留原文件树。

Python 读取和校验宿主配置，guest kernel 保存文件节点、目录、元数据与句柄。QM 和 Turing 支持 `--filesystem` 指定同一格式的配置。
