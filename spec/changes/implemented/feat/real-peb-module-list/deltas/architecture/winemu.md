# delta

## [MODIFIED] [peb-loader-state] 用户态加载器启动状态

初始化 guest 进程时，runtime 分配 x64 `PEB_LDR_DATA` 并写入 `PEB.Ldr`。初始化标志和关闭状态供真实 ntdll 查询。装载 PE 后，模块账本发布具有稳定 guest 地址的 `LDR_DATA_TABLE_ENTRY`，包含基址、入口、映像大小及 UTF-16 模块路径。加载顺序链的首项为进程主映像，内存顺序按基址排列，初始化顺序沿用依赖图。后续装载使用同一组记录。

从原生和 Win32 入口查询已加载模块及导出时，共用实际 PE 映像表并解析转发依赖。PEB 发布由原版 ntdll 初始化的加载器临界区。
