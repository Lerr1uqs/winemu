# delta

## [ADDED] [peb-loader-state] 用户态加载器启动状态

初始化 guest 进程时，runtime 分配并填写 x64 `PEB_LDR_DATA`，随后将结构地址写入 `PEB.Ldr`。结构提供已初始化标志、三个空的循环双向链表头，以及 `ShutdownInProgress = FALSE`。真实 `ntdll` 可通过 `TEB → PEB → Ldr` 查询进程关闭状态。

PE 映像仍由 runtime 的模块索引跟踪。该结构目前提供启动与运行期间的加载器状态，真实映像列表和原生加载器的模块索引未投影到这三个表头。
