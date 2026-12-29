# delta

## [ADDED] [lazy-binding] PE32+ 延迟导入

Windows x64 映像的 RVA 延迟导入在实际调用时绑定。装载器保留链接器生成的跳板，基址重定位同样作用于延迟 IAT。尚未调用的延迟依赖不进入启动依赖图。

目标入口按名称或序号解析，支持现有 API-set 和导出转发机制。目标 DLL 在首次调用前执行进程初始化，成功绑定后的 IAT 直接指向已解析入口。

## [ADDED] [resolution-errors] 延迟解析失败

系统解析入口遇到缺失的 DLL 或符号时报告导入方和目标入口。链接器自带 helper 仍可处理其 `LoadLibrary` 或 `GetProcAddress` 失败。系统失败回调和实 DLL 卸载属于独立能力。
