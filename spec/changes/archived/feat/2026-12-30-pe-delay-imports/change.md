# 支持 Windows x64 PE 延迟导入

## 需求

装载带延迟导入目录的 x64 EXE 或 DLL。保持链接器生成的首次调用跳板，在 guest 实际调用时装载和初始化目标 DLL，再绑定目标函数。缺失的延迟依赖可以在其入口未被调用时留在磁盘之外。

## 实现边界

- 在 PE 解析时校验 RVA 格式的延迟导入描述符、名称表、模块句柄槽和延迟 IAT 槽。普通导入依赖图保持在初次装载时解析，延迟 IAT 保留映像内容和基址重定位。
- 链接器自带的 helper 可以调用 guest 的 `LoadLibrary` 和 `GetProcAddress`。系统映像使用的 `ResolveDelayLoadedAPI` 使用同一模块装载器、API-set、符号转发和初始化机制，成功后写回模块句柄和函数地址。
- 延迟目标解析失败时保留未绑定槽位。系统解析入口报告导入方、目标 DLL 和函数。Windows 系统失败回调及延迟 DLL 卸载单独跟踪。

## 验收

用 LLD 生成真实延迟导入，覆盖初次装载、具名和序号调用、目标 DLL 初始化、重复调用、映像重定位和首次调用缺失目标。以本机完整 System32 重跑 QM 的严格装载对照和配置运行，记录原生依赖链的首个失败位置。

## 实测结果

- 两个 LLD 编译样本分别通过 `ResolveDelayLoadedAPI` 和 `LoadLibraryA` 加 `GetProcAddress` 完成延迟绑定。首次调用先执行目标模块的 `DllMain`，再进入目标，重复调用复用 IAT。缺失 DLL 或导出时，未触发的独立导出仍可执行。Rust 工作区测试和 73 项 Python 测试通过。
- QM 在普通堆、预制 System32 原生堆及完整 System32 原生堆下各通过 10 个导出，后台观察窗口为 86,411,000 毫秒 guest 时间。报告在 `build/reports/self-testcase-qm-delay-imports*.json`。
- 严格装载对照使用完整 System32，映射了 QM、原生 `advapi32.dll` 及静态依赖，共 22 个映像。后续初始化运行到 `ntdll!RtlInitializeCriticalSectionAndSpinCount`，在读取共享数据页 `0x7ffe0382` 时停下。系统预制资产仍沿用现有四文件清单。
