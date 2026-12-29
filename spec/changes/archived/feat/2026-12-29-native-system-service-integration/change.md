# 原生系统服务集成 DLL

现有七个系统服务以 Windows 堆引导为主。使用本项目可重建的 x64 DLL 覆盖跨组件调用，再用独立发布的 x64 DLL 观察更真实的装载和执行缺口。

从真实 ntdll 导出绑定服务号。优先扩展计时、线程让出、进程基本信息、注册表读写和只读文件路径，沿用 kernel 内的 guest 状态和 runtime 的调度器。用本地构建的 DLL 验证返回码、输出缓冲区和 Win32 状态共享。另用官方可公开下载的 x64 DLL 单独验证，记录确切版本、通过的操作与第一个剩余缺口。

## 公开 DLL 运行证据

- SQLite 3.55.0 的官方 x64 DLL 完成 DllMain 与进程初始化，版本导出返回 `3055000`，内存数据库 `SELECT 6 * 7` 返回 42。启动阶段使用真实 FLS 状态、按需 DLL 装载、guest 环境块和文件卷设备类型查询。默认报告位于 `build/reports/public-dll-sqlite.json`。 [SQLite 下载](https://sqlite.org/download.html)
- libdeflate 1.26 的官方 x64 DLL 在提供本地原生 UCRT 时进入其依赖的初始化。首个未覆盖的服务是 `NtQueryLicenseValue`，调用链来自真实 `VerifyVersionInfoW`。报告位于 `build/reports/public-dll-libdeflate.json`。 [libdeflate v1.26 发布页](https://github.com/ebiggers/libdeflate/releases/tag/v1.26)
