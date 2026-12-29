# delta

## [ADDED] [windows-x64-dll] 原生系统服务集成 DLL

由仓库源码构建 Windows x64 DLL。宿主通过 Python SDK 启用真实系统库并执行 DLL 导出，记录每个子项的返回、实际 Nt 服务名和状态。覆盖虚拟内存、进程和系统信息、计时、线程让出、文件及注册表，验证成功和代表性的错误路径。CLI 默认生成 JSON 文件，`--human/-m` 显示同一份结果。参考 @[component:kernel-syscall:expanded-services]。

## [ADDED] [independent-dll] 公开 DLL 验证

选择官方发布的 x64 DLL，以公开接口和固定输入验证 PE 装载及调用。记录资产来源与版本、执行结果和未支持依赖。日常 fixture 验收可离线执行。
