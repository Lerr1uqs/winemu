# 单 DLL 会话入口

`Emulator.start_session()` 准备当前 guest 会话的主映像。`Emulator.dlopen()` 为单 DLL 分析按需调用同一入口，然后沿用普通 PE 加载器解析目录、映射依赖并排队 TLS 和进程附加。默认主映像由 WinEmu 按 PE32+ 结构生成。原版 System32 样本使用此入口，显式宿主选项可用于对照。
