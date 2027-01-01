# delta

## [ADDED] [dll-session] 单 DLL 会话与默认主映像

`Emulator.start_session()` 在当前 guest 发布会话状态及主映像。已有 EXE 时复用其进程身份。缺少主映像时，WinEmu 在内存中生成 x64 PE 并通过公共加载器发布 `PEB.ImageBaseAddress`。同一会话只有一个主映像。

`Emulator.dlopen(path)` 验证目标是 x64 DLL，准备会话，再使用普通 PE 加载和初始化路径。重复打开同一个 DLL 文件复用映像和初始化状态。可延迟执行初始化或为目标映像指定基址。原版 Turing 和 QM 默认直接使用此入口，用户可以选择另外提供宿主 EXE。
