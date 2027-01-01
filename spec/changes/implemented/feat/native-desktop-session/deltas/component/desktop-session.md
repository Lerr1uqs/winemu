# delta

## [ADDED] [csr-session-bootstrap] CSRSS 会话连接

桌面会话提供客户端要打开的 Windows 共享段和 CSR 端口。端口连接建立受管理的共享视图，并提供 guest 地址空间内的静态服务数据。基础服务连接提供系统路径等启动数据。用户服务连接回复引用同一会话的共享句柄表和消息过滤表。

## [ADDED] [native-win32k] 原版 win32u 服务

按 guest 实际选定的 win32u 资产读取服务号。桌面、GUI 线程、注册消息和 GDI 库存对象使用同一个虚拟会话。原版 User32 查询所返回的句柄和地址具有对应对象，生命周期沿用 guest 句柄和映射规则。默认会话没有 WDDM 驱动，DisplayConfig 查询返回不支持，适配器枚举返回空列表。

## [ADDED] [desktop-verification] 验收

使用内置会话主映像加载原版 User32，验证进程附加、共享数据和线程桌面查询。原版 System32 的 Turing item 枚举和 QM 全部导出需返回，报告保留执行信息及业务查询覆盖。
