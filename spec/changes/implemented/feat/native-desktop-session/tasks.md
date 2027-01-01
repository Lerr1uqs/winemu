# tasks

## 1. Implementation

- [x] 1.1 建立 guest 会话共享段和 CSR 端口对象，验证原生端口连接与共享视图生命周期。
- [x] 1.2 实现 BaseSrv 和 UserSrv 所需的 CSR 连接消息及实际会话共享数据，验证原版 User32 初始化。
- [x] 1.3 将原版 win32u 的桌面、显示和线程相关服务接入同一 guest 会话状态。
- [x] 1.4 跑通原版路径 Turing 的 item 枚举及 QM 的所有导出，核对报告中的业务查询。
