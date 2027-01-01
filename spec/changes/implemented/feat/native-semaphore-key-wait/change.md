# 补齐原生系统库的对象与查询服务

## 需求

Turing 和 QM 的原版 System32 路径需要信号量、注册表通知、进程令牌、CNG 配置事件和进程自省。将这些依赖实现为当前 guest 的内核服务，让实际系统 DLL 完成初始化并产生可核对的调用记录。

## 实现

- 让无名信号量和单对象等待使用 guest 调度器。计数消耗、超时和关闭与 Win32 对象操作共用状态。
- 从 guest 键句柄返回原生注册表名称。原生事件通知与 Win32 读写共享注册表状态。
- 统一当前 guest 主令牌的打开权限与查询布局。支持当前进程和有效线程伪句柄。
- 支持 KSecDD 的 CNG 配置通知和当前没有 WNF 发布状态的查询路径。
- 为真实 ntdll 准备动态 TLS 位图和锁。真实系统 DLL 的路径按实际装载来源投影到 guest 的 System32。
- 补齐原生进程内存读取、全局 atom 和原生命名 section 查找。

## 验收

从同一份真实 System32 的 ntdll 验证 NT 服务与 Win32 入口的持有状态、返回状态和数据结构。分别保留 Turing 与 QM 原版路径的执行报告。

## 实测

原版路径均推进到 User32 初始化。该 DLL 打开 `\Windows\SharedSection` 时收到 `STATUS_OBJECT_NAME_NOT_FOUND`。两个样本的业务入口仍待桌面会话支持，缺口已录入 `native-desktop-session`。原版报告位于 `build/reports/turing-items-raw-service-coverage.json` 与 `build/reports/self-testcase-qm-raw-service-coverage.json`。
