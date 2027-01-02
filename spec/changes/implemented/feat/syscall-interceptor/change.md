# 原生系统调用拦截

让脚本在 guest 执行 x64 SYSCALL 时选择返回测试结果或交回 WinEmu 内置服务。接口沿用 Rundroid 的声明、实例注册与布尔回调模式，服务名绑定到该 guest 的 System32，未知服务可以按号声明。
