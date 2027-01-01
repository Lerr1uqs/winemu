# 实施任务

## 1. 内核工厂对象

- [x] 1.1 接入 `NtCreateWorkerFactory`、基础查询和线程数量设置，复用完成端口及线程调度。

## 2. 验收

- [x] 2.1 验证实际 guest worker 执行、被回收及工厂句柄生命周期。
- [x] 2.2 重跑 Turing 和 QM 的原版 System32 路径。
