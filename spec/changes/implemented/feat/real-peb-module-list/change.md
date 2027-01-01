# PEB 加载器映像链表

原版 RPCRT4 会从 `PEB.Ldr.InLoadOrderModuleList` 的首项读取进程映像名。WinEmu 的三个链表过去只有空表头。由已装载的 PE 映像发布稳定的 guest 条目、模块地址和路径，动态装载时更新链接。已装载模块和导出的原生查询走公共映像表。
