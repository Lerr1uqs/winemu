#include "winapi.h"

static unsigned attached;

/* 延迟入口返回由进程初始化写入的状态，并校验调用参数原样传入。 */
U64 LazyValue(U64 value) { return attached + value; }

/* 进程初始化计数也能发现重复装载。 */
int DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    if (reason == 1) ++attached;
    return 1;
}
