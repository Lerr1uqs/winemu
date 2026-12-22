#include "winapi.h"

static unsigned seed;
static unsigned *volatile relocated_seed = &seed;

/* 使用确实需要 DIR64 修正的全局指针。 */
U64 LeafValue(U64 value) { return *relocated_seed + value; }

/* 依赖方读取状态前，LEAF 必须先收到进程初始化通知。 */
int DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    if (reason == 1) seed = 7;
    return 1;
}
