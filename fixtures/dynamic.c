#include "winapi.h"

static unsigned state;

/* 通过 LoadLibraryA 和 GetProcAddress 动态取得的真实导出。 */
__declspec(dllexport) unsigned DynamicValue(void) { return state; }

/* 动态装载必须在返回 HMODULE 之前完成初始化。 */
int DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    if (reason == 1) state = 9;
    return 1;
}
