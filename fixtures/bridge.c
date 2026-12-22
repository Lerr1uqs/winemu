#include "winapi.h"

API U64 LeafValue(U64 value);
static U64 seed;
static U64 *volatile relocated_seed = &seed;

/* Bridge 按序号导入 LEAF，自己的全局指针也需要在基址冲突时修正。 */
U64 BridgeValue(U64 value) { return *relocated_seed + LeafValue(value); }

/* 如果 DLL 初始化拓扑顺序有误，EXE 的最终结果会改变。 */
int DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    if (reason == 1) seed = LeafValue(0) + 1;
    return 1;
}

/* 供脚本 hook 通过重入的真实 guest 函数申请内存。 */
void *WinFixtureMalloc(U64 size) {
    return VirtualAlloc(0, size, 0x3000, 4);
}
