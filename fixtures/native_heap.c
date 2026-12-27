#include "winapi.h"

API void *GetProcessHeap(void);
API void *HeapAlloc(void *, DWORD, U64);
API int HeapFree(void *, DWORD, void *);

/* 同时验收小块和大块，后者需要从虚拟内存服务取得页。 */
U64 entry(void) {
    void *heap = GetProcessHeap();
    if (heap == 0) return 1;
    volatile unsigned char *small = HeapAlloc(heap, 0, 32);
    if (small == 0) return 2;
    volatile unsigned char *large = HeapAlloc(heap, 0, 0x90000);
    if (large == 0) return 3;
    small[0] = 0x31;
    large[0] = 0x4f;
    large[0x8ffff] = 0x72;
    if (small[0] != 0x31 || large[0] != 0x4f || large[0x8ffff] != 0x72) return 4;
    if (!HeapFree(heap, 0, (void *)large) || !HeapFree(heap, 0, (void *)small)) return 5;
    return 0;
}
