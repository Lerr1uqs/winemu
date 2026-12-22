#include "winapi.h"

API U64 RtlCompareMemory(const void *, const void *, U64);

/* 从用户提供的真正 Windows ntdll.dll 调用实际机器指令。 */
U64 entry(void) {
    static const unsigned char first[] = {2, 3, 5, 7, 11, 13, 17, 19};
    static const unsigned char second[] = {2, 3, 5, 7, 11, 13, 0, 19};
    return RtlCompareMemory(first, second, sizeof(first));
}
