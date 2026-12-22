#include "winapi.h"

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) char tls_start;
__declspec(allocate(".tls$ZZZ")) char tls_end;
__declspec(thread) static DWORD tls_value = 31;
DWORD _tls_index;
static DWORD process_value;

/* 在 DllMain 之前执行，且主线程和 worker 都从独立的 31 开始。 */
static void tls_callback(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    tls_value += reason;
}

static void (*const callbacks[])(HANDLE, DWORD, void *) = {tls_callback, 0};

struct ImageTlsDirectory {
    const void *start_address;
    const void *end_address;
    DWORD *index;
    const void *callbacks;
    DWORD size_of_zero_fill;
    DWORD characteristics;
};

/* 生成 PE TLS 目录，避免为了测试依赖 Windows CRT。 */
const struct ImageTlsDirectory _tls_used = {
    &tls_start, &tls_end, &_tls_index, callbacks, 0, 0,
};

/* 从 guest 直接访问 GS 指向的 TLS 指针向量。 */
__declspec(dllexport) DWORD TlsValue(DWORD delta) {
    tls_value += delta;
    return tls_value;
}

/* 验证进程初始化时 TLS 回调先于 DllMain。 */
__declspec(dllexport) DWORD TlsProcessValue(void) { return process_value; }

/* 记录 DLL_PROCESS_ATTACH 到达时的线程初始值。 */
int DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reserved;
    if (reason == 1) process_value = tls_value;
    return 1;
}
