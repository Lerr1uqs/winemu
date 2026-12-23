#include "winapi.h"

API int InitOnceBeginInitialize(void *, DWORD, int *, void **);
API int InitOnceComplete(void *, DWORD, void *);

static void *once;
static volatile int worker_state;

/* [TEST] 初始化失败后，阻塞的 guest 线程接手并发布完成值。 */
static DWORD worker(void *unused) {
    (void)unused;
    int pending = 0;
    worker_state = 1;
    if (!InitOnceBeginInitialize(&once, 0, &pending, 0) || !pending)
        return 10;
    if (!InitOnceComplete(&once, 0, (void *)0x1234))
        return 11;
    worker_state = 2;
    return 0;
}

/* [TEST] 主线程持有一次性初始化对象，验证竞争线程停在 API 等待。 */
DWORD entry(void) {
    int pending = 0;
    if (!InitOnceBeginInitialize(&once, 0, &pending, 0) || !pending)
        return 1;
    HANDLE thread = CreateThread(0, 0, worker, 0, 0, 0);
    if (!thread)
        return 2;
    Sleep(2);
    if (worker_state != 1)
        return 3;
    if (!InitOnceComplete(&once, 4, 0))
        return 4;
    DWORD code = 0;
    if (WaitForSingleObject(thread, 0xffffffff) != 0 ||
        !GetExitCodeThread(thread, &code) || code || worker_state != 2)
        return 5;
    if (!CloseHandle(thread))
        return 6;
    void *context = 0;
    if (!InitOnceBeginInitialize(&once, 1, &pending, &context) || pending || context != (void *)0x1234)
        return 7;
    return 0;
}
