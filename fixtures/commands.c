#include "winapi.h"

typedef struct {
    DWORD size;
    void *descriptor;
    int inherit;
} SecurityAttributes;

typedef struct {
    DWORD size;
    unsigned char reserved[56];
    DWORD flags;
    unsigned char reserved2[16];
    HANDLE input;
    HANDLE output;
    HANDLE error;
} StartupInfo;

typedef struct {
    HANDLE process;
    HANDLE thread;
    DWORD pid;
    DWORD tid;
} ProcessInformation;

API int CreatePipe(HANDLE *, HANDLE *, SecurityAttributes *, DWORD);
API int SetHandleInformation(HANDLE, DWORD, DWORD);
API int CreateProcessW(const WCHAR *, WCHAR *, void *, void *, int, DWORD,
                       void *, const WCHAR *, StartupInfo *, ProcessInformation *);
API int CreateProcessA(const char *, char *, void *, void *, int, DWORD,
                       void *, const char *, StartupInfo *, ProcessInformation *);
API int GetExitCodeProcess(HANDLE, DWORD *);
API unsigned WinExec(const char *, unsigned);

/* 验证重定向、等待和进程退出码均通过正常 Win32 入口。 */
DWORD entry(void) {
    SecurityAttributes attributes = {sizeof(attributes), 0, 1};
    HANDLE read = 0, write = 0;
    if (!CreatePipe(&read, &write, &attributes, 0)) return 1;
    if (!SetHandleInformation(read, 1, 0)) return 2;
    DWORD transferred = 0;
    if (!WriteFile(write, "p", 1, &transferred, 0) || transferred != 1) return 11;
    StartupInfo startup = {0};
    startup.size = sizeof(startup);
    startup.flags = 0x100;
    startup.output = write;
    startup.error = write;
    ProcessInformation child = {0};
    static WCHAR line[] = L"fixture-tool --check";
    if (!CreateProcessW(L"fixture-tool.exe", line, 0, 0, 1, 0x08000000,
                        0, L"C:\\fixture", &startup, &child)) return 3;
    if (!CloseHandle(write)) return 4;
    if (WaitForSingleObject(child.process, 0xffffffff) ||
        WaitForSingleObject(child.thread, 0xffffffff)) return 5;
    DWORD process_code = 0, thread_code = 0;
    if (!GetExitCodeProcess(child.process, &process_code) ||
        !GetExitCodeThread(child.thread, &thread_code) ||
        process_code != 23 || thread_code != 23) return 6;
    char output[5];
    if (!ReadFile(read, output, sizeof(output), &transferred, 0) ||
        transferred != 5 || output[0] != 'p' || output[1] != 'o' || output[2] != 'k' ||
        output[3] != 'e' || output[4] != 'r') return 7;
    if (ReadFile(read, output, sizeof(output), &transferred, 0) ||
        transferred != 0 || GetLastError() != 109) return 8;
    if (!CloseHandle(read) || !CloseHandle(child.process) || !CloseHandle(child.thread)) return 9;

    /* A 版走相同的拦截机制，验证启动失败的 LastError 能回传。 */
    startup.flags = 0;
    static char unavailable[] = "missing-tool";
    if (CreateProcessA(0, unavailable, 0, 0, 0, 0, 0, 0, &startup, &child) ||
        GetLastError() != 2) return 10;
    if (WinExec("fixture-legacy", 0) <= 31) return 12;
    return 42;
}
