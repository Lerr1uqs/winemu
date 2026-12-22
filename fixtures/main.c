#include "winapi.h"

API U64 BridgeValue(U64);
API U64 Forwarded(U64);
API U64 Score(U64, U64, U64, U64, U64, U64);
API DWORD TlsValue(DWORD);
API DWORD TlsProcessValue(void);
static volatile DWORD loop_output[2];

/* GS 读取和 Win32 API 必须观察同一份线程状态。 */
static DWORD teb_error(void) {
    DWORD value;
    __asm__("movl %%gs:0x68, %0" : "=r"(value));
    return value;
}

/* 直接的 PEB 访问与 GetModuleHandleA(NULL) 必须指向同一映像。 */
static U64 peb_image_base(void) {
    U64 peb;
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    return *(const U64 *)(peb + 0x10);
}

/* 执行足够多的 guest 指令，并用虚拟 Sleep 触发等待和唤醒。 */
static DWORD worker(void *parameter) {
    DWORD index = (DWORD)(U64)parameter;
    DWORD expected = 100 + index;
    SetLastError(expected);
    if (TlsValue(index) != 33 + index) return 250;
    for (DWORD i = 0; i < 1500; ++i) loop_output[index] += i;
    Sleep(3);
    if (teb_error() != expected || GetLastError() != expected) return 251;
    if (GetCurrentThreadId() == 4243) return 252;
    return (DWORD)Score(1, 2, 3, 4, 5, 6) + index;
}

/* 验证跨 DLL、虚拟注册表、双线程和内存的完整 Windows 调用链。 */
void entry(void) {
    if (GetCurrentProcessId() != 4242 || (U64)GetModuleHandleA(0) != peb_image_base() || peb_image_base() == 0) ExitProcess(1);
    if (BridgeValue(2) != 17 || Forwarded(3) != 10) ExitProcess(2);
    if (TlsProcessValue() != 32 || TlsValue(1) != 33) ExitProcess(20);

    HANDLE dynamic = LoadLibraryA("DYNAMIC.DLL");
    unsigned (*value)(void) = (unsigned (*)(void))GetProcAddress(dynamic, "DynamicValue");
    if (!dynamic || !value || value() != 9) ExitProcess(3);

    char env[8];
    if (GetEnvironmentVariableA("mode", env, sizeof(env)) != 4 || env[0] != 't' || env[4]) ExitProcess(4);
    if (GetCommandLineW()[0] != 'w') ExitProcess(5);

    HANDLE key;
    DWORD data = 0, kind = 0, length = 1;
    if (RegOpenKeyExA((HANDLE)0x80000001ULL, "software\\winemu", 0, 0, &key)) ExitProcess(6);
    if (RegQueryValueExA(key, "score", 0, &kind, (unsigned char *)&data, &length) != 234 || length != 4) ExitProcess(7);
    if (RegQueryValueExA(key, "SCORE", 0, &kind, (unsigned char *)&data, &length) || data != 23 || kind != 4) ExitProcess(8);
    static const WCHAR name[] = {'M', 'o', 'd', 'e', 0};
    static const WCHAR text[] = {'t', 'e', 's', 't', 0};
    if (RegSetValueExW(key, name, 0, 1, (const unsigned char *)text, sizeof(text))) ExitProcess(9);
    if (RegQueryValueExA(key, "mode", 0, &kind, (unsigned char *)env, &(DWORD){sizeof(env)}) || kind != 1 || env[3] != 't') ExitProcess(10);
    if (RegCloseKey(key)) ExitProcess(11);

    char *pages = VirtualAlloc(0, 8192, 0x2000, 4);
    if (!pages || VirtualAlloc(pages + 4096, 4096, 0x1000, 4) != pages + 4096) ExitProcess(12);
    pages[4096] = 35;
    DWORD old = 0;
    if (!VirtualProtect(pages + 4096, 4096, 2, &old) || old != 4 || pages[4096] != 35) ExitProcess(13);
    if (!VirtualFree(pages, 0, 0x8000)) ExitProcess(14);

    static const WCHAR asset_name[] = {'d', 'a', 't', 'a', '.', 'b', 'i', 'n', 0};
    HANDLE file = CreateFileW(asset_name, 0x80000000, 1, 0, 3, 0, 0);
    DWORD read = 0;
    U64 size = 0, position = 0;
    if (file == (HANDLE)-1 || !GetFileSizeEx(file, &size) || size != 5) ExitProcess(22);
    if (!SetFilePointerEx(file, -2, &position, 2) || position != 3) ExitProcess(23);
    if (!ReadFile(file, env, sizeof(env), &read, 0) || read != 2 || env[0] != 'd' || env[1] != 'e') ExitProcess(24);
    if (!CloseHandle(file)) ExitProcess(25);

    DWORD id1 = 0, id2 = 0;
    SetLastError(19);
    HANDLE a = CreateThread(0, 0, worker, (void *)0, 4, &id1);
    HANDLE b = CreateThread(0, 0, worker, (void *)1, 0, &id2);
    if (!a || !b || id1 == id2 || WaitForSingleObject(a, 0) != 258 || ResumeThread(a) != 1) ExitProcess(15);
    if (WaitForSingleObject(a, 0xffffffff) || WaitForSingleObject(b, 0xffffffff)) ExitProcess(16);
    DWORD first = 0, second = 0;
    if (!GetExitCodeThread(a, &first) || !GetExitCodeThread(b, &second) || first != 21 || second != 22) ExitProcess(17);
    if (GetLastError() != 19 || GetTickCount64() < 3 || !CloseHandle(a) || !CloseHandle(b)) ExitProcess(18);
    if (TlsValue(0) != 33) ExitProcess(21);
    DWORD written = 0;
    if (!WriteFile(GetStdHandle((DWORD)-11), "guest OK", 8, &written, 0) || written != 8) ExitProcess(26);
    ExitProcess(42);
}
