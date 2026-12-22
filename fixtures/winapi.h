#ifndef WINEMU_FIXTURE_WINAPI_H
#define WINEMU_FIXTURE_WINAPI_H

typedef unsigned long DWORD;
typedef unsigned long long U64;
typedef unsigned short WCHAR;
typedef void *HANDLE;
#define API __declspec(dllimport)

API DWORD GetCurrentProcessId(void);
API DWORD GetCurrentThreadId(void);
API DWORD GetLastError(void);
API void SetLastError(DWORD);
API U64 GetTickCount64(void);
API void Sleep(DWORD);
API void ExitProcess(DWORD);
API HANDLE CreateThread(void *, U64, DWORD (*)(void *), void *, DWORD, DWORD *);
API DWORD ResumeThread(HANDLE);
API DWORD WaitForSingleObject(HANDLE, DWORD);
API int GetExitCodeThread(HANDLE, DWORD *);
API int CloseHandle(HANDLE);
API HANDLE GetModuleHandleA(const char *);
API HANDLE LoadLibraryA(const char *);
API void *GetProcAddress(HANDLE, const char *);
API DWORD GetEnvironmentVariableA(const char *, char *, DWORD);
API const WCHAR *GetCommandLineW(void);
API void *VirtualAlloc(void *, U64, DWORD, DWORD);
API int VirtualFree(void *, U64, DWORD);
API int VirtualProtect(void *, U64, DWORD, DWORD *);
API HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, void *);
API int ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
API int GetFileSizeEx(HANDLE, U64 *);
API int SetFilePointerEx(HANDLE, long long, U64 *, DWORD);
API HANDLE GetStdHandle(DWORD);
API int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
API DWORD RegOpenKeyExA(HANDLE, const char *, DWORD, DWORD, HANDLE *);
API DWORD RegCreateKeyExA(HANDLE, const char *, DWORD, char *, DWORD, DWORD, void *, HANDLE *, DWORD *);
API DWORD RegQueryValueExA(HANDLE, const char *, DWORD *, DWORD *, unsigned char *, DWORD *);
API DWORD RegSetValueExW(HANDLE, const WCHAR *, DWORD, DWORD, const unsigned char *, DWORD);
API DWORD RegCloseKey(HANDLE);

#endif
