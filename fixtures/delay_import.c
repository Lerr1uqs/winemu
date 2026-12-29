#include "winapi.h"

__declspec(dllimport) U64 LazyValue(U64 value);
__declspec(dllimport) unsigned LazyForward(void);
__declspec(dllimport) U64 LeafValue(U64 value);

/* LLD 延迟跳板传入描述符地址和对应的 IAT 槽。 */
#ifdef WINEMU_GUEST_DELAY_HELPER
typedef struct {
    unsigned attributes, dll_name, module_handle, iat, names;
    unsigned bound_iat, unload_iat, timestamp;
} DelayDescriptor;
#else
typedef struct DelayDescriptor DelayDescriptor;
__declspec(dllimport) void *ResolveDelayLoadedAPI(
    const void *base, const DelayDescriptor *descriptor, void *dll_hook,
    void *system_hook, void **slot, DWORD flags
);
#endif
extern char __ImageBase;

/* 两种构建分别使用链接器自带 helper 的常规 Win32 接口和系统解析入口。 */
void *__delayLoadHelper2(const DelayDescriptor *descriptor, void **slot) {
#ifdef WINEMU_GUEST_DELAY_HELPER
    const char *base = &__ImageBase;
    HANDLE *handle = (HANDLE *)(base + descriptor->module_handle);
    if (!*handle) *handle = LoadLibraryA(base + descriptor->dll_name);
    if (!*handle) return 0;
    const U64 *names = (const U64 *)(base + descriptor->names);
    U64 name = names[slot - (void **)(base + descriptor->iat)];
    const char *query = name >> 63 ? (const char *)(name & 0xffff) : base + name + 2;
    void *address = GetProcAddress(*handle, query);
    if (address) *slot = address;
    return address;
#else
    return ResolveDelayLoadedAPI(&__ImageBase, descriptor, 0, 0, slot, 0);
#endif
}

/* 此导出无需装载延迟目标，供无目标 DLL 时验收。 */
__declspec(dllexport) unsigned Ready(void) { return 7; }

/* 分别走具名导入、转发导出及序号导入。 */
__declspec(dllexport) U64 CallLazy(U64 value) { return LazyValue(value); }
__declspec(dllexport) unsigned CallForward(void) { return LazyForward(); }
__declspec(dllexport) U64 CallOrdinal(U64 value) { return LeafValue(value); }
