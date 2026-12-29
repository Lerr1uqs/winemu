/* 通过真实 ntdll 覆盖跨组件 syscall，同时提供可验证的调试入口。 */
typedef unsigned int U32;
typedef unsigned long long U64;
typedef unsigned short U16;
typedef unsigned char U8;
typedef struct { U16 len, capacity; const U16 *buffer; } Text;
typedef struct { U32 len; U64 root; Text *name; U32 flags; void *sd, *sqos; } Object;
typedef struct { U64 status, info; } IoStatus;
typedef struct { U64 allocation, size; U32 links; U8 deleting, directory; } FileStandard;
typedef struct { U32 title, type, size, word; } PartialValue;
typedef struct { U64 exit, peb, affinity, priority, pid, parent; } BasicProcess;
typedef struct {
    void *base, *allocation;
    U32 initial;
    U64 size;
    U32 state, protection, type;
} BasicMemory;
typedef struct { U64 times[4]; U32 attributes; } BasicFile;
typedef struct { U64 times[4], allocation, size; U32 attributes; } FullFile;

#define IMPORT __declspec(dllimport)
#define EXPORT __declspec(dllexport)
#define NOINLINE __declspec(noinline)
#define CURRENT_PROCESS (~0ULL)
#define INVALID_HANDLE 0xc0000008u
#define BUFFER_TOO_SMALL 0xc0000023u
#define OBJECT_NAME_NOT_FOUND 0xc0000034u
#define END_OF_FILE 0xc0000011u
#define NO_YIELD_PERFORMED 0x40000024u
#define PAGE_READONLY 2
#define PAGE_READWRITE 4
#define MEM_COMMIT 0x1000
#define MEM_RESERVE 0x2000
#define MEM_DECOMMIT 0x4000
#define MEM_RELEASE 0x8000
#define GENERIC_READ 0x80000000u
#define SYNCHRONIZE 0x00100000
#define FILE_OPEN 1
#define SYNCHRONOUS_NONALERT 0x20

IMPORT U32 NtAllocateVirtualMemory(U64, void **, U64, U64 *, U32, U32);
IMPORT U32 NtAllocateVirtualMemoryEx(U64, void **, U64 *, U32, U32, void *, U32);
IMPORT U32 NtProtectVirtualMemory(U64, void **, U64 *, U32, U32 *);
IMPORT U32 NtQueryVirtualMemory(U64, void *, U32, void *, U64, U64 *);
IMPORT U32 NtFlushInstructionCache(U64, const void *, U64);
IMPORT U32 NtFreeVirtualMemory(U64, void **, U64 *, U32);
IMPORT U32 NtQuerySystemInformation(U32, void *, U32, U32 *);
IMPORT U32 NtQueryInformationProcess(U64, U32, void *, U32, U32 *);
IMPORT U32 NtOpenKey(U64 *, U32, Object *);
IMPORT U32 NtQueryValueKey(U64, Text *, U32, void *, U32, U32 *);
IMPORT U32 NtSetValueKey(U64, Text *, U32, U32, const void *, U32);
IMPORT U32 NtOpenFile(U64 *, U32, Object *, IoStatus *, U32, U32);
IMPORT U32 NtCreateFile(U64 *, U32, Object *, IoStatus *, U64 *, U32, U32, U32, U32, void *, U32);
IMPORT U32 NtReadFile(U64, U64, void *, void *, IoStatus *, void *, U32, U64 *, U32 *);
IMPORT U32 NtQueryInformationFile(U64, IoStatus *, void *, U32, U32);
IMPORT U32 NtQueryVolumeInformationFile(U64, IoStatus *, void *, U32, U32);
IMPORT U32 NtQueryAttributesFile(Object *, BasicFile *);
IMPORT U32 NtQueryFullAttributesFile(Object *, FullFile *);
IMPORT U32 NtClose(U64);
IMPORT U32 NtQueryPerformanceCounter(U64 *, U64 *);
IMPORT U32 NtQuerySystemTime(U64 *);
IMPORT U32 NtDelayExecution(U8, const long long *);
IMPORT U32 NtYieldExecution(void);
IMPORT U64 CreateThread(void *, U64, U32 (*)(void *), void *, U32, U32 *);
IMPORT U32 WaitForSingleObject(U64, U32);

/* 验证预留/提交、保护、反提交以及两种分配入口。 */
EXPORT U32 TestMemory(void) {
    void *page = 0;
    U64 length = 4096;
    U32 old = 0;
    U64 returned = 0;
    BasicMemory region;
    if (NtAllocateVirtualMemory(CURRENT_PROCESS, &page, 0, &length,
                                MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) || !page) return 1;
    *(volatile U32 *)page = 0x1234;
    if (NtProtectVirtualMemory(CURRENT_PROCESS, &page, &length, PAGE_READONLY, &old)
        || old != PAGE_READWRITE || *(volatile U32 *)page != 0x1234) return 2;
    if (NtQueryVirtualMemory(CURRENT_PROCESS, page, 0, &region, sizeof(region), &returned)
        || returned != sizeof(region) || region.base != page || region.allocation != page
        || region.state != MEM_COMMIT || region.initial != PAGE_READWRITE
        || region.protection != PAGE_READONLY || region.size != length) return 7;
    if (NtFlushInstructionCache(CURRENT_PROCESS, page, length)) return 8;
    if (NtFreeVirtualMemory(CURRENT_PROCESS, &page, &length, MEM_DECOMMIT)) return 3;
    if (NtQueryVirtualMemory(CURRENT_PROCESS, page, 0, &region, sizeof(region), 0)
        || region.state != MEM_RESERVE || region.protection) return 9;
    length = 0;
    if (NtFreeVirtualMemory(CURRENT_PROCESS, &page, &length, MEM_RELEASE)) return 4;
    page = 0;
    length = 4096;
    if (NtAllocateVirtualMemoryEx(CURRENT_PROCESS, &page, &length, MEM_RESERVE | MEM_COMMIT,
                                  PAGE_READWRITE, 0, 0) || !page) return 5;
    length = 0;
    return NtFreeVirtualMemory(CURRENT_PROCESS, &page, &length, MEM_RELEASE) ? 6 : 0;
}

/* 验证内核提供的进程标识、PEB 和系统信息长度。 */
EXPORT U32 TestSystem(void) {
    U8 system[128];
    U32 length = 0, cookie = 0;
    BasicProcess process;
    if (NtQuerySystemInformation(0, system, sizeof(system), &length) || length < 48) return 1;
    if (NtQueryInformationProcess(CURRENT_PROCESS, 0, &process, sizeof(process), &length)
        || length != sizeof(process) || !process.pid || !process.peb) return 2;
    if (NtQueryInformationProcess(CURRENT_PROCESS, 36, &cookie, sizeof(cookie), &length)
        || !cookie) return 3;
    return NtQueryInformationProcess(17, 0, &process, sizeof(process), 0) == INVALID_HANDLE ? 0 : 4;
}

/* 打开预置注册表值并原地写入，供宿主通过 Win32 路径复查。 */
EXPORT U32 TestRegistry(void) {
    static const U16 path[] = L"\\REGISTRY\\MACHINE\\Software\\WinEmu\\Integration";
    static const U16 key[] = L"Value";
    Text name = {sizeof(path) - 2, sizeof(path), path};
    Text value = {sizeof(key) - 2, sizeof(key), key};
    Object attributes = {sizeof(Object), 0, &name, 0x40, 0, 0};
    U64 handle = 0;
    U32 length = 0, number = 27;
    PartialValue data;
    if (NtOpenKey(&handle, 3, &attributes) || !handle) return 1;
    if (NtQueryValueKey(handle, &value, 2, 0, 0, &length) != BUFFER_TOO_SMALL
        || length != sizeof(data)) return 2;
    if (NtQueryValueKey(handle, &value, 2, &data, sizeof(data), &length)
        || data.type != 4 || data.word != 19) return 3;
    if (NtSetValueKey(handle, &value, 0, 4, &number, sizeof(number))) return 4;
    if (NtQueryValueKey(handle, &value, 2, &data, sizeof(data), &length)
        || data.word != number) return 5;
    if (NtClose(handle)) return 6;
    return NtClose(handle) == INVALID_HANDLE ? 0 : 7;
}

/* 验证同一个只读文件的两种打开方式、游标、偏移、长度和 EOF。 */
EXPORT U32 TestFiles(void) {
    static const U16 path[] = L"\\??\\C:\\winemu-integration.bin";
    static const U16 missing[] = L"\\??\\C:\\winemu-missing.bin";
    Text name = {sizeof(path) - 2, sizeof(path), path};
    Object attributes = {sizeof(Object), 0, &name, 0x40, 0, 0};
    IoStatus io;
    FileStandard info;
    BasicFile attributes_data;
    FullFile full;
    U32 device[2];
    U64 handle = 0, position = 1;
    U8 bytes[8];
    if (NtQueryAttributesFile(&attributes, &attributes_data)
        || attributes_data.attributes != 0x80) return 10;
    if (NtQueryFullAttributesFile(&attributes, &full) || full.size != 5
        || full.attributes != attributes_data.attributes) return 11;
    if (NtOpenFile(&handle, GENERIC_READ | SYNCHRONIZE, &attributes, &io, 1, SYNCHRONOUS_NONALERT)
        || io.info != FILE_OPEN) return 1;
    if (NtQueryInformationFile(handle, &io, &info, sizeof(info), 5)
        || info.size != 5 || info.directory) return 2;
    if (NtQueryVolumeInformationFile(handle, &io, device, sizeof(device), 4)
        || io.info != sizeof(device) || device[0] != 7) return 9;
    if (NtReadFile(handle, 0, 0, 0, &io, bytes, 1, 0, 0)
        || io.info != 1 || bytes[0] != 'a') return 3;
    if (NtReadFile(handle, 0, 0, 0, &io, bytes, sizeof(bytes), &position, 0)
        || io.info != 4 || bytes[0] != 'b' || bytes[3] != 'e') return 4;
    if (NtReadFile(handle, 0, 0, 0, &io, bytes, 1, 0, 0) != END_OF_FILE || io.info) return 5;
    if (NtClose(handle)) return 6;
    if (NtCreateFile(&handle, GENERIC_READ | SYNCHRONIZE, &attributes, &io, 0, 0, 1,
                     FILE_OPEN, SYNCHRONOUS_NONALERT, 0, 0) || NtClose(handle)) return 7;
    name = (Text){sizeof(missing) - 2, sizeof(missing), missing};
    return NtOpenFile(&handle, GENERIC_READ | SYNCHRONIZE, &attributes, &io, 1,
                      SYNCHRONOUS_NONALERT) == OBJECT_NAME_NOT_FOUND ? 0 : 8;
}

/* 查询计数频率、虚拟时间和没有其他就绪线程时的让出状态。 */
EXPORT U32 TestClock(void) {
    U64 before, after, frequency, time;
    long long interval = -20000;
    if (NtQueryPerformanceCounter(&before, &frequency) || !frequency) return 1;
    if (NtQuerySystemTime(&time) || time < 116444736000000000ULL) return 2;
    if (NtYieldExecution() != NO_YIELD_PERFORMED) return 3;
    if (NtDelayExecution(0, &interval)) return 4;
    return NtQueryPerformanceCounter(&after, 0) || after - before < frequency / 500 ? 5 : 0;
}

/* 实际调度一个工作线程，再从 NT 路径关闭其 Win32 句柄。 */
static U32 worker(void *parameter) {
    *(volatile U32 *)parameter = 9;
    return 0;
}

/* 验证 NtYieldExecution 能立即切换到就绪的 guest 线程。 */
EXPORT U32 TestThread(void) {
    volatile U32 value = 0;
    U64 thread = CreateThread(0, 0, worker, (void *)&value, 0, 0);
    if (!thread || NtYieldExecution() || value != 9) return 1;
    if (WaitForSingleObject(thread, 0) || NtClose(thread)) return 2;
    return NtClose(thread) == INVALID_HANDLE ? 0 : 3;
}

/* 调试样本保留真实调用帧，用同一入口触发监视命中及访存故障。 */
EXPORT NOINLINE U64 DebugLeaf(volatile U64 *address) {
    U64 original = *address;
    *address = original + 1;
    return original;
}

/* 阻止尾调用优化，验收跨帧回溯。 */
EXPORT NOINLINE U64 DebugEntry(volatile U64 *address) {
    return DebugLeaf(address) + 7;
}
