#include "winapi.h"

typedef struct {
    DWORD data1;
    unsigned short data2, data3;
    unsigned char data4[8];
} Guid;

typedef struct {
    unsigned short type, reserved[3];
    union {
        DWORD number;
        WCHAR *text;
        void *record[2];
    } data;
} Variant;

typedef struct { void **vtable; } Object;

API long CoInitializeEx(void *, DWORD);
API void CoUninitialize(void);
API long CoCreateInstance(const Guid *, void *, DWORD, const Guid *, Object **);
API long CoSetProxyBlanket(Object *, DWORD, DWORD, const WCHAR *, DWORD, DWORD, void *, DWORD);
API long CoQueryProxyBlanket(Object *, DWORD *, DWORD *, WCHAR **, DWORD *, DWORD *, void **, DWORD *);
API WCHAR *SysAllocString(const WCHAR *);
API DWORD SysStringLen(const WCHAR *);
API void SysFreeString(WCHAR *);
API long VariantClear(Variant *);

/* [TEST] 通过实际间接指令执行 COM vtable 的 Release。 */
static DWORD release(Object *object) {
    return ((DWORD (*)(Object *))object->vtable[2])(object);
}

/* [TEST] 比较 guest 的宽字符串，不依赖 C runtime。 */
static int equal(const WCHAR *first, const WCHAR *second) {
    while (*first && *first == *second) {
        ++first;
        ++second;
    }
    return *first == *second;
}

/* [TEST] 在原生 PE 里跑完本地 WMI 的 COM、OLE、查询和枚举。 */
DWORD entry(void) {
    static const Guid clsid = {0x4590f811, 0x1d3a, 0x11d0, {0x89, 0x1f, 0, 0xaa, 0, 0x4b, 0x2e, 0x24}};
    static const Guid iid = {0xdc12a687, 0x737f, 0x11cf, {0x88, 0x4d, 0, 0xaa, 0, 0x4b, 0x2e, 0x24}};
    if (CoInitializeEx(0, 0) != 0) return 1;
    Object *locator = 0, *services = 0, *enumeration = 0, *row = 0;
    if (CoCreateInstance(&clsid, 0, 1, &iid, &locator) != 0 || !locator) return 2;

    WCHAR *ns = SysAllocString(L"ROOT\\CIMV2");
    typedef long (*Connect)(Object *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, long, WCHAR *, void *, Object **);
    if (((Connect)locator->vtable[3])(locator, ns, 0, 0, 0, 0, 0, 0, &services) != 0 || !services) return 3;
    SysFreeString(ns);
    if (release(locator) != 0) return 4;
    DWORD authn = 0, level = 0, imp = 0;
    if (CoSetProxyBlanket(services, 10, 0, 0, 3, 3, 0, 0) != 0 ||
        CoQueryProxyBlanket(services, &authn, 0, 0, &level, &imp, 0, 0) != 0 ||
        authn != 10 || level != 3 || imp != 3) return 19;
    if ((DWORD)CoSetProxyBlanket(services, 10, 0, 0, 6, 3, 0, 0) != 0x80070057 ||
        CoQueryProxyBlanket(services, 0, 0, 0, &level, 0, 0, 0) != 0 || level != 3) return 20;

    typedef long (*Query)(Object *, WCHAR *, WCHAR *, long, void *, Object **);
    Query query = (Query)services->vtable[20];
    WCHAR *wql = SysAllocString(L"WQL");
    WCHAR *invalid = SysAllocString(L"SELECT * FROM TestClassMissing");
    if ((DWORD)query(services, wql, invalid, 0, 0, &enumeration) != 0x80041010 || enumeration) return 5;
    SysFreeString(invalid);
    WCHAR *statement = SysAllocString(L"select Name, NumberOfLogicalProcessors from Win32_ComputerSystem");
    if (query(services, wql, statement, 0x30, 0, &enumeration) != 0 || !enumeration) return 6;
    SysFreeString(statement);

    typedef long (*Next)(Object *, long, DWORD, Object **, DWORD *);
    typedef long (*Get)(Object *, const WCHAR *, long, Variant *, DWORD *, long *);
    Next next = (Next)enumeration->vtable[4];
    DWORD count = 0, cim_type = 0;
    if (next(enumeration, -1, 1, &row, &count) != 0 || count != 1 || !row) return 7;

    Variant value;
    Get property = (Get)row->vtable[4];
    if (property(row, L"Name", 0, &value, &cim_type, 0) != 0 ||
        value.type != 8 || cim_type != 8 || SysStringLen(value.data.text) != 6 ||
        !equal(value.data.text, L"WINEMU")) return 8;
    if (VariantClear(&value) != 0 || value.type != 0) return 9;
    if (property(row, L"numberoflogicalprocessors", 0, &value, &cim_type, 0) != 0 ||
        value.type != 3 || value.data.number != 1 || cim_type != 19) return 10;
    if (VariantClear(&value) != 0 || release(row) != 0) return 11;
    if (next(enumeration, -1, 1, &row, &count) != 0x40001 || count != 0) return 12;
    if (release(enumeration) != 0) return 13;

    statement = SysAllocString(L"SELECT SystemDirectory FROM Win32_OperatingSystem");
    if (query(services, wql, statement, 0, 0, &enumeration) != 0 || !enumeration) return 14;
    SysFreeString(statement);
    next = (Next)enumeration->vtable[4];
    if (next(enumeration, -1, 1, &row, &count) != 0 || count != 1 || !row) return 16;
    property = (Get)row->vtable[4];
    if (property(row, L"SystemDirectory", 0, &value, 0, 0) != 0 ||
        value.type != 8 || !equal(value.data.text, L"D:\\WinEmu Test\\System32")) return 17;
    if (VariantClear(&value) != 0 || release(row) != 0 || release(enumeration) != 0) return 18;

    /* 区分类上不存在的属性，以及标准 UUID 属性存在但本机没有 UUID 的情况。 */
    enumeration = 0;
    statement = SysAllocString(L"SELECT UUID FROM Win32_BaseBoard");
    if ((DWORD)query(services, wql, statement, 0, 0, &enumeration) != 0x80041031 || enumeration) return 27;
    SysFreeString(statement);
    statement = SysAllocString(L"SELECT UUID FROM Win32_ComputerSystemProduct");
    if (query(services, wql, statement, 0, 0, &enumeration) != 0 || !enumeration) return 28;
    SysFreeString(statement);
    next = (Next)enumeration->vtable[4];
    if (next(enumeration, -1, 1, &row, &count) != 0 || count != 1 || !row) return 29;
    property = (Get)row->vtable[4];
    if (property(row, L"UUID", 0, &value, &cim_type, 0) != 0 || value.type != 8 || cim_type != 8 ||
        !equal(value.data.text, L"00000000-0000-0000-0000-000000000000")) return 30;
    if (VariantClear(&value) != 0 || release(row) != 0 || release(enumeration) != 0) return 31;

    /* 检查带数字过滤的单设备查询，以及来自模型的 CIM_UINT64 表示。 */
    statement = SysAllocString(L"SELECT SerialNumber FROM Win32_DiskDrive WHERE Index=1");
    if (query(services, wql, statement, 0, 0, &enumeration) != 0 || !enumeration) return 21;
    SysFreeString(statement);
    next = (Next)enumeration->vtable[4];
    if (next(enumeration, -1, 1, &row, &count) != 0x40001 || count != 0 || release(enumeration) != 0) return 22;
    statement = SysAllocString(L"SELECT Capacity FROM Win32_PhysicalMemory");
    if (query(services, wql, statement, 0, 0, &enumeration) != 0 || !enumeration) return 23;
    SysFreeString(statement);
    SysFreeString(wql);
    if (release(services) != 0) return 15;
    next = (Next)enumeration->vtable[4];
    if (next(enumeration, -1, 1, &row, &count) != 0 || count != 1 || !row) return 24;
    property = (Get)row->vtable[4];
    if (property(row, L"Capacity", 0, &value, &cim_type, 0) != 0 ||
        value.type != 8 || cim_type != 21 || value.data.text[0] < '1' || value.data.text[0] > '9') return 25;
    if (VariantClear(&value) != 0 || release(row) != 0 || release(enumeration) != 0) return 26;
    CoUninitialize();
    return 0;
}
