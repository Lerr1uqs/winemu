#include "winapi.h"

typedef struct {
    DWORD first;
    unsigned short second, third;
    unsigned char fourth[8];
} Guid;

static const Guid class_id = {0x88e3d532, 0xdc4e, 0x478f, {0xb6, 0xe1, 0x82, 3, 4, 5, 6, 7}};
static const Guid interface_id = {0x1a82ce47, 0xe2f3, 0x4f71, {0xa9, 0x81, 0xa2, 3, 4, 5, 6, 7}};
static const Guid factory_id = {1, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};

/* 比较用例定义的 Windows GUID。 */
static int equal(const Guid *left, const Guid *right) {
    const unsigned char *a = (const unsigned char *)left;
    const unsigned char *b = (const unsigned char *)right;
    for (unsigned i = 0; i < sizeof(Guid); ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* 验证真实接口方法能够从 guest 读出自己的实例数据。 */
static DWORD value(const void *self) { return ((const DWORD *)self)[2]; }

static const void *instance_methods[] = {0, 0, 0, (void *)value};
static struct {
    const void **methods;
    DWORD value;
} instance = {instance_methods, 73};
static DWORD released;

/* 释放工厂引用时保留计数供验收读取。 */
static DWORD release(void *self) { (void)self; return ++released; }

/* 通过工厂创建只返回测试数据的 benign COM 对象。 */
static DWORD create(void *self, void *outer, const Guid *iid, void **out) {
    (void)self;
    if (outer || !equal(iid, &interface_id)) return 0x80004002;
    *out = &instance;
    return 0;
}

static const void *factory_methods[] = {0, 0, (void *)release, (void *)create, 0};
static const void **factory = factory_methods;

/* Win32 COM 的标准 guest 类工厂入口。 */
__declspec(dllexport) DWORD DllGetClassObject(const Guid *clsid, const Guid *iid, void **out) {
    if (!equal(clsid, &class_id) || !equal(iid, &factory_id)) return 0x80040111;
    *out = &factory;
    return 0;
}

/* 返回由真实 IClassFactory::Release 更新的计数。 */
__declspec(dllexport) DWORD ReleasedFactories(void) { return released; }
