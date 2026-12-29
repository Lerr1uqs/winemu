//! 在同一 guest 内装载系统库并引导真实 Windows 用户态堆。

use std::path::Path;

use winemu_kernel::{Process, syscall::SyscallTable};
use winemu_pe::{PAGE_SIZE, Symbol};

use crate::{
    DEFAULT_BUDGET, Error, Event, GuestRuntime, Phase, Protection, loader, windows::dword,
};

const HEAP_GROWABLE: u64 = 2;
// RVA 来自对应微软公开 PDB 的 RtlInitializeHeapManager，和 PE CodeView 身份一起使用。
const HEAP_MANAGER_PDB: [u8; 16] = [
    0x8b, 0xfe, 0x10, 0xe0, 0x5c, 0xe3, 0x96, 0x4c, 0x1b, 0x7e, 0x76, 0x58, 0xb5, 0xbc, 0xae, 0x9d,
];
const HEAP_MANAGER_RVA: u64 = 0x0011_9378;
// 当前 PDB 身份下，LdrpInitializeProcess 在 RtlFls 路径使用的空链表头。
const FLS_LIST_HEAD_RVA: u64 = 0x001c_de78;
// 同一版 ntdll 的 RtlCreateProcessParametersEx 使用 0x448 字节的 x64 固定结构。
const PROCESS_PARAMETERS_LENGTH: u32 = 0x448;

impl GuestRuntime {
    /// 从同一份 System32 链接原生堆所需的库，执行 `RtlCreateHeap` 并发布进程堆句柄。
    pub fn enable_native_heap(&mut self, system32: &Path) -> Result<(), Error> {
        self.require_idle()?;
        if !self.modules.list().is_empty() || self.apis.native_system32.is_some() {
            return Err(Error::Input("必须在装载目标映像前配置原生堆"));
        }
        let system32 = system32.canonicalize().map_err(|source| Error::File {
            path: system32.into(),
            source,
        })?;
        let dirs = std::slice::from_ref(&system32);
        let asset = |name| {
            loader::find_dll(dirs, name)?.ok_or_else(|| Error::File {
                path: system32.join(name),
                source: std::io::ErrorKind::NotFound.into(),
            })
        };
        let ntdll = asset("ntdll.dll")?;
        let kernel32 = asset("kernel32.dll")?;
        asset("kernelbase.dll")?;
        asset("apisetschema.dll")?;
        if winemu_pe::pdb_identity(&loader::read_pe(&ntdll)?)? != Some((HEAP_MANAGER_PDB, 1)) {
            return Err(Error::Input(
                "该 ntdll.dll 的 CodeView 身份没有对应的原生堆引导配置",
            ));
        }
        self.add_dll_directory(&system32)?;
        self.apis.native_system32 = Some(system32);
        let result = self.initialize_native_heap(&kernel32);
        if result.is_err() {
            self.phase = Phase::Exited;
        }
        result
    }

    /// 在已选定资产的 guest 内执行堆引导，完成后才发布进程堆。
    fn initialize_native_heap(&mut self, kernel32: &Path) -> Result<(), Error> {
        self.load_path(kernel32)?;
        self.memory.expand_for_native_heap();

        self.syscalls = Some(SyscallTable::bind(&mut self.cpu, |name| {
            self.modules
                .resolve(&self.apis, "ntdll.dll", &Symbol::Name(name.into()))
        })?);

        let ntdll_base = self
            .modules
            .handle("ntdll.dll")
            .ok_or(Error::Input("原生堆依赖的 ntdll.dll 未映射"))?;
        // 堆引导只准备进程参数头，其余字段（包括包依赖）沿用新页的零值。
        let capacity = u32::try_from(PAGE_SIZE).expect("guest 页大小能放入 ULONG");
        let parameters = self.allocate(u64::from(capacity), Protection::ReadWrite)?;
        Process::install_parameters(self, parameters, capacity, PROCESS_PARAMETERS_LENGTH)?;
        // 初始化宿主未运行的 Windows 进程引导字段，随后由真实 ntdll 管理 FLS。
        let fls_list = ntdll_base + FLS_LIST_HEAD_RVA;
        self.cpu
            .write(fls_list, &[fls_list.to_le_bytes(); 2].concat())?;
        let status = self.call_heap_initializer(ntdll_base + HEAP_MANAGER_RVA, &[0])?;
        // Windows 的 NT_SUCCESS 按有符号 32 位 NTSTATUS 判断，非负值包含成功和信息状态。
        let ntstatus = i32::from_ne_bytes(dword(status).to_ne_bytes());
        if ntstatus.is_negative() {
            return Err(Error::NativeHeapInit {
                routine: "RtlInitializeHeapManager",
                status,
            });
        }
        let create = self.resolve("ntdll.dll", &Symbol::Name("RtlCreateHeap".into()))?;
        let heap = self.call_heap_initializer(create, &[HEAP_GROWABLE, 0, 0, 0, 0, 0])?;
        if heap == 0 {
            return Err(Error::Input("真实 RtlCreateHeap 未创建进程堆"));
        }
        self.cpu.write(Process::PROCESS_HEAP, &heap.to_le_bytes())?;
        Ok(())
    }

    /// 引导入口仅走机器执行和内核服务，脚本停点表示依赖超出了引导边界。
    fn call_heap_initializer(&mut self, address: u64, args: &[u64]) -> Result<u64, Error> {
        self.start_call(address, args, DEFAULT_BUDGET)?;
        match self.advance()? {
            Event::Returned(value) => Ok(value),
            _ => Err(Error::Input("真实堆引导在返回前遇到未支持的停点")),
        }
    }
}
