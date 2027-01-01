//! 在同一 guest 内装载系统库并引导真实 Windows 用户态堆。

use std::path::Path;

use winemu_kernel::{Process, syscall::SyscallTable};
use winemu_pe::Symbol;

use crate::{DEFAULT_BUDGET, Error, Event, GuestRuntime, Phase, loader, windows::dword};

const HEAP_GROWABLE: u64 = 2;
// RVA 来自对应微软公开 PDB 的 RtlInitializeHeapManager，和 PE CodeView 身份一起使用。
const HEAP_MANAGER_PDB: [u8; 16] = [
    0x8b, 0xfe, 0x10, 0xe0, 0x5c, 0xe3, 0x96, 0x4c, 0x1b, 0x7e, 0x76, 0x58, 0xb5, 0xbc, 0xae, 0x9d,
];
const HEAP_MANAGER_RVA: u64 = 0x0011_9378;
// 当前 PDB 身份下，LdrpInitializeProcess 在 RtlFls 路径使用的空链表头。
const FLS_LIST_HEAD_RVA: u64 = 0x001c_de78;
// 对应 PDB 的功能配置变更回调链表头，由原版 ntdll 管理表项。
const FEATURE_CALLBACK_LIST_RVA: u64 = 0x001d_3d88;
// 当前 PDB 身份下，ntdll 的进程引导从 PEB 初始化全局 RtlpTimeout。
const RTL_TIMEOUT_RVA: u64 = 0x001d_2810;
// 该 ntdll 的 RtlTlsAlloc 与 RtlTlsFree 共用的加载器引导锁。
const RTL_TLS_LOCK_RVA: u64 = 0x001d_27e0;
// 匹配 ntdll PDB 的 TpInitializePackage，由原版代码初始化拓扑和 PEB 工作线程链表。
const THREADPOOL_INITIALIZER_RVA: u64 = 0x000f_4d60;
// 此 KernelBase 的 CRT DLL_PROCESS_ATTACH 使用这个全局退出表临界区。
const KERNELBASE_CRT_PDB: [u8; 16] = [
    0x50, 0x2b, 0x66, 0x29, 0x35, 0xd8, 0x20, 0x26, 0xef, 0xdb, 0xdd, 0x2d, 0xdc, 0x78, 0xdd, 0x44,
];
const KERNELBASE_ONEXIT_LOCK_RVA: u64 = 0x0039_ce60;
// 来自同一 KernelBase 公开 PDB 的 NlsProcessInitialize。
const KERNELBASE_NLS_INITIALIZER_RVA: u64 = 0x0003_2250;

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
        let api_sets = asset("apisetschema.dll")?;
        if winemu_pe::pdb_identity(&loader::read_pe(&ntdll)?)? != Some((HEAP_MANAGER_PDB, 1)) {
            return Err(Error::Input(
                "该 ntdll.dll 的 CodeView 身份没有对应的原生堆引导配置",
            ));
        }
        self.add_dll_directory(&system32)?;
        self.apis.native_system32 = Some(system32);
        let result = self.initialize_native_heap(&kernel32, &api_sets);
        if result.is_err() {
            self.phase = Phase::Exited;
        }
        result
    }

    /// 在已选定资产的 guest 内执行堆引导，完成后才发布进程堆。
    fn initialize_native_heap(&mut self, kernel32: &Path, api_sets: &Path) -> Result<(), Error> {
        self.load_path(kernel32)?;
        self.memory.expand_for_native_heap();

        // 真实 ntdll 的 API-set 查询直接从 PEB 读取资产的完整命名空间。
        let bytes = loader::read_pe(api_sets)?;
        let schema = winemu_pe::api_set_section(&bytes)?.ok_or(Error::Input("缺少 .apiset 节"))?;
        let schema_size = schema.len() as u64;
        let schema_address = self.allocate(schema_size, crate::Protection::ReadWrite)?;
        self.cpu.write(schema_address, schema)?;
        self.protect(schema_address, schema_size, crate::Protection::Read)?;
        self.cpu
            .write(Process::API_SET_MAP, &schema_address.to_le_bytes())?;

        self.syscalls = Some(SyscallTable::bind(&self.cpu, |name| {
            self.modules
                .resolve(&self.apis, "ntdll.dll", &Symbol::Name(name.into()))
        })?);

        let ntdll_base = self
            .modules
            .handle("ntdll.dll")
            .ok_or(Error::Input("原生堆依赖的 ntdll.dll 未映射"))?;
        // 初始化宿主未运行的 Windows 进程引导字段，随后由真实 ntdll 管理 FLS。
        for offset in [FLS_LIST_HEAD_RVA, FEATURE_CALLBACK_LIST_RVA] {
            Process::install_empty_list(self, ntdll_base + offset)?;
        }
        self.cpu.write(
            ntdll_base + RTL_TIMEOUT_RVA,
            &Process::CRITICAL_SECTION_TIMEOUT.to_le_bytes(),
        )?;
        let status = self.call_system_initializer(ntdll_base + HEAP_MANAGER_RVA, &[0])?;
        // Windows 的 NT_SUCCESS 按有符号 32 位 NTSTATUS 判断，非负值包含成功和信息状态。
        let ntstatus = i32::from_ne_bytes(dword(status).to_ne_bytes());
        if ntstatus.is_negative() {
            return Err(Error::NativeHeapInit {
                routine: "RtlInitializeHeapManager",
                status,
            });
        }
        let create = self.resolve("ntdll.dll", &Symbol::Name("RtlCreateHeap".into()))?;
        let heap = self.call_system_initializer(create, &[HEAP_GROWABLE, 0, 0, 0, 0, 0])?;
        if heap == 0 {
            return Err(Error::Input("真实 RtlCreateHeap 未创建进程堆"));
        }
        self.cpu.write(Process::PROCESS_HEAP, &heap.to_le_bytes())?;
        let status = self.call_system_initializer(ntdll_base + THREADPOOL_INITIALIZER_RVA, &[])?;
        if status != 0 {
            return Err(Error::NativeHeapInit {
                routine: "TpInitializePackage",
                status,
            });
        }
        let tls_bitmaps = self.allocate(
            Process::TLS_BITMAP_HEADERS_SIZE,
            crate::Protection::ReadWrite,
        )?;
        Process::install_tls_bitmaps(self, tls_bitmaps)?;
        self.initialize_native_lock(ntdll_base + RTL_TLS_LOCK_RVA, 0)?;
        // 原版调用方可从 PEB 获取 ntdll 初始化后的进程加载器临界区。
        let loader_lock = self.allocate(40, crate::Protection::ReadWrite)?;
        self.initialize_native_lock(loader_lock, 0)?;
        self.cpu
            .write(Process::LOADER_LOCK, &loader_lock.to_le_bytes())?;
        self.initialize_kernelbase_crt()?;
        Ok(())
    }

    /// 初始化选定资产的退出表锁，补齐全量 KernelBase 引导中的 CRT 前置状态。
    fn initialize_kernelbase_crt(&mut self) -> Result<(), Error> {
        let base = self
            .modules
            .handle("kernelbase.dll")
            .ok_or(Error::Input("原生堆依赖的 kernelbase.dll 未映射"))?;
        let path = self
            .modules
            .by_base(base)
            .and_then(|module| module.path.as_deref())
            .ok_or(Error::Input("缺少实际映射的 kernelbase.dll 资产路径"))?;
        if winemu_pe::pdb_identity(&loader::read_pe(path)?)? != Some((KERNELBASE_CRT_PDB, 1)) {
            return Ok(());
        }
        self.initialize_native_lock(base + KERNELBASE_ONEXIT_LOCK_RVA, 4000)
    }

    /// 完整资产集可用时，由原版 KernelBase 初始化 NLS 缓存和排序表。
    pub(crate) fn initialize_session_nls(&mut self) -> Result<(), Error> {
        if self.nls.locale.is_some() {
            return Ok(());
        }
        let Some(system32) = self.apis.native_system32.clone() else {
            return Ok(());
        };
        let Some(locale) = loader::find_dll(std::slice::from_ref(&system32), "locale.nls")? else {
            return Ok(());
        };
        let kernelbase = self
            .modules
            .by_base(
                self.modules
                    .handle("kernelbase.dll")
                    .expect("原生引导已完成"),
            )
            .expect("KernelBase 已登记");
        let asset = kernelbase.path.as_ref().expect("原版 KernelBase 资产");
        if winemu_pe::pdb_identity(&loader::read_pe(asset)?)? != Some((KERNELBASE_CRT_PDB, 1)) {
            return Ok(());
        }
        let initializer = kernelbase.base + KERNELBASE_NLS_INITIALIZER_RVA;
        self.nls.locale = Some(self.map_nls_asset(&locale)?.0);
        for (kind, id, name) in [
            (10, 0, "l_intl.nls"),
            (11, 1252, "c_1252.nls"),
            (11, 437, "c_437.nls"),
        ] {
            if let Some(file) = loader::find_dll(std::slice::from_ref(&system32), name)? {
                let mapping = self.map_nls_asset(&file)?;
                self.nls.sections.insert((kind, id), mapping);
            }
        }
        let sort_dir = system32
            .parent()
            .expect("System32 绝对路径")
            .join("Globalization/Sorting");
        for dir in [&system32, &sort_dir] {
            if dir.is_dir()
                && let Some(asset) = loader::find_dll(std::slice::from_ref(dir), "SortDefault.nls")?
            {
                let mapping = self.map_nls_asset(&asset)?;
                self.nls.sections.insert((9, 0), mapping);
                break;
            }
        }
        let status = self.call_system_initializer(initializer, &[])?;
        if status != 0 {
            return Err(Error::NativeHeapInit {
                routine: "NlsProcessInitialize",
                status,
            });
        }
        Ok(())
    }

    /// 把原版语言资产发布为独立的只读 guest 映射。
    fn map_nls_asset(&mut self, path: &Path) -> Result<(u64, u64), Error> {
        let bytes = loader::read_pe(path)?;
        let size = bytes.len() as u64;
        let address = self.allocate(size, crate::Protection::ReadWrite)?;
        self.write(address, &bytes)?;
        self.protect(address, size, crate::Protection::Read)?;
        Ok((address, size))
    }

    /// 调用当前资产的 ntdll 来建立进程引导临界区。
    fn initialize_native_lock(&mut self, address: u64, spin: u64) -> Result<(), Error> {
        let init = self.resolve(
            "ntdll.dll",
            &Symbol::Name("RtlInitializeCriticalSectionAndSpinCount".into()),
        )?;
        let status = self.call_system_initializer(init, &[address, spin])?;
        if i32::from_ne_bytes(dword(status).to_ne_bytes()).is_negative() {
            return Err(Error::NativeHeapInit {
                routine: "RtlInitializeCriticalSectionAndSpinCount",
                status,
            });
        }
        Ok(())
    }

    /// 引导入口仅走机器执行和内核服务，脚本停点表示依赖超出了引导边界。
    fn call_system_initializer(&mut self, address: u64, args: &[u64]) -> Result<u64, Error> {
        // 系统引导先于已经排队的应用映像通知，保留调用者选择的初始化时机。
        let pending = std::mem::take(&mut self.pending_attach);
        let start = self.start_call(address, args, DEFAULT_BUDGET);
        self.pending_attach = pending;
        start?;
        match self.advance()? {
            Event::Returned(value) => Ok(value),
            _ => Err(Error::Input("原生进程引导在返回前遇到未支持的停点")),
        }
    }
}
