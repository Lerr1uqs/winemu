//! Win32 API 注册表及其与 guest ABI 的装配。

pub(crate) mod apiset;
mod builtin;
pub(crate) mod com;
mod delay_load;
mod encoding;
mod firmware;
mod network;
pub(crate) mod objects;
mod profile;
pub(crate) mod sections;
mod shell;
pub(crate) mod sync;
pub(crate) mod timers;
pub(crate) mod ui;
mod version;

use self::{
    firmware::FirmwareTable,
    network::AdapterInventory,
    shell::{Folder, combine_path, remove_file_spec},
    ui::{DisplayDevice, KEYBOARD_LAYOUT, THREAD_DESKTOP},
};
pub(crate) use builtin::Builtin;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use winemu_kernel::{
    memory::MIN_USER_ADDRESS,
    system::{
        MemoryStatus, PERFORMANCE_FREQUENCY, SystemInfo, SystemInfoArgs, SystemTime,
        TimeZoneInformation, file_time, performance_counter,
    },
};
use zerocopy::IntoBytes;

use winemu_backend_unicorn::Prot;
use winemu_kernel::{PROCESS_ID, Process, TEB_ADDRESS, THREAD_ID, ThreadArgs, registry::Value};
use winemu_pe::{PAGE_SIZE, Symbol};

use crate::{
    Error, GuestEvent, GuestRuntime, Protection, RETURN_ADDRESS, RegistryValue, STACK_BASE,
    STACK_SIZE, TEB_SIZE, TRAP_BASE, TRAP_SIZE, abi,
    loader::{find_dll, is_contract, module_name, read_pe},
    scheduler::{Scheduler, WAIT_TIMEOUT, Wait, WaitResume, WaitTarget, WorkerStart},
};

const PROCESS_HEAP: u64 = 0x4000_0001;

#[derive(Clone, Debug)]
pub(crate) enum Route {
    Builtin(Builtin),
    Script(u64),
}

#[derive(Default)]
struct Library {
    handle: u64,
    symbols: BTreeMap<Symbol, u64>,
}

#[derive(Clone)]
pub(crate) struct ApiTarget {
    pub(crate) library: String,
    pub(crate) symbol: Symbol,
    pub(crate) route: Route,
}

pub(crate) enum Effect {
    Return(u64),
    Continue,
    Command,
    ExitProcess(u32),
    ExitThread(u32),
}

#[derive(Default)]
pub(crate) struct ApiRegistry {
    libraries: BTreeMap<String, Library>,
    routes: BTreeMap<u64, ApiTarget>,
    contracts: BTreeMap<String, String>,
    system_contracts: BTreeMap<String, apiset::Contract>,
    pub(crate) native_system32: Option<PathBuf>,
}

impl ApiRegistry {
    /// 为内置 Windows API 分配稳定的跳板地址。
    pub(crate) fn new() -> Result<Self, Error> {
        let mut registry = Self::default();
        for library in ["kernel32.dll", "kernelbase.dll"] {
            for &(name, builtin) in Builtin::EXPORTS {
                registry.register(library, Symbol::Name(name.into()), Route::Builtin(builtin))?;
            }
        }
        // 桌面 guest 的应用策略通过同一实现提供给 appcore 与对应 API-set。
        for library in [
            "kernel.appcore.dll",
            "api-ms-win-appmodel-runtime-l1-1-2.dll",
        ] {
            registry.register(
                library,
                Symbol::Name("AppPolicyGetThreadInitializationType".into()),
                Route::Builtin(Builtin::AppPolicyThreadInitialization),
            )?;
        }
        for library in ["advapi32.dll", "kernelbase.dll"] {
            for &(name, builtin) in Builtin::REGISTRY_EXPORTS
                .iter()
                .chain(Builtin::TOKEN_EXPORTS)
            {
                registry.register(library, Symbol::Name(name.into()), Route::Builtin(builtin))?;
            }
        }
        for library in ["ucrtbase.dll", "msvcrt.dll"] {
            for &(name, builtin) in Builtin::CRT_EXPORTS {
                registry.register(library, Symbol::Name(name.into()), Route::Builtin(builtin))?;
            }
        }
        for library in ["ole32.dll", "combase.dll"] {
            for &(name, builtin) in Builtin::COM_EXPORTS {
                registry.register(library, Symbol::Name(name.into()), Route::Builtin(builtin))?;
            }
        }
        for &(name, builtin) in Builtin::SHELL_EXPORTS {
            registry.register(
                "shell32.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        registry.register(
            "shell32.dll",
            Symbol::Ordinal(680),
            Route::Builtin(Builtin::IsUserAnAdmin),
        )?;
        for &(name, builtin) in Builtin::SHLWAPI_EXPORTS {
            registry.register(
                "shlwapi.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        for &(name, builtin) in Builtin::USER32_EXPORTS {
            registry.register(
                "user32.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        for &(name, builtin) in Builtin::IPHELPER_EXPORTS {
            registry.register(
                "iphlpapi.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        registry.register(
            "netapi32.dll",
            Symbol::Name("Netbios".into()),
            Route::Builtin(Builtin::Netbios),
        )?;
        for &(name, builtin) in Builtin::VERSION_EXPORTS {
            registry.register(
                "version.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        for (name, builtin) in [
            ("EnumProcesses", Builtin::ProcessList),
            ("EnumProcessModules", Builtin::ModuleList),
            ("GetModuleFileNameExA", Builtin::ProcessImage(false)),
            ("GetModuleFileNameExW", Builtin::ProcessImage(true)),
        ] {
            registry.register(
                "psapi.dll",
                Symbol::Name(name.into()),
                Route::Builtin(builtin),
            )?;
        }
        Ok(registry)
    }

    /// 添加或覆盖一项 API 实现，已有跳板地址保持稳定。
    pub(crate) fn register(
        &mut self,
        library: &str,
        symbol: Symbol,
        route: Route,
    ) -> Result<(), Error> {
        let library = module_name(library);
        if library.is_empty()
            || matches!(&symbol, Symbol::Name(name) if name.is_empty() || name.contains('\0'))
            || symbol == Symbol::Ordinal(0)
        {
            return Err(Error::Input("API 模块名或符号无效"));
        }
        let handle = TRAP_BASE + TRAP_SIZE + self.libraries.len() as u64 * PAGE_SIZE;
        let table = self
            .libraries
            .entry(library.clone())
            .or_insert_with(|| Library {
                handle,
                symbols: BTreeMap::new(),
            });
        let address = if let Some(&current) = table.symbols.get(&symbol) {
            current
        } else {
            let address = TRAP_BASE + 4 + self.routes.len() as u64;
            if address >= TRAP_BASE + TRAP_SIZE {
                return Err(Error::AddressSpace);
            }
            table.symbols.insert(symbol.clone(), address);
            address
        };
        self.routes.insert(
            address,
            ApiTarget {
                library,
                symbol,
                route,
            },
        );
        Ok(())
    }

    /// 以配置顺序合并 API-set 系统路由。
    pub(crate) fn set_contracts(&mut self, entries: BTreeMap<String, apiset::Contract>) {
        for (contract, host) in entries {
            self.system_contracts.entry(contract).or_insert(host);
        }
    }

    /// 显式覆盖一个 API-set 合约。
    pub(crate) fn set_contract(&mut self, contract: &str, host: &str) -> Result<(), Error> {
        let contract = module_name(contract);
        let host = module_name(host);
        if !is_contract(&contract) || host.is_empty() || is_contract(&host) {
            return Err(Error::Input("API-set 合约名或宿主 DLL 无效"));
        }
        self.contracts.insert(contract, host);
        Ok(())
    }

    /// 查找合约的宿主 DLL。
    pub(crate) fn contract(&self, name: &str) -> Option<&str> {
        self.contract_for(name, None)
    }

    /// 静态导入按 API-set 的导入方规则选取宿主。
    pub(crate) fn contract_for(&self, name: &str, importer: Option<&str>) -> Option<&str> {
        self.contracts.get(name).map(String::as_str).or_else(|| {
            let key = apiset::contract_key(name)?;
            self.system_contracts.get(key)?.host(importer)
        })
    }

    /// 启用原生堆时，相关系统导入必须沿实际 PE 出口，不走内置或脚本跳板。
    pub(crate) fn native_heap_export(&self, library: &str, symbol: &Symbol) -> bool {
        let Symbol::Name(name) = symbol else {
            return false;
        };
        self.native_system32.is_some()
            && (((matches!(library, "kernel32.dll" | "kernelbase.dll" | "ntdll.dll")
                || is_contract(library))
                && matches!(
                    name.as_str(),
                    "GetProcessHeap"
                        | "HeapAlloc"
                        | "HeapFree"
                        | "HeapReAlloc"
                        | "HeapSize"
                        | "RtlAllocateHeap"
                        | "RtlFreeHeap"
                        | "RtlReAllocateHeap"
                        | "RtlSizeHeap"
                        | "RtlCreateHeap"
                ))
                || ((matches!(library, "ucrtbase.dll" | "msvcrt.dll")
                    || library.starts_with("api-ms-win-crt-"))
                    && matches!(name.as_str(), "malloc" | "calloc" | "free")))
    }

    /// 这一组底层系统库始终来自配置的同一份 System32。
    pub(crate) fn native_directory(&self, library: &str) -> Option<&Path> {
        self.native_system32
            .as_deref()
            .filter(|_| matches!(library, "kernel32.dll" | "kernelbase.dll" | "ntdll.dll"))
    }

    /// 查找 DLL 的脚本或内置实现的跳板地址。
    pub(crate) fn address(&self, library: &str, symbol: &Symbol) -> Option<u64> {
        if self.native_heap_export(library, symbol) {
            return None;
        }
        self.libraries.get(library)?.symbols.get(symbol).copied()
    }

    /// 查找跳板入口的路由。
    pub(crate) fn route(&self, address: u64) -> Option<ApiTarget> {
        self.routes.get(&address).cloned()
    }

    /// 查询由 Rust 或 Python 提供的虚拟 DLL 句柄。
    pub(crate) fn handle(&self, name: &str) -> Option<u64> {
        Some(self.libraries.get(name)?.handle)
    }

    /// 从虚拟 DLL 句柄还原名字。
    pub(crate) fn by_handle(&self, handle: u64) -> Option<&str> {
        self.libraries
            .iter()
            .find(|(_, library)| library.handle == handle)
            .map(|(name, _)| name.as_str())
    }
}

impl GuestRuntime {
    /// 读取 Win32 TEB 中的线程错误码。
    pub fn last_error(&self) -> Result<u32, Error> {
        let mut bytes = [0; 4];
        self.cpu
            .read(Process::last_error(self.scheduler.layout().0), &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// 将线程错误码直接写到 guest TEB，让 API 与 GS 访问观察同一份状态。
    pub fn set_last_error(&mut self, value: u32) -> Result<(), Error> {
        Ok(self.cpu.write(
            Process::last_error(self.scheduler.layout().0),
            &value.to_le_bytes(),
        )?)
    }

    /// 读取以 NUL 结束的 Windows 模块名或导出名。
    pub(crate) fn string(&self, address: u64, wide: bool) -> Result<String, Error> {
        let mut units = Vec::new();
        let width = if wide { 2_usize } else { 1 };
        for index in 0..32_768 {
            let mut bytes = [0; 2];
            self.cpu
                .read(address + index * width as u64, &mut bytes[..width])?;
            let value = u16::from_le_bytes(bytes);
            if value == 0 {
                // ANSI 采用可配置脚本常用的 UTF-8，W 版本保留 Windows UTF-16。
                return if wide {
                    String::from_utf16(&units)
                        .map_err(|_| Error::Input("guest 字符串不是有效 UTF-16"))
                } else {
                    let bytes = units
                        .into_iter()
                        .map(|unit| unit.to_le_bytes()[0])
                        .collect();
                    String::from_utf8(bytes).map_err(|_| Error::Input("guest 字符串不是有效 UTF-8"))
                };
            }
            units.push(value);
        }
        Err(Error::Input("guest 字符串超过 32767 字符"))
    }

    /// 配置 guest 环境变量，使用 Windows 的大小写无关名称。
    pub fn set_environment(&mut self, key: &str, value: Option<&str>) -> Result<(), Error> {
        if key.is_empty()
            || key.contains(['=', '\0'])
            || value.is_some_and(|value| value.contains('\0'))
        {
            return Err(Error::Input("Windows 环境变量名或值无效"));
        }
        let name = key.to_uppercase();
        match value {
            Some(value) => {
                self.environment.insert(name, value.into());
            }
            None => {
                self.environment.remove(&name);
            }
        }
        Ok(())
    }

    /// 设置 GetCommandLineA/W 返回的命令行。
    pub fn set_command_line(&mut self, command: &str) -> Result<(), Error> {
        self.require_idle()?;
        if command.contains('\0') {
            return Err(Error::Input("Windows 命令行不能含 NUL"));
        }
        self.store_command_line(command)?;
        self.command_line_set = true;
        Ok(())
    }

    /// 将 ANSI 和 UTF-16 命令行投影成稳定的 guest 指针。
    pub(crate) fn store_command_line(&mut self, command: &str) -> Result<(), Error> {
        for wide in [false, true] {
            let bytes = text_bytes(command, wide);
            let pointer = self.allocate(bytes.len() as u64, Protection::ReadWrite)?;
            self.write(pointer, &bytes)?;
            self.protect(pointer, bytes.len() as u64, Protection::Read)?;
            self.command_line[usize::from(wide)] = pointer;
        }
        Ok(())
    }

    /// 设置文件 API 的虚拟当前目录。
    pub fn set_directory(&mut self, path: &str) -> Result<(), Error> {
        if !self.files.directory(path) {
            return Err(Error::Input("无效的 Windows guest 目录"));
        }
        Ok(())
    }

    /// 挂载只读 guest 文件，文件内容由调用方提供。
    pub fn mount_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), Error> {
        if !self.files.mount(path, bytes) {
            return Err(Error::Input(
                "无效的 Windows guest 文件路径，或超出虚拟盘容量",
            ));
        }
        Ok(())
    }

    /// 从脚本预置虚拟注册表值。
    pub fn seed_registry(
        &mut self,
        hive: u32,
        path: &str,
        name: &str,
        value: RegistryValue,
    ) -> Result<(), Error> {
        self.registry
            .seed(hive, path, name, value)
            .map_err(|_| Error::Input("无效的注册表根键"))
    }

    /// 获取 Win32 API 参数。
    pub(crate) fn win_arg(&self, index: usize) -> Result<u64, Error> {
        abi::argument(&self.cpu, index)
    }

    /// 执行内置 Win32 API 并将返回控制权交给公共调度器。
    #[allow(clippy::too_many_lines, reason = "Win32 内置 API 的唯一类型化路由")]
    pub(crate) fn builtin(&mut self, api: Builtin) -> Result<Effect, Error> {
        let result = match api {
            Builtin::ProcessId => u64::from(PROCESS_ID),
            Builtin::ProcessHandleId => self.process_handle_id()?,
            Builtin::ProcessList => self.enum_processes()?,
            Builtin::CurrentProcess => u64::MAX,
            Builtin::KnownFolder | Builtin::LegacyFolder(_) | Builtin::SpecialFolder(_) => {
                self.shell_folder(api)?
            }
            Builtin::IsUserAnAdmin => u64::from(crate::token::ACCOUNT_IS_ADMIN),
            Builtin::ShellCombine(wide) => self.shell_combine(wide, false)?,
            Builtin::ShellAppend(wide) => u64::from(self.shell_combine(wide, true)? != 0),
            Builtin::ShellRemoveFileSpec(wide) => self.shell_remove_file_spec(wide)?,
            Builtin::ModuleList => self.process_modules()?,
            Builtin::ProcessOpen => self.open_process()?,
            Builtin::ProcessToken => self.open_process_token()?,
            Builtin::TokenInformation => self.token_information()?,
            Builtin::SidString => self.sid_string()?,
            Builtin::LocalAlloc => self.local_alloc()?,
            Builtin::LocalFree => self.local_free()?,
            Builtin::InitOnceInitialize | Builtin::InitOnceBegin | Builtin::InitOnceComplete => {
                return self.init_once(api);
            }
            Builtin::ProcessRead => self.read_current_process()?,
            Builtin::ProcessImage(wide) => self.process_image(wide)?,
            Builtin::ProcessFullImage(wide) => self.process_full_image(wide)?,
            Builtin::ToolhelpSnapshot => self.toolhelp_snapshot()?,
            Builtin::SnapshotProcess(_) | Builtin::SnapshotThread(_) => self.snapshot_entry(api)?,
            Builtin::ShellExists(wide) | Builtin::ShellIsDirectory(wide) => {
                let address = self.win_arg(0)?;
                u64::from(
                    address != 0
                        && self
                            .files
                            .attributes(&self.string(address, wide)?)
                            .is_some_and(|info| {
                                matches!(api, Builtin::ShellExists(_)) || info.flags() & 0x10 != 0
                            }),
                )
            }
            Builtin::FileAttributes(wide) => self.file_attributes(wide, false)?,
            Builtin::FileAttributesEx(wide) => self.file_attributes(wide, true)?,
            Builtin::DirectoryCreate(wide) => self.directory_create(wide)?,
            Builtin::DiskSpace(wide) => self.disk_space(wide, false)?,
            Builtin::DiskGeometry(wide) => self.disk_space(wide, true)?,
            Builtin::DriveType(wide) => {
                let pointer = self.win_arg(0)?;
                let root = (pointer != 0)
                    .then(|| self.string(pointer, wide))
                    .transpose()?;
                self.files.drive_type(root.as_deref())
            }
            Builtin::LogicalDrives => u64::from(self.files.logical_drives()),
            Builtin::DosDevice(wide) => self.query_dos_device(wide)?,
            Builtin::FullPath(wide) => self.full_path_name(wide)?,
            Builtin::FirmwareTable => self.firmware_table()?,
            Builtin::DisplayDevices => self.display_device()?,
            Builtin::KeyboardLayouts => self.keyboard_layouts()?,
            Builtin::AdapterAddresses => self.adapter_addresses()?,
            Builtin::Netbios => self.netbios()?,
            Builtin::ThreadDesktop
            | Builtin::OpenInputDesktop
            | Builtin::CloseDesktop
            | Builtin::UserObjectInfo => self.desktop_api(api)?,
            Builtin::TaskMemoryAlloc => self.heap_api(Builtin::Malloc)?,
            Builtin::TaskMemoryFree => {
                self.heap_api(Builtin::Free)?;
                0
            }
            Builtin::MemoryStatus => {
                let output = self.win_arg(0)?;
                let mut length = [0; 4];
                self.read(output, &mut length)?;
                if u32::from_le_bytes(length) as usize == size_of::<MemoryStatus>() {
                    let status = MemoryStatus::from_usage(&self.memory.usage());
                    self.write(output, status.as_bytes())?;
                    1
                } else {
                    self.set_last_error(87)?;
                    0
                }
            }
            Builtin::ComputerName(wide) => self.computer_name(wide, true)?,
            Builtin::LegacyComputerName(wide) => self.computer_name(wide, false)?,
            Builtin::UserName(wide) => {
                let name = self
                    .environment
                    .get("USERNAME")
                    .map_or("WinEmu", String::as_str);
                let bytes = text_bytes(name, wide);
                self.write_account_name(
                    self.win_arg(0)?,
                    self.win_arg(1)?,
                    &bytes,
                    wide,
                    122,
                    true,
                )?
            }
            Builtin::WindowsDirectory(wide) => self.windows_directory(Folder::Windows, wide)?,
            Builtin::SystemDirectory(wide) => self.windows_directory(Folder::System, wide)?,
            Builtin::TimeZoneInformation => {
                self.write(self.win_arg(0)?, TimeZoneInformation::utc().as_bytes())?;
                0
            }
            Builtin::SystemTime => {
                let time = SystemTime::from_guest_clock(self.scheduler.clock);
                self.write(self.win_arg(0)?, time.as_bytes())?;
                0
            }
            Builtin::SystemTimeAsFileTime => {
                self.write(
                    self.win_arg(0)?,
                    &file_time(self.scheduler.clock).to_le_bytes(),
                )?;
                0
            }
            Builtin::MultiByteToWideChar => self.multibyte_to_wide()?,
            Builtin::VersionInfo(wide) => self.version_info(wide)?,
            Builtin::FileVersionSize(_)
            | Builtin::FileVersionRead(_)
            | Builtin::FileVersionQuery(_) => self.file_version(api)?,
            Builtin::SystemInfo => {
                let info = SystemInfo::x64(&SystemInfoArgs {
                    page_size: 4096,
                    minimum_address: MIN_USER_ADDRESS,
                    maximum_address: 0x0000_7fff_ffff_ffff,
                    allocation_granularity: 0x1_0000,
                });
                self.write(self.win_arg(0)?, info.as_bytes())?;
                0
            }
            // x64 虚拟 CPU 支持 SSE/SSE2 和页执行权限。INT 29h 由进程运行时处理。
            Builtin::ProcessorFeature => {
                u64::from(matches!(dword(self.win_arg(0)?), 6 | 9 | 10 | 12 | 23))
            }
            Builtin::ProcessCreate(wide) => return self.start_command(wide),
            Builtin::WinExec => return self.start_legacy_command(),
            Builtin::PipeCreate | Builtin::HandleInformation => self.command_pipe(api)?,
            Builtin::ProcessExitCode => {
                let handle = self.win_arg(0)?;
                let code = if handle == u64::MAX {
                    Some(259)
                } else {
                    self.processes.exit_code(handle, false)
                };
                if let Some(code) = code {
                    self.write(self.win_arg(1)?, &code.to_le_bytes())?;
                    1
                } else {
                    self.set_last_error(6)?;
                    0
                }
            }
            Builtin::ComInitialize | Builtin::ComInitializeSta => {
                let reserved = self.win_arg(0)?;
                let flags = if matches!(api, Builtin::ComInitializeSta) {
                    2 // COINIT_APARTMENTTHREADED
                } else {
                    dword(self.win_arg(1)?)
                };
                u64::from(
                    self.apartments
                        .initialize(self.scheduler.current, reserved, flags),
                )
            }
            Builtin::ComUninitialize => {
                self.apartments.uninitialize(self.scheduler.current);
                0
            }
            Builtin::EventCreate(_)
            | Builtin::EventOpen(_)
            | Builtin::EventSet
            | Builtin::EventReset
            | Builtin::MutexCreate(_)
            | Builtin::MutexOpen(_)
            | Builtin::MutexRelease => self.object_api(api)?,
            Builtin::InitializeConditionVariable => {
                // CONDITION_VARIABLE 的初始状态就是一个空指针大小的字。
                self.write(self.win_arg(0)?, &[0; 8])?;
                0
            }
            Builtin::ConditionSleep => return self.condition_sleep(),
            Builtin::ConditionWake(all) => {
                self.scheduler
                    .signal_waiters(WaitTarget::Condition(self.win_arg(0)?), all, 0);
                0
            }
            Builtin::CriticalInitialize(_)
            | Builtin::CriticalDelete
            | Builtin::CriticalEnter
            | Builtin::CriticalTryEnter
            | Builtin::CriticalLeave => return self.critical_api(api),
            Builtin::TimerQueueCreate | Builtin::TimerCreate | Builtin::TimerDelete => {
                return self.timer_api(api);
            }
            Builtin::ThreadId => u64::from(self.scheduler.current),
            Builtin::LastError => u64::from(self.last_error()?),
            Builtin::SetLastError => {
                self.set_last_error(dword(self.win_arg(0)?))?;
                0
            }
            Builtin::ModuleHandle(wide) => {
                let handle = self.module_handle_from_name(self.win_arg(0)?, wide)?;
                if handle.is_none() {
                    self.set_last_error(126)?;
                }
                handle.unwrap_or(0)
            }
            Builtin::ModuleHandleEx(wide) => self.module_handle_ex(wide)?,
            Builtin::ModuleFileName(wide) => self.module_filename(wide)?,
            Builtin::PcToFileHeader => {
                // RtlPcToFileHeader 从任意映像内地址取得真实 PE 基址。
                let base = self.modules.image_base(self.win_arg(0)?).unwrap_or(0);
                self.write(self.win_arg(1)?, &base.to_le_bytes())?;
                base
            }
            Builtin::ResolveDelayLoadedApi => return self.resolve_delay_loaded_api(),
            Builtin::AppPolicyThreadInitialization => self.app_policy_thread_initialization()?,
            Builtin::ProcAddress => return self.proc_address(),
            Builtin::LoadLibraryAnsi | Builtin::LoadLibraryWide => {
                let name = module_name(
                    &self.string(self.win_arg(0)?, matches!(api, Builtin::LoadLibraryWide))?,
                );
                return self.dll_from_guest(&name, false);
            }
            Builtin::LoadLibraryEx(wide) => {
                const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0800;
                const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x1000;
                let flags = dword(self.win_arg(2)?);
                if self.win_arg(1)? != 0
                    || flags & !(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)
                        != 0
                {
                    self.set_last_error(87)?;
                    return Ok(Effect::Return(0));
                }
                let name = module_name(&self.string(self.win_arg(0)?, wide)?);
                let system_only = flags == LOAD_LIBRARY_SEARCH_SYSTEM32;
                return self.dll_from_guest(&name, system_only);
            }
            Builtin::FreeLibrary => {
                let handle = self.win_arg(0)?;
                if self.apis.by_handle(handle).is_some() {
                    // 虚拟 DLL 是进程常驻的 API 提供者，释放时保留已登记的入口。
                    1
                } else {
                    self.set_last_error(if self.modules.by_base(handle).is_some() {
                        50
                    } else {
                        6
                    })?;
                    0
                }
            }
            Builtin::PrivateProfileString => self.private_profile_string()?,
            Builtin::PrivateProfileInt => self.private_profile_int()?,
            Builtin::ExitProcess => return Ok(Effect::ExitProcess(dword(self.win_arg(0)?))),
            Builtin::ExitThread => return Ok(Effect::ExitThread(dword(self.win_arg(0)?))),
            Builtin::CreateThread => self.create_thread()?,
            Builtin::ResumeThread
            | Builtin::GetExitCodeThread
            | Builtin::CloseHandle
            | Builtin::WaitForSingleObject => {
                return self.thread_handle(api);
            }
            Builtin::Sleep => {
                let delay = dword(self.win_arg(0)?);
                if delay == 0 {
                    abi::return_to_caller(&mut self.cpu, 0)?;
                    self.suspend(None)?;
                } else {
                    self.suspend(Some(Wait {
                        target: None,
                        deadline: (delay != u32::MAX)
                            .then(|| self.scheduler.clock + u64::from(delay)),
                        resume: WaitResume::Win32Return,
                    }))?;
                }
                return Ok(Effect::Continue);
            }
            Builtin::TickCount(true) => self.scheduler.clock,
            Builtin::TickCount(false) => u64::from(dword(self.scheduler.clock)),
            Builtin::PerformanceCounter(frequency) => {
                let value = if frequency {
                    PERFORMANCE_FREQUENCY
                } else {
                    performance_counter(self.scheduler.clock)
                };
                self.write(self.win_arg(0)?, &value.to_le_bytes())?;
                1
            }
            Builtin::EnvironmentVariableAnsi => self.getenv(false)?,
            Builtin::EnvironmentVariableWide => self.getenv(true)?,
            Builtin::EnvironmentBlock(wide) => self.environment_block(wide)?,
            Builtin::FreeEnvironmentBlock(wide) => self.free_environment_block(wide)?,
            Builtin::SetEnvironmentVariableAnsi => self.setenv(false)?,
            Builtin::SetEnvironmentVariableWide => self.setenv(true)?,
            Builtin::CommandLineAnsi => self.command_line[0],
            Builtin::CommandLineWide => self.command_line[1],
            Builtin::VirtualAlloc | Builtin::VirtualFree | Builtin::VirtualProtect => {
                self.virtual_memory(api)?
            }
            Builtin::RegistryOpen(wide) => u64::from(self.registry_open(wide, false)?),
            Builtin::RegistryCreate(wide) => u64::from(self.registry_open(wide, true)?),
            Builtin::RegistryQuery(wide) => u64::from(self.registry_query(wide)?),
            Builtin::RegistrySet(wide) => u64::from(self.registry_set(wide)?),
            Builtin::FileOpen(wide) => self.file_open(wide)?,
            Builtin::FileFind(_) | Builtin::FileFindNext | Builtin::FileFindClose => {
                self.file_find(api)?
            }
            Builtin::FileRead
            | Builtin::FileSize
            | Builtin::FileSeek
            | Builtin::StdHandle
            | Builtin::FileWrite => self.file_api(api)?,
            Builtin::FileMappingCreate(_)
            | Builtin::FileMappingOpen(_)
            | Builtin::FileMappingView
            | Builtin::FileMappingUnmap => self.section_api(api)?,
            Builtin::ProcessHeap => PROCESS_HEAP,
            Builtin::HeapAlloc
            | Builtin::HeapFree
            | Builtin::HeapReAlloc
            | Builtin::HeapSize
            | Builtin::Malloc
            | Builtin::Calloc
            | Builtin::Free => self.heap_api(api)?,
            Builtin::RegistryClose => {
                u64::from(self.registry.close(self.win_arg(0)?).err().unwrap_or(0))
            }
        };
        Ok(Effect::Return(result))
    }

    /// 查找已加载的真实模块和虚拟模块。
    fn module_handle(&self, name: &str) -> Option<u64> {
        let host = self.apis.contract(name).unwrap_or(name);
        self.modules.handle(host).or_else(|| self.apis.handle(host))
    }

    /// 按 guest 模块名查询句柄，空指针表示进程主映像。
    fn module_handle_from_name(&self, pointer: u64, wide: bool) -> Result<Option<u64>, Error> {
        if pointer == 0 {
            return Ok(self.modules.main);
        }
        Ok(self.module_handle(&module_name(&self.string(pointer, wide)?)))
    }

    /// 从名称或映像内地址取得 HMODULE，映像的生命周期由 guest 装载器管理。
    fn module_handle_ex(&mut self, wide: bool) -> Result<u64, Error> {
        const PIN: u32 = 1;
        const UNCHANGED_REFCOUNT: u32 = 2;
        const FROM_ADDRESS: u32 = 4;
        let flags = dword(self.win_arg(0)?);
        let query = self.win_arg(1)?;
        let output = self.win_arg(2)?;
        if output != 0 {
            self.write(output, &[0; 8])?;
        }
        let lifetime = PIN | UNCHANGED_REFCOUNT;
        if output == 0 || flags & !(lifetime | FROM_ADDRESS) != 0 || flags & lifetime == lifetime {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let handle = if flags & FROM_ADDRESS != 0 {
            self.modules.image_base(query).or_else(|| {
                self.apis
                    .route(query)
                    .and_then(|target| self.module_handle(&target.library))
            })
        } else {
            self.module_handle_from_name(query, wide)?
        };
        let Some(handle) = handle else {
            self.set_last_error(126)?;
            return Ok(0);
        };
        self.write(output, &handle.to_le_bytes())?;
        Ok(1)
    }

    /// 返回 guest 可见的模块路径，按字节或 WCHAR 计数并报告截断。
    fn module_filename(&mut self, wide: bool) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        let capacity = dword(self.win_arg(2)?) as usize;
        if capacity == 0 {
            self.set_last_error(122)?;
            return Ok(0);
        }
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let path = if handle == 0 {
            self.main_image()?
        } else if let Some(module) = self.modules.by_base(handle) {
            let name = module
                .path
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .unwrap_or(&module.name);
            if self.apis.native_directory(&module.name).is_some() {
                format!(r"{}\{name}", self.folder_path(Folder::System, false))
            } else {
                format!(r"C:\winemu\{name}")
            }
        } else if let Some(name) = self.apis.by_handle(handle) {
            format!(r"{}\{name}", self.folder_path(Folder::System, false))
        } else {
            self.set_last_error(6)?;
            return Ok(0);
        };
        let mut bytes = text_bytes(&path, wide);
        let width = if wide { 2 } else { 1 };
        let length = bytes.len() / width - 1;
        if capacity <= length {
            bytes.truncate(capacity * width);
            bytes[(capacity - 1) * width..].fill(0);
            self.set_last_error(122)?;
        }
        self.write(output, &bytes)?;
        Ok(length.min(capacity) as u64)
    }

    /// 在当前 Windows 调用上下文内装载 DLL 并执行其初始化。
    fn dll_from_guest(&mut self, name: &str, system_only: bool) -> Result<Effect, Error> {
        let host = self.apis.contract(name).unwrap_or(name).to_owned();
        if let Some(handle) = self.module_handle(&host) {
            return Ok(Effect::Return(handle));
        }
        let mut dirs = if system_only {
            self.apis.native_system32.iter().cloned().collect()
        } else {
            self.dirs.clone()
        };
        if let Some(parent) = (!system_only)
            .then_some(self.modules.main)
            .flatten()
            .and_then(|base| self.modules.by_base(base))
            .and_then(|module| module.path.as_deref())
            .and_then(std::path::Path::parent)
        {
            dirs.insert(0, parent.to_owned());
        }
        let Some(path) = find_dll(&dirs, &host)? else {
            self.set_last_error(126)?;
            return Ok(Effect::Return(0));
        };
        let bytes = read_pe(&path)?;
        let (module, pending) = match self.load_image(&host, Some(path.clone()), &bytes, None) {
            Ok(loaded) => loaded,
            Err(
                error
                @ (Error::Pe(_) | Error::DependencyImage { .. } | Error::MissingSymbol { .. }),
            ) => {
                // LoadLibrary 返回失败，让 guest 自己选择处理或使用可用的回退路径。
                let code = if matches!(error, Error::MissingSymbol { .. }) {
                    127
                } else {
                    193
                };
                self.set_last_error(code)?;
                log::warn!(target: "winemu.native.loader", "LoadLibrary {}: {error}", path.display());
                self.record(GuestEvent::ProviderStatus {
                    name: format!("loader!{host}"),
                    value: u64::from(code),
                });
                return Ok(Effect::Return(0));
            }
            Err(error) => return Err(error),
        };
        abi::return_to_caller(&mut self.cpu, module.base)?;
        self.begin_attach(&pending, None)?;
        Ok(Effect::Continue)
    }

    /// 创建 Win32 工作线程并回写可选的 TID。
    fn create_thread(&mut self) -> Result<u64, Error> {
        let stack_size = self.win_arg(1)?;
        let entry = self.win_arg(2)?;
        let parameter = self.win_arg(3)?;
        let flags = dword(self.win_arg(4)?);
        let out = self.win_arg(5)?;
        if flags & !0x1_0004 != 0 || stack_size > STACK_SIZE || entry == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let start = if flags & 4 == 0 {
            WorkerStart::Ready
        } else {
            WorkerStart::Suspended
        };
        let id = match self.spawn_worker(entry, &[parameter], start) {
            Ok(id) => id,
            Err(Error::AddressSpace) => {
                self.set_last_error(87)?;
                return Ok(0);
            }
            Err(error) => return Err(error),
        };
        if out != 0 {
            self.cpu.write(out, &id.to_le_bytes())?;
        }
        Ok(Scheduler::handle(id))
    }

    /// 建立 worker 栈、TEB 和初始上下文，保留当前线程的执行现场。
    fn spawn_worker(&mut self, entry: u64, args: &[u64], start: WorkerStart) -> Result<u32, Error> {
        let id = self
            .scheduler
            .next_id(|candidate| self.processes.virtual_id(candidate));
        if id - THREAD_ID >= 1024 {
            return Err(Error::AddressSpace);
        }
        let index = u64::from(id - THREAD_ID);
        let teb = TEB_ADDRESS + index * TEB_SIZE;
        let stack_base = STACK_BASE + index * STACK_SIZE * 2;
        let stack_top = stack_base + STACK_SIZE;
        self.cpu.map(teb, TEB_SIZE, Prot::READ | Prot::WRITE)?;
        self.cpu
            .map(stack_base, STACK_SIZE, Prot::READ | Prot::WRITE)?;
        Process::install_thread(
            self,
            ThreadArgs {
                teb,
                id,
                stack_base: stack_top,
                stack_limit: stack_base,
            },
        )?;
        self.install_thread_tls(id, teb)?;
        let parent = self.cpu.snapshot()?;
        self.cpu.fresh(teb)?;
        abi::frame(
            &mut self.cpu,
            abi::FrameArgs {
                address: entry,
                args,
                top: stack_top,
                limit: stack_base,
                return_address: RETURN_ADDRESS,
            },
        )?;
        let child = self.cpu.snapshot()?;
        self.cpu.restore(&parent)?;
        self.scheduler.add(id, teb, stack_top, child, start);
        self.thread_start.insert(id);
        self.record(GuestEvent::ThreadCreated(id));
        Ok(id)
    }

    /// 执行句柄相关的线程操作，等待时保存 API 入口上下文。
    fn thread_handle(&mut self, api: Builtin) -> Result<Effect, Error> {
        let handle = self.win_arg(0)?;
        if matches!(api, Builtin::CloseHandle)
            && (self.files.close(handle)
                || self.processes.close(handle)
                || self.sections.close(handle)
                || self.scheduler.objects.close(handle))
        {
            return Ok(Effect::Return(1));
        }
        if matches!(api, Builtin::WaitForSingleObject) && self.processes.is_signaled(handle) {
            return Ok(Effect::Return(0));
        }
        if matches!(api, Builtin::WaitForSingleObject) {
            if let Some(target) = self.scheduler.objects.wait_target(handle) {
                let id = match target {
                    Ok(id) => id,
                    Err(code) => {
                        self.set_last_error(code)?;
                        return Ok(Effect::Return(u64::from(u32::MAX)));
                    }
                };
                if let Some(value) = self.scheduler.objects.take(id, self.scheduler.current) {
                    return Ok(Effect::Return(value));
                }
                return self.wait_on(WaitTarget::Object(id));
            }
        }
        if matches!(api, Builtin::GetExitCodeThread) {
            if let Some(code) = self.processes.exit_code(handle, true) {
                self.write(self.win_arg(1)?, &code.to_le_bytes())?;
                return Ok(Effect::Return(1));
            }
        }
        let Some(id) = self.scheduler.thread_from_handle(handle) else {
            self.set_last_error(6)?;
            return Ok(Effect::Return(match api {
                Builtin::WaitForSingleObject | Builtin::ResumeThread => u64::from(u32::MAX),
                _ => 0,
            }));
        };
        let value = match api {
            Builtin::ResumeThread => self.scheduler.resume_thread(id),
            Builtin::CloseHandle => {
                self.scheduler.close(id);
                1
            }
            Builtin::GetExitCodeThread => {
                let out = self.win_arg(1)?;
                self.cpu.write(
                    out,
                    &self.scheduler.exit_code(id).unwrap_or(259).to_le_bytes(),
                )?;
                1
            }
            Builtin::WaitForSingleObject => {
                if self.scheduler.exit_code(id).is_some() {
                    0
                } else {
                    return self.wait_on(WaitTarget::Thread(id));
                }
            }
            _ => unreachable!("只在句柄 API 路由下调用"),
        };
        Ok(Effect::Return(value))
    }

    /// 同步对象尚未就绪时共用超时与调度语义。
    fn wait_on(&mut self, target: WaitTarget) -> Result<Effect, Error> {
        let timeout = dword(self.win_arg(1)?);
        if timeout == 0 {
            return Ok(Effect::Return(WAIT_TIMEOUT));
        }
        self.suspend(Some(Wait {
            target: Some(target),
            resume: WaitResume::Win32Return,
            deadline: (timeout != u32::MAX).then(|| self.scheduler.clock + u64::from(timeout)),
        }))?;
        Ok(Effect::Continue)
    }

    /// CreateFileA/W 打开显式挂载的只读文件。
    fn file_open(&mut self, wide: bool) -> Result<u64, Error> {
        let name = self.string(self.win_arg(0)?, wide)?;
        let access = dword(self.win_arg(1)?);
        let disposition = dword(self.win_arg(4)?);
        let flags = dword(self.win_arg(5)?);
        if access & 0x4000_0000 != 0 || disposition != 3 || flags & 0x4000_0000 != 0 {
            self.set_last_error(5)?;
            return Ok(u64::MAX);
        }
        if let Some(handle) = self.files.open(&name) {
            Ok(handle)
        } else {
            self.set_last_error(2)?;
            Ok(u64::MAX)
        }
    }

    /// 配置一块虚拟盘的容量并保留已挂载文件的占用。
    pub fn configure_volume(&mut self, name: &str, capacity: u64) -> Result<(), Error> {
        if !self.files.configure_volume(name, capacity) {
            return Err(Error::Input("虚拟盘名称无效，或容量小于已用空间"));
        }
        Ok(())
    }

    /// 报告实际配置的虚拟盘配额和挂载数据占用。
    fn disk_space(&mut self, wide: bool, geometry: bool) -> Result<u64, Error> {
        let pointer = self.win_arg(0)?;
        let directory = (pointer != 0)
            .then(|| self.string(pointer, wide))
            .transpose()?;
        match self.files.disk_space(directory.as_deref()) {
            Ok(Some((capacity, free))) => {
                if geometry {
                    // 磁盘几何按 512 字节扇区、4 KiB 簇报告，与 Ex 入口共用容量账本。
                    let clusters = |bytes| u32::try_from(bytes / 4096).unwrap_or(u32::MAX);
                    for (index, value) in [
                        (1, 8),
                        (2, 512),
                        (3, clusters(free)),
                        (4, clusters(capacity)),
                    ] {
                        let slot = self.win_arg(index)?;
                        if slot != 0 {
                            self.write(slot, &value.to_le_bytes())?;
                        }
                    }
                    return Ok(1);
                }
                for (index, value) in [(1, free), (2, capacity), (3, free)] {
                    let slot = self.win_arg(index)?;
                    if slot != 0 {
                        self.write(slot, &value.to_le_bytes())?;
                    }
                }
                Ok(1)
            }
            Ok(None) if geometry => {
                self.set_last_error(3)?;
                Ok(0)
            }
            Ok(None) => Err(Error::Input("未配置该 guest 盘的容量")),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 返回虚拟盘符到 NT 设备名的映射，所有条目以 MULTI_SZ 编码。
    fn query_dos_device(&mut self, wide: bool) -> Result<u64, Error> {
        let name = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        let capacity = dword(self.win_arg(2)?) as usize;
        let mut bytes = Vec::new();
        if name == 0 {
            let drives = self.files.logical_drives();
            for letter in b'A'..=b'Z' {
                if drives & (1 << (letter - b'A')) != 0 {
                    bytes.extend(text_bytes(&format!("{}:", char::from(letter)), wide));
                }
            }
        } else {
            let device = self.string(name, wide)?;
            let [letter, b':'] = *device.as_bytes() else {
                self.set_last_error(2)?;
                return Ok(0);
            };
            if self.files.drive_type(Some(&device)) != 3 {
                self.set_last_error(2)?;
                return Ok(0);
            }
            let index = letter.to_ascii_uppercase() - b'A' + 1;
            let target = format!(r"\Device\HarddiskVolume{index}");
            bytes.extend(text_bytes(&target, wide));
        }
        bytes.extend(text_bytes("", wide));
        let length = bytes.len() / if wide { 2 } else { 1 };
        if capacity < length {
            self.set_last_error(122)?;
            return Ok(0);
        }
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(output, &bytes)?;
        Ok(length as u64)
    }

    /// 解析 guest 的本地 DOS 路径并回写精确的文件名位置。
    fn full_path_name(&mut self, wide: bool) -> Result<u64, Error> {
        let source = self.win_arg(0)?;
        let capacity = dword(self.win_arg(1)?) as usize;
        let output = self.win_arg(2)?;
        let file_part = self.win_arg(3)?;
        if source == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let input = self.string(source, wide)?;
        let current = self.files.current_directory();
        let path = if let [letter, b':', ..] = *input.as_bytes() {
            let tail = &input[2..];
            if !letter.is_ascii_alphabetic() {
                None
            } else if tail.starts_with(['\\', '/']) {
                combine_path(None, Some(&input))
            } else if letter.eq_ignore_ascii_case(&current.as_bytes()[0]) {
                combine_path(Some(current), Some(tail))
            } else {
                combine_path(Some(&format!(r"{}:\", char::from(letter))), Some(tail))
            }
        } else if input.is_empty() {
            None
        } else {
            combine_path(Some(current), Some(&input))
        };
        let Some(mut path) = path else {
            self.set_last_error(123)?;
            return Ok(0);
        };
        if input.ends_with(['\\', '/']) && !path.ends_with('\\') {
            path.push('\\');
        }
        let bytes = text_bytes(&path, wide);
        let width = if wide { 2 } else { 1 };
        let length = bytes.len() / width;
        if capacity < length {
            return Ok(length as u64);
        }
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(output, &bytes)?;
        if file_part != 0 {
            let file = path
                .rfind('\\')
                .filter(|offset| offset + 1 < path.len())
                .map_or(0, |offset| {
                    output + (text_bytes(&path[..=offset], wide).len() - width) as u64
                });
            self.write(file_part, &file.to_le_bytes())?;
        }
        Ok((length - 1) as u64)
    }

    /// 按 Windows 两段调用约定返回固件表的大小或字节。
    fn firmware_table(&mut self) -> Result<u64, Error> {
        let table = match FirmwareTable::query(dword(self.win_arg(0)?), dword(self.win_arg(1)?)) {
            Ok(table) => table,
            Err(code) => {
                self.set_last_error(code)?;
                return Ok(0);
            }
        };
        let output = self.win_arg(2)?;
        let capacity = dword(self.win_arg(3)?);
        let required = table.required_size();
        if output != 0 {
            if capacity < required {
                self.set_last_error(122)?; // ERROR_INSUFFICIENT_BUFFER
            } else {
                self.write(output, &table.bytes())?;
            }
        }
        Ok(u64::from(required))
    }

    /// 从 guest 虚拟显示清单枚举适配器或者指定适配器下的显示器。
    fn display_device(&mut self) -> Result<u64, Error> {
        let name = self.win_arg(0)?;
        let index = dword(self.win_arg(1)?);
        let output = self.win_arg(2)?;
        let flags = dword(self.win_arg(3)?);
        if output == 0 || flags & !1 != 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let mut size = [0; 4];
        self.read(output, &mut size)?;
        if u32::from_le_bytes(size) as usize != size_of::<DisplayDevice>() {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let adapter = (name != 0).then(|| self.string(name, true)).transpose()?;
        let Some(device) = DisplayDevice::enumerate(adapter.as_deref(), index, flags & 1 != 0)
        else {
            return Ok(0);
        };
        self.write(output, device.as_bytes())?;
        Ok(1)
    }

    /// 返回当前输入区域的数量或把预装标识写入调用方数组。
    fn keyboard_layouts(&mut self) -> Result<u64, Error> {
        let capacity = i32::from_le_bytes(dword(self.win_arg(0)?).to_le_bytes());
        let output = self.win_arg(1)?;
        if capacity < 0 || (capacity > 0 && output == 0) {
            self.set_last_error(87)?;
            return Ok(0);
        }
        if capacity > 0 {
            self.write(output, &KEYBOARD_LAYOUT.to_le_bytes())?;
        }
        Ok(1)
    }

    /// 调度本地虚拟桌面的线程映射、打开和关闭。
    fn desktop_api(&mut self, api: Builtin) -> Result<u64, Error> {
        let argument = self.win_arg(0)?;
        let result = match api {
            Builtin::ThreadDesktop if self.scheduler.has_thread(dword(argument)) => {
                Ok(THREAD_DESKTOP)
            }
            Builtin::ThreadDesktop => Err(87),
            Builtin::OpenInputDesktop => {
                let inherit = dword(self.win_arg(1)?) != 0;
                let access = dword(self.win_arg(2)?);
                self.desktop.open(dword(argument), inherit, access)
            }
            Builtin::CloseDesktop if self.desktop.close(argument) => Ok(1),
            Builtin::CloseDesktop => Err(6),
            Builtin::UserObjectInfo => return self.user_object_info(argument),
            _ => unreachable!("桌面路由在入口限制 API 枚举"),
        };
        match result {
            Ok(value) => Ok(value),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 按字节长度将桌面的名称或者类型写入用户缓冲区。
    fn user_object_info(&mut self, handle: u64) -> Result<u64, Error> {
        let text = match self.desktop.information(handle, dword(self.win_arg(1)?)) {
            Ok(text) => text,
            Err(code) => {
                self.set_last_error(code)?;
                return Ok(0);
            }
        };
        let output = self.win_arg(2)?;
        let capacity = dword(self.win_arg(3)?);
        let length = self.win_arg(4)?;
        let bytes = text_bytes(text, true);
        let size = u32::try_from(bytes.len()).expect("guest 桌面元数据长度固定");
        if length != 0 {
            self.write(length, &size.to_le_bytes())?;
        }
        if output == 0 || capacity < size {
            self.set_last_error(122)?;
            return Ok(0);
        }
        self.write(output, &bytes)?;
        Ok(1)
    }

    /// 枚举 guest 自己的回环设备，并按 IP Helper 协议处理所需长度。
    fn adapter_addresses(&mut self) -> Result<u64, Error> {
        let output = self.win_arg(3)?;
        let length = self.win_arg(4)?;
        if self.win_arg(2)? != 0 || length == 0 {
            return Ok(87);
        }
        let inventory =
            match AdapterInventory::query(dword(self.win_arg(0)?), dword(self.win_arg(1)?)) {
                Ok(inventory) => inventory,
                Err(code) => return Ok(u64::from(code)),
            };
        let mut capacity = [0; 4];
        self.read(length, &mut capacity)?;
        let required = inventory.required_size();
        self.write(length, &required.to_le_bytes())?;
        if output == 0 || u32::from_le_bytes(capacity) < required {
            return Ok(111); // ERROR_BUFFER_OVERFLOW
        }
        output
            .checked_add(u64::from(required))
            .ok_or(Error::Input("适配器缓冲区地址超出范围"))?;
        self.write(output, &inventory.bytes(output))?;
        Ok(0)
    }

    /// 在 guest 的虚拟文件系统中新建目录。
    fn directory_create(&mut self, wide: bool) -> Result<u64, Error> {
        let pointer = self.win_arg(0)?;
        if pointer == 0 || self.win_arg(1)? != 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let path = self.string(pointer, wide)?;
        match self.files.create_directory(&path) {
            Ok(()) => Ok(1),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 从虚拟文件账本提供 Windows 文件属性。
    fn file_attributes(&mut self, wide: bool, extended: bool) -> Result<u64, Error> {
        let address = self.win_arg(0)?;
        let failure = if extended { 0 } else { u64::from(u32::MAX) };
        if address == 0 || (extended && (self.win_arg(1)? != 0 || self.win_arg(2)? == 0)) {
            self.set_last_error(87)?;
            return Ok(failure);
        }
        let name = self.string(address, wide)?;
        let Some(attributes) = self.files.attributes(&name) else {
            self.set_last_error(2)?;
            return Ok(failure);
        };
        if extended {
            self.write(self.win_arg(2)?, attributes.as_bytes())?;
            Ok(1)
        } else {
            Ok(u64::from(attributes.flags()))
        }
    }

    /// 按 Win32 文件搜索入口返回虚拟目录项。
    fn file_find(&mut self, api: Builtin) -> Result<u64, Error> {
        let first = self.win_arg(0)?;
        match api {
            Builtin::FileFind(extended) => {
                if extended
                    && (self.win_arg(1)? > 1
                        || self.win_arg(3)? != 0
                        || self.win_arg(4)? != 0
                        || self.win_arg(5)? & !2 != 0)
                {
                    self.set_last_error(87)?;
                    return Ok(u64::MAX);
                }
                let out = self.win_arg(if extended { 2 } else { 1 })?;
                if first == 0 || out == 0 {
                    self.set_last_error(87)?;
                    return Ok(u64::MAX);
                }
                let query = self.string(first, true)?;
                match self.files.find_first(&query) {
                    Ok((handle, data)) => {
                        self.write(out, data.as_bytes())?;
                        Ok(handle)
                    }
                    Err(code) => {
                        self.set_last_error(code)?;
                        Ok(u64::MAX)
                    }
                }
            }
            Builtin::FileFindNext => match self.files.find_next(first) {
                Ok(data) => {
                    self.write(self.win_arg(1)?, data.as_bytes())?;
                    Ok(1)
                }
                Err(code) => {
                    self.set_last_error(code)?;
                    Ok(0)
                }
            },
            Builtin::FileFindClose => {
                if self.files.find_close(first) {
                    Ok(1)
                } else {
                    self.set_last_error(6)?;
                    Ok(0)
                }
            }
            _ => unreachable!("文件搜索 API"),
        }
    }

    /// 同步文件 API 与虚拟标准输出共享同一套 Win32 参数投影。
    #[allow(clippy::too_many_lines, reason = "文件、管道和标准句柄的统一 API 路由")]
    fn file_api(&mut self, api: Builtin) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        match api {
            Builtin::StdHandle => {
                let stream = match dword(handle) {
                    0xffff_fff5 => 1,
                    0xffff_fff4 => 2,
                    0xffff_fff6 => return Ok(0),
                    _ => {
                        self.set_last_error(87)?;
                        return Ok(u64::MAX);
                    }
                };
                return Ok(0x3000_0000 + stream);
            }
            Builtin::FileRead => {
                let output = self.win_arg(1)?;
                let count = dword(self.win_arg(2)?);
                let transferred = self.win_arg(3)?;
                if transferred == 0 || self.win_arg(4)? != 0 {
                    self.set_last_error(87)?;
                    return Ok(0);
                }
                if let Some(result) = self.processes.pipe_read(handle, count) {
                    return match result {
                        Ok(bytes) => {
                            if !bytes.is_empty() {
                                self.cpu.write(output, &bytes)?;
                            }
                            self.cpu.write(
                                transferred,
                                &u32::try_from(bytes.len())
                                    .expect("DWORD 缓冲长度")
                                    .to_le_bytes(),
                            )?;
                            Ok(1)
                        }
                        Err(code) => {
                            self.cpu.write(transferred, &[0; 4])?;
                            self.set_last_error(code)?;
                            Ok(0)
                        }
                    };
                }
                if let Some(bytes) = self.files.read(handle, count) {
                    if !bytes.is_empty() {
                        self.cpu.write(output, bytes)?;
                    }
                    self.cpu.write(
                        transferred,
                        &u32::try_from(bytes.len())
                            .expect("DWORD 缓冲长度")
                            .to_le_bytes(),
                    )?;
                    return Ok(1);
                }
            }
            Builtin::FileSize => {
                if let Some(size) = self.files.size(handle) {
                    self.cpu.write(self.win_arg(1)?, &size.to_le_bytes())?;
                    return Ok(1);
                }
            }
            Builtin::FileSeek => {
                let offset = i64::from_le_bytes(self.win_arg(1)?.to_le_bytes());
                let out = self.win_arg(2)?;
                match self.files.seek(handle, offset, dword(self.win_arg(3)?)) {
                    Ok(position) => {
                        if out != 0 {
                            self.cpu.write(out, &position.to_le_bytes())?;
                        }
                        return Ok(1);
                    }
                    Err(code) => {
                        self.set_last_error(code)?;
                        return Ok(0);
                    }
                }
            }
            Builtin::FileWrite
                if (0x3000_0001..=0x3000_0002).contains(&handle)
                    || self.processes.is_pipe_writer(handle) =>
            {
                let count = dword(self.win_arg(2)?);
                let transferred = self.win_arg(3)?;
                if count > 1024 * 1024 || transferred == 0 || self.win_arg(4)? != 0 {
                    self.set_last_error(87)?;
                    return Ok(0);
                }
                let mut data = vec![0; count as usize];
                if count != 0 {
                    self.cpu.read(self.win_arg(1)?, &mut data)?;
                }
                if let Some(Err(code)) = self.processes.pipe_write(handle, &data) {
                    self.cpu.write(transferred, &[0; 4])?;
                    self.set_last_error(code)?;
                    return Ok(0);
                }
                self.cpu.write(transferred, &count.to_le_bytes())?;
                if !self.processes.is_pipe_writer(handle) {
                    self.record(GuestEvent::Output {
                        stream: dword(handle - 0x3000_0000),
                        data,
                    });
                }
                return Ok(1);
            }
            Builtin::FileWrite => {}
            _ => unreachable!("只派发本组合中的文件 API"),
        }
        self.set_last_error(6)?;
        Ok(0)
    }

    /// CRT 和 Win32 堆使用同一个 guest 内存管理器。
    fn heap_api(&mut self, api: Builtin) -> Result<u64, Error> {
        match api {
            Builtin::HeapSize | Builtin::HeapReAlloc => {
                let handle = self.win_arg(0)?;
                let address = self.win_arg(2)?;
                let Some(&size) = self
                    .heap_allocations
                    .get(&address)
                    .filter(|_| handle == PROCESS_HEAP)
                else {
                    return Ok(if matches!(api, Builtin::HeapSize) {
                        u64::MAX
                    } else {
                        0
                    });
                };
                if matches!(api, Builtin::HeapSize) {
                    return Ok(size);
                }
                self.resize_heap(
                    address,
                    size,
                    self.win_arg(3)?.max(1),
                    dword(self.win_arg(1)?),
                )
            }
            Builtin::Free | Builtin::HeapFree => {
                if matches!(api, Builtin::HeapFree) && self.win_arg(0)? != PROCESS_HEAP {
                    self.set_last_error(6)?;
                    return Ok(0);
                }
                let address = self.win_arg(if matches!(api, Builtin::Free) { 0 } else { 2 })?;
                if address != 0 {
                    self.release(address)?;
                }
                Ok(1)
            }
            _ => {
                let size = match api {
                    Builtin::Malloc => self.win_arg(0)?,
                    Builtin::Calloc => self.win_arg(0)?.saturating_mul(self.win_arg(1)?),
                    Builtin::HeapAlloc if self.win_arg(0)? == PROCESS_HEAP => self.win_arg(2)?,
                    _ => {
                        self.set_last_error(6)?;
                        return Ok(0);
                    }
                };
                let size = size.max(1);
                match self.allocate(size, Protection::ReadWrite) {
                    Ok(address) => {
                        if matches!(api, Builtin::HeapAlloc) {
                            self.heap_allocations.insert(address, size);
                        }
                        Ok(address)
                    }
                    Err(Error::MemoryRequest) => Ok(0),
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// 缩小堆块时保留地址。扩容时先成功拷贝到清零的新页，再释放旧块。
    fn resize_heap(&mut self, address: u64, old: u64, new: u64, flags: u32) -> Result<u64, Error> {
        const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;
        if new <= old {
            self.heap_allocations.insert(address, new);
            return Ok(address);
        }
        if flags & HEAP_REALLOC_IN_PLACE_ONLY != 0 {
            return Ok(0);
        }
        let target = match self.allocate(new, Protection::ReadWrite) {
            Ok(target) => target,
            Err(Error::MemoryRequest) => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut buffer = [0; PAGE_SIZE as usize];
        for offset in (0..old).step_by(buffer.len()) {
            let count = (old - offset).min(PAGE_SIZE) as usize;
            if let Err(error) = self
                .read(address + offset, &mut buffer[..count])
                .and_then(|()| self.write(target + offset, &buffer[..count]))
            {
                self.release(target)?;
                return Err(error);
            }
        }
        self.release(address)?;
        self.heap_allocations.insert(target, new);
        Ok(target)
    }

    /// 解析运行时自己的 Windows 安装目录和用户目录。
    fn folder_path(&self, folder: Folder, default: bool) -> String {
        let env = |key: &str, fallback: &str| {
            self.environment
                .get(key)
                .filter(|_| !default)
                .map_or_else(|| fallback.to_owned(), Clone::clone)
        };
        let profile = env("USERPROFILE", r"C:\Users\WinEmu");
        let windows = env("SYSTEMROOT", r"C:\Windows");
        match folder {
            Folder::Public => env("PUBLIC", r"C:\Users\Public"),
            Folder::ProgramData => env("PROGRAMDATA", r"C:\ProgramData"),
            Folder::ProgramFiles => env("PROGRAMFILES", r"C:\Program Files"),
            Folder::Profile => profile,
            Folder::Roaming => env("APPDATA", &format!(r"{profile}\AppData\Roaming")),
            Folder::Local => env("LOCALAPPDATA", &format!(r"{profile}\AppData\Local")),
            Folder::System => format!(r"{windows}\System32"),
            Folder::Windows => windows,
            Folder::Desktop => format!(r"{profile}\Desktop"),
            Folder::Documents => format!(r"{profile}\Documents"),
        }
    }

    /// PathCombine 和 PathAppend 共用 Windows 路径规整及 MAX_PATH 边界。
    fn shell_combine(&mut self, wide: bool, append: bool) -> Result<u64, Error> {
        let out = self.win_arg(0)?;
        if out == 0 {
            return Ok(0);
        }
        let text = |address| {
            (address != 0)
                .then(|| self.string(address, wide))
                .transpose()
        };
        let (directory, filename) = if append {
            (text(out)?, text(self.win_arg(1)?)?)
        } else {
            (text(self.win_arg(1)?)?, text(self.win_arg(2)?)?)
        };
        let directory = directory.as_deref().map(|path| {
            if append {
                path.strip_prefix("..\\")
                    .or_else(|| path.strip_prefix(".\\"))
                    .map_or_else(|| path.to_owned(), |rest| format!(r"\{rest}"))
            } else {
                path.to_owned()
            }
        });
        let result = combine_path(directory.as_deref(), filename.as_deref())
            .map(|path| text_bytes(&path, wide))
            .filter(|path| path.len() <= if wide { 520 } else { 260 });
        if let Some(bytes) = result {
            self.write(out, &bytes)?;
            Ok(out)
        } else {
            self.write(out, if wide { &[0, 0] } else { &[0] })?;
            Ok(0)
        }
    }

    /// 在原缓冲区删除文件名。没有可移除部分时保留输入。
    fn shell_remove_file_spec(&mut self, wide: bool) -> Result<u64, Error> {
        let output = self.win_arg(0)?;
        if output == 0 {
            return Ok(0);
        }
        let path = self.string(output, wide)?;
        let Some(parent) = remove_file_spec(&path) else {
            return Ok(0);
        };
        self.write(output, &text_bytes(parent, wide))?;
        Ok(1)
    }

    /// 返回模拟电脑自身的 `NetBIOS` 和 DNS 名称。
    fn computer_name(&mut self, wide: bool, extended: bool) -> Result<u64, Error> {
        let format = if extended { dword(self.win_arg(0)?) } else { 0 };
        let name = match format {
            0 | 4 => "WINEMU",
            1 | 3 | 5 | 7 => "winemu",
            2 | 6 => "",
            _ => {
                self.set_last_error(87)?;
                return Ok(0);
            }
        };
        let index = usize::from(extended);
        let output = self.win_arg(index)?;
        let length = self.win_arg(index + 1)?;
        self.write_account_name(
            output,
            length,
            &text_bytes(name, wide),
            wide,
            if extended { 234 } else { 111 },
            false,
        )
    }

    /// 机器名和用户名共用长度回写，保留各 Win32 入口约定的长度与错误码。
    fn write_account_name(
        &mut self,
        output: u64,
        length: u64,
        bytes: &[u8],
        wide: bool,
        insufficient: u32,
        include_nul: bool,
    ) -> Result<u64, Error> {
        if length == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let mut capacity = [0; 4];
        self.read(length, &mut capacity)?;
        let capacity = u32::from_le_bytes(capacity);
        let needed =
            u32::try_from(bytes.len() / if wide { 2 } else { 1 }).expect("名称长度为 DWORD");
        if output == 0 || capacity < needed {
            self.write(length, &needed.to_le_bytes())?;
            self.set_last_error(insufficient)?;
            return Ok(0);
        }
        self.write(output, bytes)?;
        self.write(length, &(needed - u32::from(!include_nul)).to_le_bytes())?;
        Ok(1)
    }

    /// 通过 Windows 目录 API 获取配置后的安装或系统目录。
    fn windows_directory(&mut self, folder: Folder, wide: bool) -> Result<u64, Error> {
        let output = self.win_arg(0)?;
        let capacity = u64::from(dword(self.win_arg(1)?));
        let bytes = text_bytes(&self.folder_path(folder, false), wide);
        let size = bytes.len() as u64 / if wide { 2 } else { 1 };
        if capacity < size {
            return Ok(size);
        }
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(output, &bytes)?;
        Ok(size - 1)
    }

    /// 回写固定的 Windows x64 guest 版本，支持 OSVERSIONINFO 与扩展结构。
    fn version_info(&mut self, wide: bool) -> Result<u64, Error> {
        let output = self.win_arg(0)?;
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let basic = if wide { 276 } else { 148 };
        let mut length = [0; 4];
        self.read(output, &mut length)?;
        let length = u32::from_le_bytes(length) as usize;
        if length != basic && length != basic + 8 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let mut data = [0; 284];
        // 固定工作站版本与当前原生系统库验收的 Windows 主版本一致。
        for (slot, value) in data[..20]
            .chunks_exact_mut(4)
            .zip([length as u32, 10, 0, 26100, 2])
        {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        data[basic + 6] = 1; // VER_NT_WORKSTATION
        self.write(output, &data[..length])?;
        Ok(1)
    }

    /// 使用同一虚拟目录模型生成 Known Folder 和旧版 CSIDL 的路径。
    fn shell_folder(&mut self, api: Builtin) -> Result<u64, Error> {
        let special = matches!(api, Builtin::SpecialFolder(_));
        let invalid = if special { 0 } else { 0x8007_0057 };
        let (folder, out, default, alloc, wide) = match api {
            Builtin::KnownFolder => {
                let out = self.win_arg(3)?;
                if out == 0 || self.win_arg(0)? == 0 || self.win_arg(2)? != 0 {
                    return Ok(invalid);
                }
                self.write(out, &[0; 8])?;
                let flags = dword(self.win_arg(1)?);
                if flags & !(0x0400 | 0x4000) != 0 {
                    return Ok(invalid);
                }
                let mut guid = [0; 16];
                self.read(self.win_arg(0)?, &mut guid)?;
                (
                    Folder::from_guid(guid),
                    out,
                    flags & 0x0400 != 0,
                    true,
                    true,
                )
            }
            Builtin::LegacyFolder(wide) => {
                let out = self.win_arg(4)?;
                let flags = self.win_arg(3)?;
                let id = dword(self.win_arg(1)?);
                if out == 0 || self.win_arg(2)? != 0 || flags > 1 || id & !0x80ff != 0 {
                    return Ok(invalid);
                }
                (Folder::from_csidl(id & 0xff), out, flags == 1, false, wide)
            }
            Builtin::SpecialFolder(wide) => {
                let out = self.win_arg(1)?;
                if out == 0 {
                    return Ok(invalid);
                }
                (
                    Folder::from_csidl(dword(self.win_arg(2)?)),
                    out,
                    false,
                    false,
                    wide,
                )
            }
            _ => unreachable!("目录查询 API"),
        };
        let Some(folder) = folder else {
            return Ok(invalid);
        };
        let path = self.folder_path(folder, default);
        let exists = if special && dword(self.win_arg(3)?) == 0 {
            self.files
                .attributes(&path)
                .is_some_and(|info| info.flags() & 0x10 != 0)
        } else {
            self.files.mount_directory(&path)
        };
        if !exists {
            return Ok(invalid);
        }
        let bytes = text_bytes(&path, wide);
        if alloc {
            let allocation = self.allocate(bytes.len() as u64, Protection::ReadWrite)?;
            self.write(allocation, &bytes)?;
            self.write(out, &allocation.to_le_bytes())?;
        } else {
            if bytes.len() > if wide { 520 } else { 260 } {
                return Ok(if special { 0 } else { 0x8007_007a });
            }
            self.write(out, &bytes)?;
        }
        Ok(u64::from(special))
    }

    /// GetEnvironmentVariableA/W 使用字符数作为缓冲区长度。
    fn getenv(&mut self, wide: bool) -> Result<u64, Error> {
        let key = self.string(self.win_arg(0)?, wide)?.to_uppercase();
        let Some(value) = self.environment.get(&key) else {
            self.set_last_error(203)?;
            return Ok(0);
        };
        let bytes = text_bytes(value, wide);
        let count = bytes.len() as u64 / if wide { 2 } else { 1 };
        if self.win_arg(2)? < count {
            return Ok(count);
        }
        self.cpu.write(self.win_arg(1)?, &bytes)?;
        Ok(count - 1)
    }

    /// 以当前 guest 环境生成独立的双 NUL 结尾块。
    fn environment_block(&mut self, wide: bool) -> Result<u64, Error> {
        let mut entries = String::new();
        for (name, value) in &self.environment {
            entries.push_str(name);
            entries.push('=');
            entries.push_str(value);
            entries.push('\0');
        }
        if entries.is_empty() {
            entries.push('\0');
        }
        let bytes = text_bytes(&entries, wide);
        let address = self.allocate(bytes.len() as u64, Protection::ReadWrite)?;
        self.cpu.write(address, &bytes)?;
        self.environment_blocks.insert(address, wide);
        Ok(address)
    }

    /// 释放由对应 A/W 环境块入口返回的快照。
    fn free_environment_block(&mut self, wide: bool) -> Result<u64, Error> {
        let address = self.win_arg(0)?;
        if self.environment_blocks.get(&address) != Some(&wide) {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.release(address)?;
        self.environment_blocks.remove(&address);
        Ok(1)
    }

    /// 将 SetEnvironmentVariableA/W 写入独立 guest 环境。
    fn setenv(&mut self, wide: bool) -> Result<u64, Error> {
        let name = self.string(self.win_arg(0)?, wide)?;
        let pointer = self.win_arg(1)?;
        let value = if pointer == 0 {
            None
        } else {
            Some(self.string(pointer, wide)?)
        };
        if self.set_environment(&name, value.as_deref()).is_err() {
            self.set_last_error(87)?;
            return Ok(0);
        }
        Ok(1)
    }

    /// Win32 虚拟内存 API 和 Python 共享同一份分配账本。
    fn virtual_memory(&mut self, api: Builtin) -> Result<u64, Error> {
        let address = self.win_arg(0)?;
        let size = self.win_arg(1)?;
        let flags = dword(self.win_arg(2)?);
        let result = (|| match api {
            Builtin::VirtualAlloc => {
                let protection = Protection::try_from(dword(self.win_arg(3)?))?;
                match (flags, address) {
                    (0x2000, _) => Ok(self.memory.reserve(&mut self.cpu, address, size, None)?),
                    (0x3000, _) | (0x1000, 0) => {
                        Ok(self
                            .memory
                            .reserve(&mut self.cpu, address, size, Some(protection))?)
                    }
                    (0x1000, _) => {
                        self.memory
                            .protect(&mut self.cpu, address, size, protection, true)?;
                        Ok(address & !(PAGE_SIZE - 1))
                    }
                    _ => Err(Error::MemoryRequest),
                }
            }
            Builtin::VirtualFree if flags == 0x8000 && size == 0 => {
                self.release(address).map(|()| 1)
            }
            Builtin::VirtualProtect => {
                let out = self.win_arg(3)?;
                if out == 0 {
                    return Err(Error::MemoryRequest);
                }
                let old = self.protect(address, size, Protection::try_from(flags)?)?;
                self.cpu.write(out, &(old as u32).to_le_bytes())?;
                Ok(1)
            }
            _ => Err(Error::MemoryRequest),
        })();
        match result {
            Err(Error::MemoryRequest) => {
                self.set_last_error(87)?;
                Ok(0)
            }
            other => other,
        }
    }

    /// `RegOpenKeyEx` 和 `RegCreateKeyEx` 的共同路径。
    fn registry_open(&mut self, wide: bool, create: bool) -> Result<u32, Error> {
        let root = self.win_arg(0)?;
        let subkey = self.win_arg(1)?;
        let path = if subkey == 0 {
            String::new()
        } else {
            self.string(subkey, wide)?
        };
        let out = self.win_arg(if create { 7 } else { 4 })?;
        if out == 0 {
            return Ok(87);
        }
        match self.registry.open(root, &path, create) {
            Ok((handle, new)) => {
                self.cpu.write(out, &handle.to_le_bytes())?;
                if create {
                    let disposition = self.win_arg(8)?;
                    if disposition != 0 {
                        let value = if new { 1_u32 } else { 2_u32 };
                        self.cpu.write(disposition, &value.to_le_bytes())?;
                    }
                }
                Ok(0)
            }
            Err(code) => Ok(code),
        }
    }

    /// `RegQueryValueEx` 返回值类型和必需长度，并处理缓冲区过小的状态。
    fn registry_query(&mut self, wide: bool) -> Result<u32, Error> {
        let handle = self.win_arg(0)?;
        let pointer = self.win_arg(1)?;
        let name = if pointer == 0 {
            String::new()
        } else {
            self.string(pointer, wide)?
        };
        let kind = self.win_arg(3)?;
        let out = self.win_arg(4)?;
        let length = self.win_arg(5)?;
        if out != 0 && length == 0 {
            return Ok(87);
        }
        let value = match self.registry.query(handle, &name) {
            Ok(value) => value,
            Err(code) => return Ok(code),
        };
        let bytes = if !wide && string_value(value.kind) {
            let chars = value
                .data
                .chunks_exact(2)
                .map(|part| u16::from_le_bytes([part[0], part[1]]))
                .collect::<Vec<_>>();
            String::from_utf16(&chars)
                .map_err(|_| Error::Input("注册表字符串不是有效 UTF-16"))?
                .into_bytes()
        } else {
            value.data.clone()
        };
        if kind != 0 {
            self.cpu.write(kind, &value.kind.to_le_bytes())?;
        }
        if length != 0 {
            let mut available = [0; 4];
            if out != 0 {
                self.cpu.read(length, &mut available)?;
            }
            let size =
                u32::try_from(bytes.len()).map_err(|_| Error::Input("注册表值超出 DWORD 长度"))?;
            self.cpu.write(length, &size.to_le_bytes())?;
            if out != 0 {
                if u32::from_le_bytes(available) < size {
                    return Ok(234);
                }
                self.cpu.write(out, &bytes)?;
            }
        }
        Ok(0)
    }

    /// `RegSetValueEx` 将 A 版字符串转换为注册表的 UTF-16LE 存储格式。
    fn registry_set(&mut self, wide: bool) -> Result<u32, Error> {
        let handle = self.win_arg(0)?;
        let pointer = self.win_arg(1)?;
        let name = if pointer == 0 {
            String::new()
        } else {
            self.string(pointer, wide)?
        };
        let kind = dword(self.win_arg(3)?);
        let size = dword(self.win_arg(5)?) as usize;
        if size > 16 * 1024 * 1024 || (wide && string_value(kind) && size % 2 != 0) {
            return Ok(87);
        }
        let mut data = vec![0; size];
        if size != 0 {
            self.cpu.read(self.win_arg(4)?, &mut data)?;
        }
        if !wide && string_value(kind) {
            let Ok(text) = std::str::from_utf8(&data) else {
                return Ok(87);
            };
            data = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        }
        Ok(self
            .registry
            .set(handle, &name, Value { data, kind })
            .err()
            .unwrap_or(0))
    }
}

/// 编码以 NUL 结束的 Windows API 字符串。
pub(crate) fn text_bytes(value: &str, wide: bool) -> Vec<u8> {
    if wide {
        value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        value.bytes().chain([0]).collect()
    }
}

/// `REG_SZ、REG_EXPAND_SZ` 和 `REG_MULTI_SZ` 有 A/W 编码投影。
fn string_value(kind: u32) -> bool {
    matches!(kind, 1 | 2 | 7)
}

/// 按 Win32 DWORD ABI 截取寄存器低位。
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn dword(value: u64) -> u32 {
    value as u32
}
