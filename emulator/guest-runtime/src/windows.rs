//! Win32 API 注册表及其与 guest ABI 的装配。

pub(crate) mod apiset;
mod builtin;
pub(crate) mod com;
mod firmware;
mod network;
mod shell;
pub(crate) mod ui;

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
    system::{MemoryStatus, SystemInfo, SystemInfoArgs, TimeZoneInformation},
};
use zerocopy::IntoBytes;

use winemu_backend_unicorn::Prot;
use winemu_kernel::{PROCESS_ID, Process, TEB_ADDRESS, THREAD_ID, ThreadArgs, registry::Value};
use winemu_pe::{PAGE_SIZE, Symbol};

use crate::{
    Error, GuestEvent, GuestRuntime, Protection, RETURN_ADDRESS, RegistryValue, STACK_BASE,
    STACK_SIZE, TEB_SIZE, TRAP_BASE, TRAP_SIZE, abi,
    loader::{find_dll, is_contract, module_name, read_pe},
    scheduler::{Scheduler, WAIT_TIMEOUT, Wait},
};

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
                        | "RtlAllocateHeap"
                        | "RtlFreeHeap"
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
            Builtin::KnownFolder | Builtin::LegacyFolder(_) => self.shell_folder(api)?,
            Builtin::ShellCombine(wide) => self.shell_combine(wide)?,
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
            Builtin::ShellExists(wide) => {
                let address = self.win_arg(0)?;
                u64::from(
                    address != 0
                        && self
                            .files
                            .attributes(&self.string(address, wide)?)
                            .is_some(),
                )
            }
            Builtin::FileAttributes(wide) => self.file_attributes(wide, false)?,
            Builtin::FileAttributesEx(wide) => self.file_attributes(wide, true)?,
            Builtin::DirectoryCreate(wide) => self.directory_create(wide)?,
            Builtin::DiskSpace(wide) => self.disk_space(wide)?,
            Builtin::FirmwareTable => self.firmware_table()?,
            Builtin::DisplayDevices => self.display_device()?,
            Builtin::KeyboardLayouts => self.keyboard_layouts()?,
            Builtin::AdapterAddresses => self.adapter_addresses()?,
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
            Builtin::ComputerName(wide) => self.computer_name(wide)?,
            Builtin::WindowsDirectory(wide) => self.windows_directory(Folder::Windows, wide)?,
            Builtin::SystemDirectory(wide) => self.windows_directory(Folder::System, wide)?,
            Builtin::TimeZoneInformation => {
                self.write(self.win_arg(0)?, TimeZoneInformation::utc().as_bytes())?;
                0
            }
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
            Builtin::ComInitialize => {
                let reserved = self.win_arg(0)?;
                let flags = dword(self.win_arg(1)?);
                u64::from(
                    self.apartments
                        .initialize(self.scheduler.current, reserved, flags),
                )
            }
            Builtin::ComUninitialize => {
                self.apartments.uninitialize(self.scheduler.current);
                0
            }
            Builtin::ThreadId => u64::from(self.scheduler.current),
            Builtin::LastError => u64::from(self.last_error()?),
            Builtin::SetLastError => {
                self.set_last_error(dword(self.win_arg(0)?))?;
                0
            }
            Builtin::ModuleHandleAnsi | Builtin::ModuleHandleWide => {
                let pointer = self.win_arg(0)?;
                let handle = if pointer == 0 {
                    self.modules.main
                } else {
                    let name = module_name(
                        &self.string(pointer, matches!(api, Builtin::ModuleHandleWide))?,
                    );
                    self.module_handle(&name)
                };
                if handle.is_none() {
                    self.set_last_error(126)?;
                }
                handle.unwrap_or(0)
            }
            Builtin::ProcAddress => {
                let handle = self.win_arg(0)?;
                let pointer = self.win_arg(1)?;
                let symbol = match u16::try_from(pointer) {
                    Ok(ordinal) => Symbol::Ordinal(ordinal),
                    Err(_) => Symbol::Name(self.string(pointer, false)?),
                };
                let name = self
                    .modules
                    .by_base(handle)
                    .map(|module| module.name.as_str())
                    .or_else(|| self.apis.by_handle(handle));
                match name.map(|name| self.modules.resolve(&self.apis, name, &symbol)) {
                    Some(Ok(address)) => address,
                    Some(Err(Error::MissingSymbol { .. })) | None => {
                        self.set_last_error(127)?;
                        0
                    }
                    Some(Err(error)) => return Err(error),
                }
            }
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
                        at_win32_entry: true,
                    }))?;
                }
                return Ok(Effect::Continue);
            }
            Builtin::TickCount => self.scheduler.clock,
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
            Builtin::ProcessHeap => 0x4000_0001,
            Builtin::HeapAlloc
            | Builtin::HeapFree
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
        let (module, pending) = self.load_image(&host, Some(path), &bytes, None)?;
        abi::return_to_caller(&mut self.cpu, module.base)?;
        self.begin_attach(&pending)?;
        Ok(Effect::Continue)
    }

    /// 建立 worker 栈、TEB 和局部上下文。父线程在同一个 API 停点恢复。
    fn create_thread(&mut self) -> Result<u64, Error> {
        let stack_size = self.win_arg(1)?;
        let entry = self.win_arg(2)?;
        let parameter = self.win_arg(3)?;
        let flags = dword(self.win_arg(4)?);
        let out = self.win_arg(5)?;
        let id = self
            .scheduler
            .next_id(|candidate| self.processes.virtual_id(candidate));
        if flags & !0x1_0004 != 0 || stack_size > STACK_SIZE || entry == 0 || id - THREAD_ID >= 1024
        {
            self.set_last_error(87)?;
            return Ok(0);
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
                args: &[parameter],
                top: stack_top,
                limit: stack_base,
                return_address: RETURN_ADDRESS,
            },
        )?;
        let child = self.cpu.snapshot()?;
        self.cpu.restore(&parent)?;
        self.scheduler
            .add(id, teb, stack_top, child, flags & 4 != 0);
        self.thread_start.insert(id);
        self.record(GuestEvent::ThreadCreated(id));
        if out != 0 {
            self.cpu.write(out, &id.to_le_bytes())?;
        }
        Ok(Scheduler::handle(id))
    }

    /// 执行句柄相关的线程操作，等待时保存 API 入口上下文。
    fn thread_handle(&mut self, api: Builtin) -> Result<Effect, Error> {
        let handle = self.win_arg(0)?;
        if matches!(api, Builtin::CloseHandle)
            && (self.files.close(handle) || self.processes.close(handle))
        {
            return Ok(Effect::Return(1));
        }
        if matches!(api, Builtin::WaitForSingleObject) && self.processes.is_signaled(handle) {
            return Ok(Effect::Return(0));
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
                let timeout = dword(self.win_arg(1)?);
                if self.scheduler.exit_code(id).is_some() {
                    0
                } else if timeout == 0 {
                    WAIT_TIMEOUT
                } else {
                    self.suspend(Some(Wait {
                        target: Some(id),
                        at_win32_entry: true,
                        deadline: (timeout != u32::MAX)
                            .then(|| self.scheduler.clock + u64::from(timeout)),
                    }))?;
                    return Ok(Effect::Continue);
                }
            }
            _ => unreachable!("只在句柄 API 路由下调用"),
        };
        Ok(Effect::Return(value))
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
    fn disk_space(&mut self, wide: bool) -> Result<u64, Error> {
        let pointer = self.win_arg(0)?;
        let directory = (pointer != 0)
            .then(|| self.string(pointer, wide))
            .transpose()?;
        match self.files.disk_space(directory.as_deref()) {
            Ok(Some((capacity, free))) => {
                for (index, value) in [(1, free), (2, capacity), (3, free)] {
                    let slot = self.win_arg(index)?;
                    if slot != 0 {
                        self.write(slot, &value.to_le_bytes())?;
                    }
                }
                Ok(1)
            }
            Ok(None) => Err(Error::Input("未配置该 guest 盘的容量")),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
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
            Builtin::Free | Builtin::HeapFree => {
                if matches!(api, Builtin::HeapFree) && self.win_arg(0)? != 0x4000_0001 {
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
                    Builtin::HeapAlloc if self.win_arg(0)? == 0x4000_0001 => self.win_arg(2)?,
                    _ => {
                        self.set_last_error(6)?;
                        return Ok(0);
                    }
                };
                match self.allocate(size.max(1), Protection::ReadWrite) {
                    Err(Error::MemoryRequest) => Ok(0),
                    other => other,
                }
            }
        }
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

    /// 投影 `PathCombine` 的虚拟字符串操作。
    fn shell_combine(&mut self, wide: bool) -> Result<u64, Error> {
        let out = self.win_arg(0)?;
        if out == 0 {
            return Ok(0);
        }
        let text = |address| {
            (address != 0)
                .then(|| self.string(address, wide))
                .transpose()
        };
        let directory = text(self.win_arg(1)?)?;
        let filename = text(self.win_arg(2)?)?;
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
    fn computer_name(&mut self, wide: bool) -> Result<u64, Error> {
        let name = match dword(self.win_arg(0)?) {
            0 | 4 => "WINEMU",
            1 | 3 | 5 | 7 => "winemu",
            2 | 6 => "",
            _ => {
                self.set_last_error(87)?;
                return Ok(0);
            }
        };
        let output = self.win_arg(1)?;
        let length = self.win_arg(2)?;
        let mut bytes = [0; 4];
        self.read(length, &mut bytes)?;
        let capacity = u32::from_le_bytes(bytes);
        let needed = u32::try_from(name.len() + 1).expect("固定的 guest 电脑名称");
        if output == 0 || capacity < needed {
            self.write(length, &needed.to_le_bytes())?;
            self.set_last_error(234)?;
            return Ok(0);
        }
        self.write(output, &text_bytes(name, wide))?;
        self.write(length, &(needed - 1).to_le_bytes())?;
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

    /// 使用同一虚拟目录模型生成 Known Folder 和旧版 CSIDL 的路径。
    fn shell_folder(&mut self, api: Builtin) -> Result<u64, Error> {
        const INVALID: u64 = 0x8007_0057;
        let (folder, out, default, alloc, wide) = match api {
            Builtin::KnownFolder => {
                let out = self.win_arg(3)?;
                if out == 0 || self.win_arg(0)? == 0 || self.win_arg(2)? != 0 {
                    return Ok(INVALID);
                }
                self.write(out, &[0; 8])?;
                let flags = dword(self.win_arg(1)?);
                if flags & !(0x0400 | 0x4000) != 0 {
                    return Ok(INVALID);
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
                if out == 0 || self.win_arg(2)? != 0 || flags > 1 || id > 0xff {
                    return Ok(INVALID);
                }
                (Folder::from_csidl(id), out, flags == 1, false, wide)
            }
            _ => unreachable!("目录查询 API"),
        };
        let Some(folder) = folder else {
            return Ok(INVALID);
        };
        let path = self.folder_path(folder, default);
        if !self.files.mount_directory(&path) {
            return Ok(INVALID);
        }
        let bytes = text_bytes(&path, wide);
        if alloc {
            let allocation = self.allocate(bytes.len() as u64, Protection::ReadWrite)?;
            self.write(allocation, &bytes)?;
            self.write(out, &allocation.to_le_bytes())?;
        } else {
            if bytes.len() > if wide { 520 } else { 260 } {
                return Ok(0x8007_007a);
            }
            self.write(out, &bytes)?;
        }
        Ok(0)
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
