//! 从 guest 的延迟跳板按需解析导入。

use std::path::{Path, PathBuf};

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, FromZeros, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use crate::{
    Error, GuestEvent, GuestRuntime, Module, Symbol, abi,
    loader::{DelayBinding, module_name},
    windows::{Effect, dword},
};

/// ntdll 的 ANSI_STRING 和 UNICODE_STRING 共用这一 x64 头部。
#[derive(FromBytes, IntoBytes)]
#[repr(C)]
struct CountedString {
    length: U16,
    capacity: U16,
    padding: U32,
    buffer: U64,
}

impl GuestRuntime {
    /// 原版调用者查询已装载模块时，从实际映像表取得句柄。
    pub(super) fn native_module_handle(&mut self) -> Result<u64, Error> {
        let input = self.win_arg(2)?;
        let output = self.win_arg(3)?;
        if !self
            .cpu
            .allows_access(input, size_of::<CountedString>() as u64, Prot::READ)?
            || !self.cpu.allows_access(output, 8, Prot::WRITE)?
        {
            return Ok(0xc000_0005);
        }
        let mut string = CountedString::new_zeroed();
        self.read(input, string.as_mut_bytes())?;
        let length = string.length.get();
        if length == 0 || length % 2 != 0 || length > string.capacity.get() {
            return Ok(0xc000_000d);
        }
        let buffer = string.buffer.get();
        if !self
            .cpu
            .allows_access(buffer, u64::from(length), Prot::READ)?
        {
            return Ok(0xc000_0005);
        }
        let mut units = vec![[0; 2]; usize::from(length / 2)];
        self.read(buffer, units.as_flattened_mut())?;
        let units: Vec<_> = units.into_iter().map(u16::from_le_bytes).collect();
        let name = module_name(&String::from_utf16_lossy(&units));
        let Some(handle) = self.module_handle(&name) else {
            return Ok(0xc000_0135);
        };
        self.write(output, &handle.to_le_bytes())?;
        Ok(0)
    }

    /// ntdll 入口返回 NTSTATUS，并把与 Win32 查到的同一个地址写入输出槽。
    pub(super) fn native_proc_address(&mut self, extended: bool) -> Result<Effect, Error> {
        let output = self.win_arg(3)?;
        if extended && dword(self.win_arg(4)?) & !1 != 0 {
            return Ok(Effect::Return(0xc000_000d));
        }
        if !self.cpu.allows_access(output, 8, Prot::WRITE)? {
            return Ok(Effect::Return(0xc000_0005));
        }
        let input = self.win_arg(1)?;
        let symbol = if input == 0 {
            let Ok(ordinal) = u16::try_from(dword(self.win_arg(2)?)) else {
                return Ok(Effect::Return(0xc000_0138));
            };
            Symbol::Ordinal(ordinal)
        } else {
            let mut string = CountedString::new_zeroed();
            if !self
                .cpu
                .allows_access(input, size_of::<CountedString>() as u64, Prot::READ)?
            {
                return Ok(Effect::Return(0xc000_0005));
            }
            self.read(input, string.as_mut_bytes())?;
            let size = string.length.get();
            if size == 0 || size > string.capacity.get() {
                return Ok(Effect::Return(0xc000_000d));
            }
            let buffer = string.buffer.get();
            if !self
                .cpu
                .allows_access(buffer, u64::from(size), Prot::READ)?
            {
                return Ok(Effect::Return(0xc000_0005));
            }
            let mut bytes = vec![0; usize::from(size)];
            self.read(buffer, &mut bytes)?;
            Symbol::Name(String::from_utf8_lossy(&bytes).into_owned())
        };
        let handle = self.win_arg(0)?;
        let Some((address, pending)) = self.find_export_from_handle(handle, &symbol)? else {
            return Ok(Effect::Return(if matches!(symbol, Symbol::Ordinal(_)) {
                0xc000_0138
            } else {
                0xc000_0139
            }));
        };
        self.write(output, &address.to_le_bytes())?;
        if pending.is_empty() {
            return Ok(Effect::Return(0));
        }
        self.finish_export_load(0, pending, None)
    }

    /// 查询真实或虚拟 DLL 的导出，按需装载 PE 转发所指向的 DLL。
    pub(super) fn proc_address(&mut self) -> Result<Effect, Error> {
        let handle = self.win_arg(0)?;
        let pointer = self.win_arg(1)?;
        let symbol = match u16::try_from(pointer) {
            Ok(ordinal) => Symbol::Ordinal(ordinal),
            Err(_) => Symbol::Name(self.string(pointer, false)?),
        };
        if let Some((address, pending)) = self.find_export_from_handle(handle, &symbol)? {
            if pending.is_empty() {
                return Ok(Effect::Return(address));
            }
            return self.finish_export_load(address, pending, None);
        }
        self.set_last_error(127)?;
        Ok(Effect::Return(0))
    }

    /// 共享原生与 Win32 的导出及转发解析，按需返回待附加的映像。
    fn find_export_from_handle(
        &mut self,
        handle: u64,
        symbol: &Symbol,
    ) -> Result<Option<(u64, Vec<Module>)>, Error> {
        if let Some(name) = self
            .modules
            .by_base(handle)
            .map(|module| module.name.as_str())
            .or_else(|| self.apis.by_handle(handle))
        {
            match self.modules.resolve(&self.apis, name, symbol) {
                Ok(address) => return Ok(Some((address, Vec::new()))),
                Err(Error::MissingSymbol { library, .. }) if library != name => {
                    let name = name.to_owned();
                    let dirs = self.export_search_dirs(self.modules.by_base(handle));
                    match self.modules.load_export(
                        &mut self.cpu,
                        &self.apis,
                        &dirs,
                        None,
                        &name,
                        symbol,
                    ) {
                        Ok(found) => return Ok(Some(found)),
                        Err(Error::MissingSymbol { .. }) => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(Error::MissingSymbol { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// 实现系统延迟加载入口，复用 PE 解析结果和正常 DLL 初始化顺序。
    pub(super) fn resolve_delay_loaded_api(&mut self) -> Result<Effect, Error> {
        let base = self.win_arg(0)?;
        let descriptor = self.win_arg(1)?;
        let slot = self.win_arg(4)?;
        let flags = dword(self.win_arg(5)?);
        let (module, import, symbol) =
            self.modules
                .delay_import(base, descriptor, slot)
                .ok_or(Error::Input(
                    "ResolveDelayLoadedAPI 的映像、描述符或 IAT 槽无效",
                ))?;
        let importer = module.name.clone();
        let library = import.library.clone();
        let symbol = symbol.clone();
        let handle_slot = base + u64::from(import.module_handle);
        // Windows 系统 DLL 用此搜索标志限制延迟导入的来源目录。
        let dirs = match flags {
            0 => self.export_search_dirs(Some(module)),
            0x0800 => self.apis.native_system32.iter().cloned().collect(),
            _ => return Err(Error::Input("ResolveDelayLoadedAPI 使用了未支持的搜索标志")),
        };
        let (address, pending) = self
            .modules
            .load_export(
                &mut self.cpu,
                &self.apis,
                &dirs,
                Some(&importer),
                &library,
                &symbol,
            )
            .map_err(|source| Error::DelayImport {
                importer: importer.clone(),
                library: library.clone(),
                symbol,
                source: Box::new(source),
            })?;

        let name = module_name(&library);
        let host = self
            .apis
            .contract_for(&name, Some(&importer))
            .unwrap_or(&name);
        let handle = self
            .module_handle(host)
            .or_else(|| {
                self.apis
                    .route(address)
                    .and_then(|target| self.module_handle(&target.library))
            })
            .ok_or(Error::Input("延迟导入目标缺少模块句柄"))?;
        self.finish_export_load(
            address,
            pending,
            Some(DelayBinding {
                iat_slot: slot,
                handle_slot,
                address,
                handle,
            }),
        )
    }

    /// 运行时的 PE 导出解析沿用映像所在目录与显式授权搜索目录。
    fn export_search_dirs(&self, module: Option<&Module>) -> Vec<PathBuf> {
        let mut dirs = self.dirs.clone();
        if let Some(parent) = module
            .and_then(|module| module.path.as_deref())
            .and_then(Path::parent)
        {
            dirs.insert(0, parent.to_owned());
        }
        dirs
    }

    /// 挂接新发现的依赖，返回已初始化的入口并可选地发布延迟 IAT。
    fn finish_export_load(
        &mut self,
        return_value: u64,
        mut pending: Vec<Module>,
        binding: Option<DelayBinding>,
    ) -> Result<Effect, Error> {
        for dependency in &pending {
            self.record(GuestEvent::ModuleLoaded(dependency.clone()));
        }
        self.prepare_notifications(&mut pending)?;

        // 先建立返回上下文，待 TLS 和 DllMain 完成后再写入延迟 IAT。
        abi::return_to_caller(&mut self.cpu, return_value)?;
        self.begin_attach(&pending, binding)?;
        Ok(Effect::Continue)
    }
}
