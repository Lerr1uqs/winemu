//! 从 guest 的延迟跳板按需解析导入。

use std::path::{Path, PathBuf};

use crate::{
    Error, GuestEvent, GuestRuntime, Module, Symbol, abi,
    loader::{DelayBinding, module_name},
    windows::{Effect, dword},
};

impl GuestRuntime {
    /// 查询真实或虚拟 DLL 的导出，按需装载 PE 转发所指向的 DLL。
    pub(super) fn proc_address(&mut self) -> Result<Effect, Error> {
        let handle = self.win_arg(0)?;
        let pointer = self.win_arg(1)?;
        let symbol = match u16::try_from(pointer) {
            Ok(ordinal) => Symbol::Ordinal(ordinal),
            Err(_) => Symbol::Name(self.string(pointer, false)?),
        };
        if let Some(name) = self
            .modules
            .by_base(handle)
            .map(|module| module.name.as_str())
            .or_else(|| self.apis.by_handle(handle))
        {
            match self.modules.resolve(&self.apis, name, &symbol) {
                Ok(address) => return Ok(Effect::Return(address)),
                Err(Error::MissingSymbol { library, .. }) if library != name => {
                    let name = name.to_owned();
                    let dirs = self.export_search_dirs(self.modules.by_base(handle));
                    match self.modules.load_export(
                        &mut self.cpu,
                        &self.apis,
                        &dirs,
                        None,
                        &name,
                        &symbol,
                    ) {
                        Ok((address, pending)) => {
                            return self.finish_export_load(address, pending, None);
                        }
                        Err(Error::MissingSymbol { .. }) => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(Error::MissingSymbol { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        self.set_last_error(127)?;
        Ok(Effect::Return(0))
    }

    /// 实现系统延迟加载入口，复用 PE 解析结果和正常 DLL 初始化顺序。
    pub(super) fn resolve_delay_loaded_api(&mut self) -> Result<Effect, Error> {
        let base = self.win_arg(0)?;
        let descriptor = self.win_arg(1)?;
        let slot = self.win_arg(4)?;
        if dword(self.win_arg(5)?) != 0 {
            return Err(Error::Input("ResolveDelayLoadedAPI 的 Flags 必须为 0"));
        }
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
        let dirs = self.export_search_dirs(Some(module));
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
        address: u64,
        mut pending: Vec<Module>,
        binding: Option<DelayBinding>,
    ) -> Result<Effect, Error> {
        for dependency in &pending {
            self.record(GuestEvent::ModuleLoaded(dependency.clone()));
        }
        self.prepare_notifications(&mut pending)?;

        // 先建立返回上下文，待 TLS 和 DllMain 完成后再写入延迟 IAT。
        abi::return_to_caller(&mut self.cpu, address)?;
        self.begin_attach(&pending, binding)?;
        Ok(Effect::Continue)
    }
}
