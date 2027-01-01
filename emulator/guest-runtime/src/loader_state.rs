//! 从实际映像账本发布可供原版 ntdll 和系统 DLL 遍历的 PEB.Ldr。

use winemu_kernel::{LoaderImage, LoaderOrder, Process};

use crate::{Error, GuestRuntime, Module, Protection};

impl GuestRuntime {
    /// 保持映像记录和名称地址稳定，并在新装载批次加入三个加载器列表。
    pub(crate) fn publish_loader_images(&mut self, pending: &[Module]) -> Result<(), Error> {
        let mut modules = self.modules.in_load_order();
        if modules.len() == self.loader_entries.len() {
            return Ok(());
        }
        for module in &modules {
            if self.loader_entries.contains_key(&module.base) {
                continue;
            }
            let encode = |name: &str| -> Result<(Vec<u8>, u16), Error> {
                let bytes: Vec<_> = name
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let size = u16::try_from(bytes.len())
                    .map_err(|_| Error::Input("模块路径超出 UNICODE_STRING 长度"))?;
                Ok((bytes, size - 2))
            };
            let (full, full_name_length) = encode(&self.guest_module_path(module))?;
            let (name, base_name_length) = encode(&module.name)?;
            let entry = self.allocate(
                Process::LOADER_ENTRY_SIZE + (full.len() + name.len()) as u64,
                Protection::ReadWrite,
            )?;
            let text = entry + Process::LOADER_ENTRY_SIZE;
            self.write(text, &full)?;
            self.write(text + full.len() as u64, &name)?;
            Process::write_loader_image(
                self,
                entry,
                LoaderImage {
                    base: module.base,
                    entry: module.entry.unwrap_or(0),
                    size: module.size,
                    full_name_length,
                    base_name_length,
                },
            )?;
            self.loader_entries.insert(module.base, entry);
        }

        // Windows 客户端会直接读取装载链的首项来取得当前进程的主映像名。
        let loader = self.loader_data;
        if let Some(index) = modules.iter().position(|module| !module.is_dll) {
            modules[..=index].rotate_right(1);
        }
        let load: Vec<_> = modules
            .iter()
            .map(|module| self.loader_entries[&module.base])
            .collect();
        modules.sort_unstable_by_key(|module| module.base);
        let memory: Vec<_> = modules
            .iter()
            .map(|module| self.loader_entries[&module.base])
            .collect();
        let mut initialization = std::mem::take(&mut self.loader_initialization_order);
        for module in pending.iter().filter(|module| module.is_dll) {
            let entry = self.loader_entries[&module.base];
            if !initialization.contains(&entry) {
                initialization.push(entry);
            }
        }
        Process::link_loader_images(self, loader, LoaderOrder::Load, &load)?;
        Process::link_loader_images(self, loader, LoaderOrder::Memory, &memory)?;
        Process::link_loader_images(self, loader, LoaderOrder::Initialize, &initialization)?;
        self.loader_initialization_order = initialization;
        Ok(())
    }
}
