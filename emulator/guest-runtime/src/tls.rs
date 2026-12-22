//! 按 PE 模块安装静态 TLS，为每个 guest 线程复制模板。

use std::collections::BTreeMap;

use winemu_pe::Tls;
use winemu_windows::Process;

use crate::{Error, GuestRuntime, Module, Protection};

const SLOTS: usize = 1024;

struct Slot {
    template: Vec<u8>,
    zero_fill: u32,
}

struct ThreadTls {
    vector: u64,
    blocks: Vec<u64>,
}

#[derive(Default)]
pub(crate) struct TlsState {
    slots: Vec<Slot>,
    threads: BTreeMap<u32, ThreadTls>,
}

impl GuestRuntime {
    /// 将模块的 _`tls_index` 写回 PE，并为当前所有宿主内的 guest 线程创建副本。
    pub(crate) fn add_module_tls(&mut self, module: &Module, tls: &Tls) -> Result<(), Error> {
        let index = u32::try_from(self.tls.slots.len()).map_err(|_| Error::AddressSpace)?;
        if index as usize >= SLOTS {
            return Err(Error::AddressSpace);
        }
        self.write(module.base + u64::from(tls.index), &index.to_le_bytes())?;
        self.tls.slots.push(Slot {
            template: tls.template.clone(),
            zero_fill: tls.zero_fill,
        });
        for (thread, teb) in self.scheduler.active_tebs() {
            self.install_thread_tls(thread, teb)?;
        }
        Ok(())
    }

    /// 按 TEB.ThreadLocalStoragePointer 发布模块 TLS 向量和模板。
    pub(crate) fn install_thread_tls(&mut self, id: u32, teb: u64) -> Result<(), Error> {
        if self.tls.slots.is_empty() {
            return Ok(());
        }
        if !self.tls.threads.contains_key(&id) {
            let vector = self.allocate(SLOTS as u64 * 8, Protection::ReadWrite)?;
            self.write(teb + Process::TLS_POINTER_OFFSET, &vector.to_le_bytes())?;
            self.tls.threads.insert(
                id,
                ThreadTls {
                    vector,
                    blocks: Vec::new(),
                },
            );
        }
        let installed = self.tls.threads[&id].blocks.len();
        for index in installed..self.tls.slots.len() {
            let slot = &self.tls.slots[index];
            let size = (slot.template.len() as u64 + u64::from(slot.zero_fill)).max(1);
            let block = self
                .memory
                .reserve(&mut self.cpu, 0, size, Some(Protection::ReadWrite))?;
            self.cpu.write(block, &slot.template)?;
            let thread = self.tls.threads.get_mut(&id).expect("已安装 TLS 向量");
            self.cpu
                .write(thread.vector + index as u64 * 8, &block.to_le_bytes())?;
            thread.blocks.push(block);
        }
        Ok(())
    }

    /// 释放结束线程的 TLS 模板和指针向量。
    pub(crate) fn release_thread_tls(&mut self, id: u32) -> Result<(), Error> {
        if let Some(tls) = self.tls.threads.remove(&id) {
            for block in tls.blocks {
                self.release(block)?;
            }
            self.release(tls.vector)?;
        }
        Ok(())
    }
}
