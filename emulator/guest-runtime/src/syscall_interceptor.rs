//! 将实际 x64 syscall 的脚本停点接到当前 guest 的执行循环。

use std::{collections::btree_map::Entry, io, slice};

use winemu_kernel::syscall::{SyscallTable, set_syscall_argument};
use winemu_pe::Export;

use crate::{Error, GuestEvent, GuestRuntime, Image, Phase, Symbol, loader};

impl GuestRuntime {
    /// 解析映射中或匹配 System32 资产中的原版 syscall 编号。
    pub fn syscall_number(&self, library: &str, name: &str) -> Result<u32, Error> {
        if !matches!(library, "ntdll.dll" | "win32u.dll") {
            return Err(Error::Input("syscall 服务库必须是 ntdll.dll 或 win32u.dll"));
        }
        let symbol = Symbol::Name(name.to_owned());
        let missing = || Error::MissingSymbol {
            library: library.to_owned(),
            symbol: symbol.clone(),
        };
        if self.modules.handle(library).is_some() {
            let address = self
                .modules
                .direct_export(library, &symbol)
                .ok_or_else(missing)?;
            let mut thunk = [0; 8];
            self.cpu.read(address, &mut thunk)?;
            return Ok(SyscallTable::decode_service_number(&thunk)?);
        }
        // win32u 可在应用依赖初始化时才装载。注册阶段直接检查选定资产。
        let system32 = self
            .apis
            .native_system32
            .as_ref()
            .ok_or(Error::Input("syscall 服务需要已配置的 System32"))?;
        let path =
            loader::find_dll(slice::from_ref(system32), library)?.ok_or_else(|| Error::File {
                path: system32.join(library),
                source: io::ErrorKind::NotFound.into(),
            })?;
        let image = Image::parse(&loader::read_pe(&path)?)?;
        let Some(&Export::Address(rva)) = image.exports.get(&symbol) else {
            return Err(missing());
        };
        let thunk = image.sections.iter().find_map(|section| {
            let offset = rva.checked_sub(section.rva)? as usize;
            section.bytes.get(offset..offset + 8)
        });
        Ok(SyscallTable::decode_service_number(
            thunk.unwrap_or_default(),
        )?)
    }

    /// 向当前实例注册一个 syscall 脚本回调。
    pub fn intercept_syscall(&mut self, number: u32) -> Result<(), Error> {
        self.require_idle()?;
        *self.syscall_interceptors.entry(number).or_default() += 1;
        Ok(())
    }

    /// 按服务号移除当前实例的 syscall 拦截。
    pub fn remove_syscall_interceptor(&mut self, number: u32) -> Result<(), Error> {
        self.require_idle()?;
        if let Entry::Occupied(mut entry) = self.syscall_interceptors.entry(number) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
        Ok(())
    }

    /// 在 syscall 脚本停点更新一个 ABI 参数。
    pub fn change_syscall_argument(&mut self, index: usize, value: u64) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Syscall { .. }) {
            return Err(Error::Input("当前停点不是 syscall 拦截"));
        }
        Ok(set_syscall_argument(&mut self.cpu, index, value)?)
    }

    /// 恢复用户态并区分脚本替代结果与内置服务结果。
    pub fn complete_syscall_interceptor(
        &mut self,
        value: Option<u64>,
        service: Option<String>,
    ) -> Result<(), Error> {
        let Phase::Syscall { address, number } = self.phase else {
            return Err(Error::Input("当前没有待完成的 syscall 拦截"));
        };
        self.phase = Phase::Running;
        if let Some(value) = value {
            SyscallTable::resume(&mut self.cpu, address, value)?;
            let service = service.unwrap_or_else(|| format!("{number:#x}"));
            self.record(GuestEvent::SyscallIntercepted {
                address,
                service,
                value,
            });
            Ok(())
        } else {
            self.dispatch_syscall(address)
        }
    }
}
