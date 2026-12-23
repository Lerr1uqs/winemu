//! 当前 guest 进程的自省、映像路径和 Tool Help 快照。

use winemu_backend_unicorn::Prot;
use winemu_windows::{
    Builtin, PROCESS_ID,
    processes::{PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ},
    snapshot::{ProcessEntry, ProcessEntryArgs, Snapshot, ThreadEntry, ThreadEntryArgs},
};
use zerocopy::IntoBytes;

use crate::{
    Error, GuestRuntime,
    windows::{dword, text_bytes},
};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_PARTIAL_COPY: u32 = 299;

impl GuestRuntime {
    /// `OpenProcess` 仅查询 Windows 模型持有的自身进程。
    pub(crate) fn open_current_process(&mut self) -> Result<u64, Error> {
        let access = dword(self.win_arg(0)?);
        let pid = dword(self.win_arg(2)?);
        if pid != PROCESS_ID {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        Ok(self.processes.open_current(access))
    }

    /// 对当前 guest 进程句柄执行权限检查，返回准确的 Win32 失败原因。
    fn process_access(&mut self, handle: u64, required: u32) -> Result<bool, Error> {
        match self.processes.current_access(handle) {
            Some(access) if access & required != 0 => return Ok(true),
            Some(_) => self.set_last_error(ERROR_ACCESS_DENIED)?,
            None => self.set_last_error(ERROR_INVALID_HANDLE)?,
        }
        Ok(false)
    }

    /// `ReadProcessMemory` 通过 guest CPU 读取实际可读的模拟地址。
    pub(crate) fn read_current_process(&mut self) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        if !self.process_access(handle, PROCESS_VM_READ)? {
            return Ok(0);
        }
        let source = self.win_arg(1)?;
        let output = self.win_arg(2)?;
        let size = self.win_arg(3)?;
        let bytes_read = self.win_arg(4)?;
        if size > 64 * 1024 * 1024 {
            return Err(Error::Input("单次读取 guest 进程最多 64 MiB"));
        }
        if bytes_read != 0 {
            self.write(bytes_read, &[0; 8])?;
        }
        if size == 0 {
            return Ok(1);
        }
        if output == 0 || !self.cpu.allows_access(source, size, Prot::READ)? {
            self.set_last_error(ERROR_PARTIAL_COPY)?;
            return Ok(0);
        }
        let mut bytes = vec![0; usize::try_from(size).expect("读取长度已限制")];
        self.read(source, &mut bytes)?;
        self.write(output, &bytes)?;
        if bytes_read != 0 {
            self.write(bytes_read, &size.to_le_bytes())?;
        }
        Ok(1)
    }

    /// 枚举当前进程实际装载的 PE 基址。
    pub(crate) fn process_modules(&mut self) -> Result<u64, Error> {
        if !self.process_access(self.win_arg(0)?, PROCESS_QUERY_INFORMATION)? {
            return Ok(0);
        }
        let out = self.win_arg(1)?;
        let capacity = dword(self.win_arg(2)?);
        let needed = self.win_arg(3)?;
        if needed == 0 || (capacity >= 8 && out == 0) {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut modules = self.modules();
        modules.sort_unstable_by_key(|module| (module.is_dll, module.base));
        let bytes = u32::try_from(modules.len() * 8).map_err(|_| Error::AddressSpace)?;
        self.write(needed, &bytes.to_le_bytes())?;
        for (i, module) in modules.iter().take((capacity / 8) as usize).enumerate() {
            self.write(out + i as u64 * 8, &module.base.to_le_bytes())?;
        }
        Ok(1)
    }

    /// 获取虚拟进程的映像名。DLL-only 实例使用显式命令行描述其宿主程序。
    fn main_image(&self) -> Result<String, Error> {
        if let Some(main) = self
            .modules
            .main
            .and_then(|base| self.modules.by_base(base))
        {
            return Ok(format!(r"C:\winemu\{}", main.name));
        }
        let line = self.string(self.command_line[1], true)?;
        let line = line.trim_start();
        let name = if let Some(quoted) = line.strip_prefix('"') {
            quoted.split('"').next().unwrap_or("")
        } else {
            line.split_ascii_whitespace().next().unwrap_or("")
        };
        if name.is_empty() {
            return Ok(r"C:\winemu\winemu.exe".into());
        }
        if name.contains(['\\', '/', ':']) {
            Ok(name.to_owned())
        } else {
            Ok(format!(r"C:\winemu\{name}"))
        }
    }

    /// 返回 guest 视角的模块路径和缓冲区长度。
    pub(crate) fn process_image(&mut self, wide: bool) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let module = self.win_arg(1)?;
        let required = if module == 0 {
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION
        } else {
            PROCESS_QUERY_INFORMATION
        };
        if !self.process_access(handle, required)? {
            return Ok(0);
        }
        let output = self.win_arg(2)?;
        let capacity = dword(self.win_arg(3)?) as usize;
        if output == 0 || capacity == 0 {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let path = if module == 0 {
            self.main_image()?
        } else if let Some(module) = self.modules.by_base(module) {
            format!(r"C:\winemu\{}", module.name)
        } else {
            self.set_last_error(ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let bytes = text_bytes(&path, wide);
        let width = if wide { 2 } else { 1 };
        if bytes.len() / width <= capacity {
            self.write(output, &bytes)?;
            Ok((bytes.len() / width - 1) as u64)
        } else {
            self.write(output, &bytes[..(capacity - 1) * width])?;
            self.write(output + ((capacity - 1) * width) as u64, &[0; 2][..width])?;
            Ok(capacity as u64)
        }
    }

    /// 通过长度指针返回当前 guest 的完整 DOS 映像路径。
    pub(crate) fn process_full_image(&mut self, wide: bool) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        if !self.process_access(
            handle,
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        )? {
            return Ok(0);
        }
        let flags = dword(self.win_arg(1)?);
        if flags != 0 {
            return Err(Error::Input("进程映像查询当前支持 DOS 路径"));
        }
        let output = self.win_arg(2)?;
        let length = self.win_arg(3)?;
        if output == 0 || length == 0 {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut capacity = [0; 4];
        self.read(length, &mut capacity)?;
        let bytes = text_bytes(&self.main_image()?, wide);
        let length_required = u32::try_from(bytes.len() / if wide { 2 } else { 1 })
            .map_err(|_| Error::AddressSpace)?;
        if u32::from_le_bytes(capacity) < length_required {
            self.set_last_error(122)?;
            return Ok(0);
        }
        self.write(output, &bytes)?;
        self.write(length, &(length_required - 1).to_le_bytes())?;
        Ok(1)
    }

    /// 将自己的进程和活动线程冻为可枚举快照。
    pub(crate) fn toolhelp_snapshot(&mut self) -> Result<u64, Error> {
        let flags = dword(self.win_arg(0)?);
        if flags == 0 || flags & !(0x02 | 0x04) != 0 {
            return Err(Error::Input("Tool Help 当前支持进程和线程快照"));
        }
        let active = self.scheduler.active_tebs();
        let process = if flags & 2 != 0 {
            let image = self.main_image()?;
            let name = image.rsplit(['\\', '/']).next().unwrap_or(&image);
            Some(ProcessEntry::new(&ProcessEntryArgs {
                id: PROCESS_ID,
                threads: u32::try_from(active.len()).map_err(|_| Error::AddressSpace)?,
                image: name,
            }))
        } else {
            None
        };
        let threads = if flags & 4 != 0 {
            active
                .into_iter()
                .map(|(id, _)| {
                    ThreadEntry::new(&ThreadEntryArgs {
                        id,
                        process: PROCESS_ID,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(self.processes.snapshot(Snapshot::new(process, threads)))
    }

    /// 将当前枚举条目写到调用方提供的 Windows 结构体。
    pub(crate) fn snapshot_entry(&mut self, api: Builtin) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        let mut size = [0; 4];
        self.read(output, &mut size)?;
        let required = if matches!(api, Builtin::SnapshotProcess(_)) {
            size_of::<ProcessEntry>()
        } else {
            size_of::<ThreadEntry>()
        };
        if (u32::from_le_bytes(size) as usize) < required {
            self.set_last_error(24)?;
            return Ok(0);
        }
        let Some(snapshot) = self.processes.snapshot_mut(handle) else {
            self.set_last_error(ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let entry = match api {
            Builtin::SnapshotProcess(first) => snapshot.process(first).map(IntoBytes::as_bytes),
            Builtin::SnapshotThread(first) => snapshot.thread(first).map(IntoBytes::as_bytes),
            _ => unreachable!("快照枚举 API"),
        };
        if let Some(bytes) = entry {
            self.cpu.write(output, bytes)?;
            Ok(1)
        } else {
            self.set_last_error(ERROR_NO_MORE_FILES)?;
            Ok(0)
        }
    }
}
