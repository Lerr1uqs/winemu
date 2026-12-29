//! guest 自省、虚拟进程清单、映像路径和 Tool Help 快照。

use winemu_backend_unicorn::Prot;
use winemu_kernel::{
    PROCESS_ID,
    processes::{PROCESS_QUERY, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, VirtualProcess},
    snapshot::{ProcessEntry, ProcessEntryArgs, Snapshot, ThreadEntry, ThreadEntryArgs},
};
use zerocopy::IntoBytes;

use crate::{
    Error, GuestRuntime,
    windows::{Builtin, dword, text_bytes},
};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_PARTIAL_COPY: u32 = 299;

impl GuestRuntime {
    /// 替换脚本配置的进程清单，实际 guest 自身仍由调度器维护。
    pub fn configure_processes(&mut self, processes: Vec<VirtualProcess>) -> Result<(), Error> {
        self.require_idle()?;
        self.processes
            .configure_virtual(processes, |id| self.scheduler.owns_thread_id(id))
            .map_err(Error::Input)
    }

    /// `OpenProcess` 打开实际 guest 或已配置的只读虚拟进程。
    pub(crate) fn open_process(&mut self) -> Result<u64, Error> {
        let access = dword(self.win_arg(0)?);
        let pid = dword(self.win_arg(2)?);
        if pid == PROCESS_ID {
            return Ok(self.processes.open_current(access));
        }
        match self.processes.open_virtual(pid, access) {
            Ok(handle) => Ok(handle),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 返回只读进程视图所关联的 guest PID。
    pub(crate) fn process_handle_id(&mut self) -> Result<u64, Error> {
        match self.processes.process_id(self.win_arg(0)?) {
            Ok(pid) => Ok(u64::from(pid)),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 按 PSAPI 语义写入实际装得下的 PID，长度以字节返回。
    pub(crate) fn enum_processes(&mut self) -> Result<u64, Error> {
        let output = self.win_arg(0)?;
        let capacity = dword(self.win_arg(1)?);
        let length = self.win_arg(2)?;
        if length == 0 || (capacity >= 4 && output == 0) {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let pids = std::iter::once(PROCESS_ID).chain(
            self.processes
                .virtual_processes()
                .map(|process| process.pid),
        );
        let bytes: Vec<u8> = pids
            .take((capacity / 4) as usize)
            .flat_map(u32::to_le_bytes)
            .collect();
        if !bytes.is_empty() {
            self.write(output, &bytes)?;
        }
        let written = u32::try_from(bytes.len()).map_err(|_| Error::AddressSpace)?;
        self.write(length, &written.to_le_bytes())?;
        Ok(1)
    }

    /// 对当前 guest 进程句柄执行权限检查，返回准确的 Win32 失败原因。
    fn process_access(&mut self, handle: u64, required: u32) -> Result<bool, Error> {
        match self.processes.query_view(handle) {
            Some((access, None)) if access & required != 0 => return Ok(true),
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
    pub(crate) fn main_image(&self) -> Result<String, Error> {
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

    /// 从进程查询句柄取完整映像路径，虚拟进程使用脚本配置的路径。
    fn image_for_handle(&mut self, handle: u64) -> Result<Option<String>, Error> {
        match self.processes.query_view(handle) {
            Some((access, process)) if access & PROCESS_QUERY != 0 => {
                return match process {
                    Some(process) => Ok(Some(process.image_path.clone())),
                    None => self.main_image().map(Some),
                };
            }
            Some(_) => self.set_last_error(ERROR_ACCESS_DENIED)?,
            None => self.set_last_error(ERROR_INVALID_HANDLE)?,
        }
        Ok(None)
    }

    /// 返回 guest 视角的模块路径和缓冲区长度。
    pub(crate) fn process_image(&mut self, wide: bool) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let module = self.win_arg(1)?;
        let path = if module == 0 {
            let Some(path) = self.image_for_handle(handle)? else {
                return Ok(0);
            };
            path
        } else {
            if !self.process_access(handle, PROCESS_QUERY_INFORMATION)? {
                return Ok(0);
            }
            let Some(module) = self.modules.by_base(module) else {
                self.set_last_error(ERROR_INVALID_HANDLE)?;
                return Ok(0);
            };
            format!(r"C:\winemu\{}", module.name)
        };
        let output = self.win_arg(2)?;
        let capacity = dword(self.win_arg(3)?) as usize;
        if output == 0 || capacity == 0 {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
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

    /// 通过长度指针返回已打开进程的完整 DOS 映像路径。
    pub(crate) fn process_full_image(&mut self, wide: bool) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let Some(path) = self.image_for_handle(handle)? else {
            return Ok(0);
        };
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
        let bytes = text_bytes(&path, wide);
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

    /// 冻结实际 guest 与脚本配置的进程、线程，分别维护枚举游标。
    pub(crate) fn toolhelp_snapshot(&mut self) -> Result<u64, Error> {
        let flags = dword(self.win_arg(0)?);
        if flags == 0 || flags & !(0x02 | 0x04) != 0 {
            return Err(Error::Input("Tool Help 当前支持进程和线程快照"));
        }
        let active = self.scheduler.active_tebs();
        let mut processes = Vec::new();
        if flags & 2 != 0 {
            let image = self.main_image()?;
            let name = image.rsplit(['\\', '/']).next().unwrap_or(&image);
            processes.push(ProcessEntry::new(&ProcessEntryArgs {
                id: PROCESS_ID,
                parent_id: 0,
                threads: u32::try_from(active.len()).map_err(|_| Error::AddressSpace)?,
                image: name,
            }));
            for process in self.processes.virtual_processes() {
                processes.push(ProcessEntry::new(&ProcessEntryArgs {
                    id: process.pid,
                    parent_id: process.parent_pid,
                    threads: u32::try_from(process.thread_ids.len())
                        .map_err(|_| Error::AddressSpace)?,
                    image: process.image_name(),
                }));
            }
        }
        let mut threads = Vec::new();
        if flags & 4 != 0 {
            threads.extend(active.into_iter().map(|(id, _)| {
                ThreadEntry::new(&ThreadEntryArgs {
                    id,
                    process: PROCESS_ID,
                })
            }));
            for process in self.processes.virtual_processes() {
                threads.extend(process.thread_ids.iter().map(|&id| {
                    ThreadEntry::new(&ThreadEntryArgs {
                        id,
                        process: process.pid,
                    })
                }));
            }
        }
        Ok(self.processes.snapshot(Snapshot::new(processes, threads)))
    }

    /// 将当前枚举条目写到调用方提供的 Windows 结构体。
    pub(crate) fn snapshot_entry(&mut self, api: Builtin) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        if output == 0 {
            self.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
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
