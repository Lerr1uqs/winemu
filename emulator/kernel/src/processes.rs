//! Guest 内的进程清单、命令进程句柄和同步匿名管道。

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::{PROCESS_ID, snapshot::Snapshot};

pub const PROCESS_VM_READ: u32 = 0x10;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_QUERY: u32 = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;

pub const STDOUT: u64 = 0x3000_0001;
pub const STDERR: u64 = 0x3000_0002;

/// CreateProcessA/W 输出的 x64 `PROCESS_INFORMATION`。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct ProcessInformation {
    process: U64,
    thread: U64,
    process_id: U32,
    thread_id: U32,
}

/// 脚本配置的虚拟进程身份、映像和可枚举线程。
#[derive(Debug)]
pub struct VirtualProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: String,
    pub thread_ids: Vec<u32>,
}

impl VirtualProcess {
    /// Windows 快照中的映像名不含目录。
    #[must_use]
    pub fn image_name(&self) -> &str {
        self.image_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
    }
}

enum Handle {
    Process {
        id: u32,
        code: u32,
    },
    CurrentProcess(u32),
    VirtualProcess {
        process: Arc<VirtualProcess>,
        access: u32,
    },
    Token(u32),
    Snapshot(Box<Snapshot>),
    Thread {
        id: u32,
        code: u32,
    },
    Pipe {
        id: u64,
        write: bool,
        inheritable: bool,
    },
}

#[derive(Default)]
struct Pipe {
    buffer: VecDeque<u8>,
    read_open: bool,
    write_open: bool,
}

pub struct Processes {
    handles: BTreeMap<u64, Handle>,
    pipes: BTreeMap<u64, Pipe>,
    next_handle: u64,
    next_process: u32,
    inventory: BTreeMap<u32, Arc<VirtualProcess>>,
    virtual_ids: BTreeSet<u32>,
}

impl Default for Processes {
    /// 为进程和管道使用独立于线程与文件的句柄范围。
    fn default() -> Self {
        Self {
            handles: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_handle: 0x5000_0000,
            next_process: 0x8000,
            inventory: BTreeMap::new(),
            virtual_ids: BTreeSet::new(),
        }
    }
}

#[allow(clippy::missing_panics_doc, reason = "活跃句柄始终持有对应的管道")]
impl Processes {
    /// 发布一个可等待的已完成命令和其主线程。
    pub fn completed(&mut self, code: u32) -> ProcessInformation {
        while self.virtual_id(self.next_process) || self.virtual_id(self.next_process + 1) {
            self.next_process += 2;
        }
        let process_id = self.next_process;
        let process = self.insert(Handle::Process {
            id: process_id,
            code,
        });
        let thread = self.insert(Handle::Thread {
            id: process_id + 1,
            code,
        });
        self.next_process += 2;
        ProcessInformation {
            process: process.into(),
            thread: thread.into(),
            process_id: process_id.into(),
            thread_id: (process_id + 1).into(),
        }
    }

    /// 获取进程或主线程的退出码，句柄类型由对应 API 指定。
    #[must_use]
    pub fn exit_code(&self, handle: u64, thread: bool) -> Option<u32> {
        match self.handles.get(&handle)? {
            Handle::Process { code, .. } if !thread => Some(*code),
            Handle::CurrentProcess(access) | Handle::VirtualProcess { access, .. }
                if !thread && access & PROCESS_QUERY != 0 =>
            {
                Some(259)
            }
            Handle::Thread { code, .. } if thread => Some(*code),
            _ => None,
        }
    }

    /// 命令拦截以同步方式完成，已发布的进程和线程都可立即等待。
    #[must_use]
    pub fn is_signaled(&self, handle: u64) -> bool {
        matches!(
            self.handles.get(&handle),
            Some(Handle::Process { .. } | Handle::Thread { .. })
        )
    }

    /// 替换配置中的虚拟进程。打开的句柄继续引用打开时的进程元数据。
    ///
    /// # Errors
    /// PID、TID 必须非零且互不冲突，映像路径必须提供有效的文件名。
    pub fn configure_virtual(
        &mut self,
        processes: Vec<VirtualProcess>,
        guest_thread_exists: impl Fn(u32) -> bool,
    ) -> Result<(), &'static str> {
        let mut entries = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for process in processes {
            if process.image_name().is_empty() || process.image_path.contains('\0') {
                return Err("虚拟进程的映像路径必须含有文件名且不能包含 NUL");
            }
            for id in std::iter::once(process.pid).chain(process.thread_ids.iter().copied()) {
                if id == 0 || id == PROCESS_ID || guest_thread_exists(id) || !ids.insert(id)
                    || self.handles.values().any(|handle| matches!(handle,
                        Handle::Process { id: issued, .. } | Handle::Thread { id: issued, .. } if *issued == id))
                {
                    return Err("虚拟进程 PID/TID 必须非零、唯一且与现有 guest 对象不冲突");
                }
            }
            entries.insert(process.pid, Arc::new(process));
        }
        self.inventory = entries;
        self.virtual_ids = ids;
        Ok(())
    }

    /// 供实际 guest 线程与命令进程避开已经配置的虚拟编号。
    #[must_use]
    pub fn virtual_id(&self, id: u32) -> bool {
        self.virtual_ids.contains(&id)
    }

    /// 按固定 PID 顺序借出虚拟进程清单。
    pub fn virtual_processes(&self) -> impl Iterator<Item = &VirtualProcess> {
        self.inventory.values().map(Arc::as_ref)
    }

    /// 打开一个指向已知虚拟进程的查询句柄。
    ///
    /// # Errors
    /// 未配置的 PID 返回 87，超出查询权限的访问返回 5。
    pub fn open_virtual(&mut self, pid: u32, access: u32) -> Result<u64, u32> {
        let process = Arc::clone(self.inventory.get(&pid).ok_or(87_u32)?);
        if access & !PROCESS_QUERY != 0 {
            return Err(5);
        }
        Ok(self.insert(Handle::VirtualProcess { process, access }))
    }

    /// 返回模拟自身或虚拟进程的查询权限，以及虚拟进程数据。
    #[must_use]
    pub fn query_view(&self, handle: u64) -> Option<(u32, Option<&VirtualProcess>)> {
        if let Some(access) = self.current_access(handle) {
            return Some((access, None));
        }
        if let Handle::VirtualProcess { process, access } = self.handles.get(&handle)? {
            return Some((*access, Some(process)));
        }
        None
    }

    /// 从可查询的进程句柄取 PID，包括已完成的命令进程。
    ///
    /// # Errors
    /// 无效句柄返回 6，缺少查询权限返回 5。
    pub fn process_id(&self, handle: u64) -> Result<u32, u32> {
        if let Some((access, process)) = self.query_view(handle) {
            return if access & PROCESS_QUERY != 0 {
                Ok(process.map_or(PROCESS_ID, |process| process.pid))
            } else {
                Err(5)
            };
        }
        match self.handles.get(&handle) {
            Some(Handle::Process { id, .. }) => Ok(*id),
            _ => Err(6),
        }
    }

    /// 为模拟进程自身分配一个独立句柄。
    pub fn open_current(&mut self, access: u32) -> u64 {
        self.insert(Handle::CurrentProcess(access))
    }

    /// 返回当前 guest 进程句柄被授予的权限。
    #[must_use]
    pub fn current_access(&self, handle: u64) -> Option<u32> {
        if handle == u64::MAX {
            return Some(u32::MAX);
        }
        match self.handles.get(&handle)? {
            Handle::CurrentProcess(access) => Some(*access),
            _ => None,
        }
    }

    /// 在调用方持有进程查询权限时，打开当前 guest 的只读主令牌。
    pub fn open_token(&mut self, process: u64, access: u32) -> Result<u64, u32> {
        use crate::token::{READ_CONTROL, TOKEN_QUERY};
        let process_access = self.current_access(process).ok_or(6_u32)?;
        if process_access & PROCESS_QUERY == 0 || access & !(TOKEN_QUERY | READ_CONTROL) != 0 {
            return Err(5);
        }
        Ok(self.insert(Handle::Token(access)))
    }

    /// 检查句柄是否属于 guest 主令牌，并返回它允许的访问。
    #[must_use]
    pub fn token_access(&self, handle: u64) -> Option<u32> {
        match self.handles.get(&handle)? {
            Handle::Token(access) => Some(*access),
            _ => None,
        }
    }

    /// 发布快照并分配独立的可关闭句柄。
    pub fn snapshot(&mut self, data: Snapshot) -> u64 {
        self.insert(Handle::Snapshot(Box::new(data)))
    }

    /// 通过快照句柄获得内部枚举游标。
    pub fn snapshot_mut(&mut self, handle: u64) -> Option<&mut Snapshot> {
        match self.handles.get_mut(&handle)? {
            Handle::Snapshot(data) => Some(data),
            _ => None,
        }
    }

    /// 创建一对独立的匿名管道读写句柄。
    pub fn pipe(&mut self, inheritable: bool) -> (u64, u64) {
        let id = self.next_handle;
        let read = self.insert(Handle::Pipe {
            id,
            write: false,
            inheritable,
        });
        let write = self.insert(Handle::Pipe {
            id,
            write: true,
            inheritable,
        });
        self.pipes.insert(
            id,
            Pipe {
                buffer: VecDeque::new(),
                read_open: true,
                write_open: true,
            },
        );
        (read, write)
    }

    /// 修改管道句柄的继承位。
    pub fn set_inheritable(&mut self, handle: u64, value: bool) -> bool {
        if let Some(Handle::Pipe { inheritable, .. }) = self.handles.get_mut(&handle) {
            *inheritable = value;
            true
        } else {
            false
        }
    }

    /// 检查句柄能否用作子命令继承的写端。
    #[must_use]
    pub fn inherits_writer(&self, handle: u64) -> bool {
        matches!(handle, STDOUT | STDERR)
            || matches!(
                self.handles.get(&handle),
                Some(Handle::Pipe {
                    write: true,
                    inheritable: true,
                    ..
                }),
            )
    }

    /// 检查 guest 句柄是否为当前进程的写端。
    #[must_use]
    pub fn is_pipe_writer(&self, handle: u64) -> bool {
        matches!(
            self.handles.get(&handle),
            Some(Handle::Pipe { write: true, .. })
        )
    }

    /// 区分 pipe 对象与文件及标准输出设备。
    pub fn is_pipe(&self, handle: u64) -> bool {
        matches!(self.handles.get(&handle), Some(Handle::Pipe { .. }))
    }

    /// 同步读取管道。保留缓冲数据直到被读走，关闭写端后返回 EOF 对应的错误。
    pub fn pipe_read(&mut self, handle: u64, size: u32) -> Option<Result<Vec<u8>, u32>> {
        let Handle::Pipe {
            id, write: false, ..
        } = self.handles.get(&handle)?
        else {
            return None;
        };
        let pipe = self.pipes.get_mut(id).expect("活跃的管道读端");
        if size != 0 && pipe.buffer.is_empty() {
            return Some(Err(if pipe.write_open { 232 } else { 109 }));
        }
        let count = pipe.buffer.len().min(size as usize);
        Some(Ok(pipe.buffer.drain(..count).collect()))
    }

    /// 将输出写进 guest 内的管道缓冲区。
    pub fn pipe_write(&mut self, handle: u64, bytes: &[u8]) -> Option<Result<(), u32>> {
        let Handle::Pipe {
            id, write: true, ..
        } = self.handles.get(&handle)?
        else {
            return None;
        };
        let pipe = self.pipes.get_mut(id).expect("活跃的管道写端");
        if !pipe.read_open {
            return Some(Err(109));
        }
        pipe.buffer.extend(bytes);
        Some(Ok(()))
    }

    /// 关闭进程、线程或管道句柄，最后一个管道端关闭时回收缓冲区。
    pub fn close(&mut self, handle: u64) -> bool {
        match self.handles.remove(&handle) {
            Some(Handle::Pipe { id, write, .. }) => {
                let pipe = self.pipes.get_mut(&id).expect("活跃的管道句柄");
                if write {
                    pipe.write_open = false;
                } else {
                    pipe.read_open = false;
                }
                if !pipe.write_open && !pipe.read_open {
                    self.pipes.remove(&id);
                }
                true
            }
            Some(
                Handle::Process { .. }
                | Handle::Thread { .. }
                | Handle::CurrentProcess(_)
                | Handle::VirtualProcess { .. }
                | Handle::Token(_)
                | Handle::Snapshot(_),
            ) => true,
            None => false,
        }
    }

    /// 注册 guest 可见的句柄对象。
    fn insert(&mut self, object: Handle) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(handle, object);
        handle
    }
}
