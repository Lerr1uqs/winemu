//! Guest 内的命令进程句柄和同步匿名管道。

use std::collections::{BTreeMap, VecDeque};

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::snapshot::Snapshot;

pub const PROCESS_VM_READ: u32 = 0x10;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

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

enum Handle {
    Process(u32),
    CurrentProcess(u32),
    Token(u32),
    Snapshot(Box<Snapshot>),
    Thread(u32),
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
}

impl Default for Processes {
    /// 为进程和管道使用独立于线程与文件的句柄范围。
    fn default() -> Self {
        Self {
            handles: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_handle: 0x5000_0000,
            next_process: 0x8000,
        }
    }
}

#[allow(clippy::missing_panics_doc, reason = "活跃句柄始终持有对应的管道")]
impl Processes {
    /// 发布一个可等待的已完成命令和其主线程。
    pub fn completed(&mut self, code: u32) -> ProcessInformation {
        let process = self.insert(Handle::Process(code));
        let thread = self.insert(Handle::Thread(code));
        let process_id = self.next_process;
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
            Handle::Process(code) if !thread => Some(*code),
            Handle::CurrentProcess(access)
                if !thread
                    && access & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)
                        != 0 =>
            {
                Some(259)
            }
            Handle::Thread(code) if thread => Some(*code),
            _ => None,
        }
    }

    /// 命令拦截以同步方式完成，已发布的进程和线程都可立即等待。
    #[must_use]
    pub fn is_signaled(&self, handle: u64) -> bool {
        matches!(
            self.handles.get(&handle),
            Some(Handle::Process(_) | Handle::Thread(_))
        )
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

    /// 为当前 guest 的主令牌分配携带查询权限的句柄。
    pub fn open_token(&mut self, access: u32) -> u64 {
        self.insert(Handle::Token(access))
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
                Handle::Process(_)
                | Handle::Thread(_)
                | Handle::CurrentProcess(_)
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
