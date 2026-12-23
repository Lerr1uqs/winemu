//! 由 guest 进程和线程状态形成的 Tool Help 快照。

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

/// Windows x64 PROCESSENTRY32W。大小为 568 字节，含 Win64 结构体填充。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct ProcessEntry {
    size: U32,
    usage: U32,
    process_id: U32,
    padding: U32,
    default_heap: U64,
    module_id: U32,
    thread_count: U32,
    parent_id: U32,
    base_priority: U32,
    flags: U32,
    image: [U16; 260],
    trailing: U32,
}

pub struct ProcessEntryArgs<'a> {
    pub id: u32,
    pub threads: u32,
    pub image: &'a str,
}

impl ProcessEntry {
    /// 编码当前 guest 进程的身份、线程数和 Windows 映像名称。
    #[must_use]
    pub fn new(args: &ProcessEntryArgs<'_>) -> Self {
        let mut image = [U16::ZERO; 260];
        for (slot, character) in image.iter_mut().take(259).zip(args.image.encode_utf16()) {
            *slot = character.into();
        }
        Self {
            size: 568.into(),
            usage: U32::ZERO,
            process_id: args.id.into(),
            padding: U32::ZERO,
            default_heap: U64::ZERO,
            module_id: U32::ZERO,
            thread_count: args.threads.into(),
            parent_id: U32::ZERO,
            base_priority: 8.into(),
            flags: U32::ZERO,
            image,
            trailing: U32::ZERO,
        }
    }
}

/// Windows THREADENTRY32，保存创建快照时的线程身份。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct ThreadEntry {
    size: U32,
    usage: U32,
    thread_id: U32,
    process_id: U32,
    base_priority: U32,
    priority_delta: U32,
    flags: U32,
}

pub struct ThreadEntryArgs {
    pub id: u32,
    pub process: u32,
}

impl ThreadEntry {
    /// 编码 guest 线程条目。
    #[must_use]
    pub fn new(args: &ThreadEntryArgs) -> Self {
        Self {
            size: 28.into(),
            usage: U32::ZERO,
            thread_id: args.id.into(),
            process_id: args.process.into(),
            base_priority: 8.into(),
            priority_delta: U32::ZERO,
            flags: U32::ZERO,
        }
    }
}

/// 一份不可变快照，进程和线程枚举各有自己的游标。
pub struct Snapshot {
    process: Option<ProcessEntry>,
    process_visited: bool,
    threads: Vec<ThreadEntry>,
    thread_next: Option<usize>,
}

impl Snapshot {
    /// 冻结创建时刻的 guest 条目。
    #[must_use]
    pub fn new(process: Option<ProcessEntry>, threads: Vec<ThreadEntry>) -> Self {
        Self {
            process,
            process_visited: false,
            threads,
            thread_next: None,
        }
    }

    /// 从进程快照取下一条，First 会把进程游标重置。
    pub fn process(&mut self, first: bool) -> Option<&ProcessEntry> {
        if first {
            self.process_visited = false;
        }
        if self.process_visited {
            return None;
        }
        self.process_visited = true;
        self.process.as_ref()
    }

    /// 从线程快照取下一条，First 会把线程游标重置。
    pub fn thread(&mut self, first: bool) -> Option<&ThreadEntry> {
        if first {
            self.thread_next = Some(0);
        }
        let next = self.thread_next?;
        let result = self.threads.get(next)?;
        self.thread_next = Some(next + 1);
        Some(result)
    }
}
