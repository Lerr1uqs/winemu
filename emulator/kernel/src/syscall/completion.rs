//! 等待完成包、I/O 完成端口及其原生系统调用入口。

use std::collections::{BTreeMap, VecDeque};

use winemu_backend_unicorn::Prot;
use zerocopy::IntoBytes;

use super::{ACCESS_VIOLATION, Call, INVALID_HANDLE, IoStatusBlock, STATUS_TIMEOUT, dword};
use crate::Error;

const WAIT_COMPLETION_PACKET_ALL_ACCESS: u32 = 0x001f_0001;
const IO_COMPLETION_ALL_ACCESS: u32 = 0x001f_0003;
const IO_COMPLETION_MODIFY_STATE: u32 = 2;
const ACCESS_DENIED: u32 = 0xc000_0022;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const HANDLE_BASE: u64 = 0x6d00_0000;

struct Entry {
    key: u64,
    context: u64,
    result: IoStatusBlock,
}

struct Port {
    access: u32,
    entries: VecDeque<Entry>,
}

/// 这个 guest 已打开的完成对象句柄及其授权范围。
#[derive(Default)]
pub struct CompletionObjects {
    packets: BTreeMap<u64, u32>,
    ports: BTreeMap<u64, Port>,
    next: u64,
}

impl CompletionObjects {
    /// 关闭一个完成对象句柄并回收对象。
    pub fn close(&mut self, handle: u64) -> bool {
        self.packets.remove(&handle).is_some() || self.ports.remove(&handle).is_some()
    }

    /// 为完成包和完成端口使用同一个互不重叠的句柄空间。
    fn next_handle(&mut self) -> u64 {
        let handle = HANDLE_BASE + self.next;
        self.next += 1;
        handle
    }
}

/// 创建一个尚未关联等待目标和完成端口的无名完成包。
pub(super) fn create_packet(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if call.argument(2)? != 0 || access & !WAIT_COMPLETION_PACKET_ALL_ACCESS != 0 {
        return Ok(NOT_SUPPORTED);
    }
    let handle = objects.next_handle();
    objects.packets.insert(handle, access);
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 创建无名 I/O 完成端口。当前由单宿主线程调度，不启动并行 worker。
pub(super) fn create_port(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if call.argument(2)? != 0 || access & !IO_COMPLETION_ALL_ACCESS != 0 {
        return Ok(NOT_SUPPORTED);
    }
    let handle = objects.next_handle();
    objects.ports.insert(
        handle,
        Port {
            access,
            entries: VecDeque::new(),
        },
    );
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 把 Win32 x64 调用方给出的完成键、上下文和状态按入队次序保存。
pub(super) fn post(call: &Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let Some(port) = objects.ports.get_mut(&call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if port.access & IO_COMPLETION_MODIFY_STATE == 0 {
        return Ok(ACCESS_DENIED);
    }
    port.entries.push_back(Entry {
        key: call.argument(1)?,
        context: call.argument(2)?,
        result: IoStatusBlock::new(dword(call.argument(3)?), call.argument(4)?),
    });
    Ok(0)
}

/// 在完成端口取出队首记录，空队列支持 Windows 的零超时轮询。
pub(super) fn remove(call: &mut Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let Some(port) = objects.ports.get_mut(&call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if port.access & IO_COMPLETION_MODIFY_STATE == 0 {
        return Ok(ACCESS_DENIED);
    }
    let key = call.argument(1)?;
    let context = call.argument(2)?;
    let status = call.argument(3)?;
    if !call.cpu.allows_access(key, 8, Prot::WRITE)?
        || !call.cpu.allows_access(context, 8, Prot::WRITE)?
        || !call
            .cpu
            .allows_access(status, size_of::<IoStatusBlock>() as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    if let Some(entry) = port.entries.pop_front() {
        call.cpu.write(key, &entry.key.to_le_bytes())?;
        call.cpu.write(context, &entry.context.to_le_bytes())?;
        call.cpu.write(status, entry.result.as_bytes())?;
        return Ok(0);
    }
    let timeout = call.argument(4)?;
    if timeout == 0 {
        return Ok(NOT_SUPPORTED);
    }
    if !call.cpu.allows_access(timeout, 8, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut value = [0; 8];
    call.cpu.read(timeout, &mut value)?;
    Ok(if value == [0; 8] {
        STATUS_TIMEOUT
    } else {
        NOT_SUPPORTED
    })
}
