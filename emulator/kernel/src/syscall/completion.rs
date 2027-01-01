//! 等待完成包、I/O 完成端口及其原生系统调用入口。

use std::collections::{BTreeMap, VecDeque};

use winemu_backend_unicorn::Prot;
use zerocopy::{Immutable, IntoBytes, byteorder::little_endian::U64};

use super::{
    ACCESS_VIOLATION, Action, Call, INVALID_HANDLE, INVALID_PARAMETER, IoStatusBlock,
    STATUS_TIMEOUT, SchedulerServices, dword, time, timer::NativeTimer, worker::WorkerFactory,
};
use crate::Error;

const WAIT_COMPLETION_PACKET_ALL_ACCESS: u32 = 0x001f_0001;
const IO_COMPLETION_ALL_ACCESS: u32 = 0x001f_0003;
const IO_COMPLETION_MODIFY_STATE: u32 = 2;
const ACCESS_DENIED: u32 = 0xc000_0022;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const HANDLE_BASE: u64 = 0x6d00_0000;

#[derive(Clone, Copy)]
struct Entry {
    key: u64,
    context: u64,
    result: IoStatusBlock,
    origin: EntryOrigin,
}

/// 完成记录出队时，由发送方回收关联或更新工厂计数。
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryOrigin {
    Direct,
    WaitPacket(u64),
    WorkerRelease(u64),
}

/// FILE_IO_COMPLETION_INFORMATION 的批量取包格式。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub(super) struct CompletionInformation {
    key: U64,
    context: U64,
    status: IoStatusBlock,
}

struct Port {
    access: Option<u32>,
    entries: VecDeque<Entry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Event(u64),
    Timer(u64),
}

#[derive(Clone, Copy)]
enum Binding {
    Waiting {
        port: u64,
        target: Target,
        entry: Entry,
    },
    Queued {
        port: u64,
    },
}

struct Packet {
    access: u32,
    binding: Option<Binding>,
}

impl Binding {
    /// 等待中和已经入队的完成包都持有端口引用。
    fn port(self) -> u64 {
        match self {
            Self::Waiting { port, .. } | Self::Queued { port } => port,
        }
    }
}

/// 这个 guest 已打开的完成对象句柄及其授权范围。
#[derive(Default)]
pub struct CompletionObjects {
    packets: BTreeMap<u64, Packet>,
    ports: BTreeMap<u64, Port>,
    pub(super) factories: BTreeMap<u64, WorkerFactory>,
    pub(super) timers: BTreeMap<u64, NativeTimer>,
    next: u64,
}

impl CompletionObjects {
    /// 关闭一个完成对象句柄并回收对象。
    pub fn close(&mut self, handle: u64) -> bool {
        if let Some(timer) = self.timers.get_mut(&handle) {
            if timer.access.take().is_none() {
                return false;
            }
            self.collect_timer(handle);
            return true;
        }
        if let Some(factory) = self.factories.remove(&handle) {
            self.collect_port(factory.port);
            return true;
        }
        if let Some(port) = self.ports.get_mut(&handle) {
            if port.access.take().is_none() {
                return false;
            }
            self.collect_port(handle);
            return true;
        }
        if let Some(packet) = self.packets.remove(&handle) {
            self.release_binding(packet.binding);
            return true;
        }
        false
    }

    /// 仅在没有句柄和 worker factory 引用时释放完成端口。
    fn collect_port(&mut self, port: u64) {
        if self.ports[&port].access.is_none()
            && !self.factories.values().any(|object| object.port == port)
            && !self
                .packets
                .values()
                .any(|packet| packet.binding.is_some_and(|binding| binding.port() == port))
        {
            self.ports.remove(&port);
        }
    }

    /// 关闭定时器句柄后，挂起的完成包可以继续持有并等待其信号。
    fn collect_timer(&mut self, handle: u64) {
        if self.timers[&handle].access.is_none() && !self.packets.values().any(|packet| {
            matches!(packet.binding, Some(Binding::Waiting {target: Target::Timer(id), ..}) if id == handle)
        }) {
            self.timers.remove(&handle);
        }
    }

    /// 完成包解除关联后回收已经关闭的目标及端口。
    fn release_binding(&mut self, binding: Option<Binding>) {
        if let Some(binding) = binding {
            if let Binding::Waiting {
                target: Target::Timer(handle),
                ..
            } = binding
            {
                self.collect_timer(handle);
            }
            self.collect_port(binding.port());
        }
    }

    /// 将等待中的完成包移入对应端口，直到它出队后才可以重新关联。
    fn enqueue(&mut self, handle: u64, port: u64, target: Target, entry: Entry) {
        self.ports
            .get_mut(&port)
            .expect("关联持有端口")
            .entries
            .push_back(entry);
        self.packets.get_mut(&handle).expect("已有等待包").binding = Some(Binding::Queued { port });
        if let Target::Timer(timer) = target {
            self.collect_timer(timer);
        }
    }

    /// 消费已经触发的同步事件，手动复位事件可通知所有完成包。
    pub fn signal_event(&mut self, id: u64, scheduler: &mut dyn SchedulerServices) {
        self.deliver(Target::Event(id), |_, _| scheduler.take_event_signal(id));
    }

    /// 用统一的虚拟毫秒时钟触发定时器并发布已关联的完成记录。
    pub fn expire_timers(&mut self, now: u64) {
        let expired: Vec<_> = self
            .timers
            .iter_mut()
            .filter_map(|(&id, timer)| timer.expire(now).then_some(id))
            .collect();
        for id in expired {
            self.deliver(Target::Timer(id), |objects, id| {
                objects.take_timer_signal(id)
            });
        }
    }

    /// 端口有记录或公开句柄已经关闭时，唤醒等待者重跑原生取包入口。
    pub fn port_ready(&self, handle: u64, through_factory: bool) -> bool {
        self.ports.get(&handle).is_none_or(|port| {
            (!through_factory && port.access.is_none()) || !port.entries.is_empty()
        })
    }

    /// 消费完成记录后，同步更新其等待包或 worker factory。
    fn take_entry(&mut self, port: u64) -> Option<Entry> {
        let entry = self.ports.get_mut(&port)?.entries.pop_front()?;
        match entry.origin {
            EntryOrigin::Direct => {}
            EntryOrigin::WaitPacket(id) => {
                if let Some(packet) = self.packets.get_mut(&id) {
                    packet.binding = None;
                }
            }
            EntryOrigin::WorkerRelease(id) => {
                if let Some(factory) = self.factories.get_mut(&id) {
                    factory.release_count -= 1;
                }
            }
        }
        Some(entry)
    }

    /// 唤醒记录沿用普通完成端口的队列，四个字段均为零。
    pub(super) fn post_worker_release(&mut self, port: u64, factory: u64) {
        self.ports
            .get_mut(&port)
            .expect("工厂持有端口")
            .entries
            .push_back(Entry {
                key: 0,
                context: 0,
                result: IoStatusBlock::new(0, 0),
                origin: EntryOrigin::WorkerRelease(factory),
            });
    }

    /// worker factory 使用和普通完成端口相同的 FIFO 队列。
    pub(super) fn take_worker_completion(&mut self, port: u64) -> Option<CompletionInformation> {
        let entry = self.take_entry(port)?;
        Some(CompletionInformation {
            key: entry.key.into(),
            context: entry.context.into(),
            status: entry.result,
        })
    }

    /// 当所有线程等待时，只让与该端口关联的定时器推动 guest 时钟。
    pub fn port_deadline(&self, handle: u64) -> Option<u64> {
        self.packets
            .values()
            .filter_map(|packet| match packet.binding {
                Some(Binding::Waiting {
                    port,
                    target: Target::Timer(timer),
                    ..
                }) if port == handle => self.timer_deadline(timer),
                _ => None,
            })
            .min()
    }

    /// 按关联的目标投递完成包，同步对象信号被一个消费者取得后停止。
    fn deliver(&mut self, target: Target, mut take: impl FnMut(&mut Self, u64) -> bool) {
        let waiting: Vec<_> = self
            .packets
            .iter()
            .filter_map(|(&handle, packet)| match packet.binding {
                Some(Binding::Waiting {
                    port,
                    target: candidate,
                    entry,
                }) if candidate == target => Some((handle, port, entry)),
                _ => None,
            })
            .collect();
        for (handle, port, entry) in waiting {
            let id = match target {
                Target::Event(id) | Target::Timer(id) => id,
            };
            if !take(self, id) {
                break;
            }
            self.enqueue(handle, port, target, entry);
        }
    }

    /// 校验工厂可通过指定句柄访问一个 I/O 完成端口。
    pub(super) fn factory_port(&self, handle: u64) -> Result<(), u32> {
        let access = self
            .ports
            .get(&handle)
            .and_then(|port| port.access)
            .ok_or(INVALID_HANDLE)?;
        if access & IO_COMPLETION_MODIFY_STATE == 0 {
            return Err(ACCESS_DENIED);
        }
        Ok(())
    }

    /// 为完成包和完成端口使用同一个互不重叠的句柄空间。
    pub(super) fn next_handle(&mut self) -> u64 {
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
    objects.packets.insert(
        handle,
        Packet {
            access,
            binding: None,
        },
    );
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 绑定事件或定时器，已触发的对象立即发布一条完成记录。
pub(super) fn associate(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
    scheduler: &mut dyn SchedulerServices,
) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    let Some(packet) = objects.packets.get(&handle) else {
        return Ok(INVALID_HANDLE);
    };
    if packet.access & 1 == 0 {
        return Ok(ACCESS_DENIED);
    }
    if packet.binding.is_some() {
        return Ok(INVALID_PARAMETER);
    }
    let port = call.argument(1)?;
    if let Err(status) = objects.factory_port(port) {
        return Ok(status);
    }
    let target_handle = call.argument(2)?;
    let target = match objects.timer_wait_handle(target_handle) {
        Some(Ok(())) => Target::Timer(target_handle),
        Some(Err(status)) => return Ok(status),
        None => match scheduler.event_wait_id(target_handle) {
            Ok(id) => Target::Event(id),
            Err(status) => return Ok(status),
        },
    };
    let already = call.argument(7)?;
    if already != 0 && !call.cpu.allows_access(already, 1, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let entry = Entry {
        key: call.argument(3)?,
        context: call.argument(4)?,
        result: IoStatusBlock::new(dword(call.argument(5)?), call.argument(6)?),
        origin: EntryOrigin::WaitPacket(handle),
    };
    let signaled = match target {
        Target::Event(id) => scheduler.take_event_signal(id),
        Target::Timer(id) => objects.take_timer_signal(id),
    };
    if signaled {
        objects.enqueue(handle, port, target, entry);
    } else {
        objects
            .packets
            .get_mut(&handle)
            .expect("已有等待包")
            .binding = Some(Binding::Waiting {
            port,
            target,
            entry,
        });
    }
    if already != 0 {
        call.cpu.write(already, &[u8::from(signaled)])?;
    }
    Ok(0)
}

/// 撤销等待中的关联，或按请求从端口队列撤回一条已触发记录。
pub(super) fn cancel_packet(
    call: &Call<'_>,
    objects: &mut CompletionObjects,
) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    let Some(packet) = objects.packets.get_mut(&handle) else {
        return Ok(INVALID_HANDLE);
    };
    if packet.access & 1 == 0 {
        return Ok(ACCESS_DENIED);
    }
    match packet.binding {
        None => return Ok(0xc000_0120), // STATUS_CANCELLED
        Some(Binding::Queued { port }) => {
            if call.argument(1)? & 0xff == 0 {
                return Ok(0x103);
            } // STATUS_PENDING
            objects
                .ports
                .get_mut(&port)
                .expect("关联持有端口")
                .entries
                .retain(|entry| entry.origin != EntryOrigin::WaitPacket(handle));
        }
        Some(Binding::Waiting { .. }) => {}
    }
    let binding = packet.binding.take();
    objects.release_binding(binding);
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
            access: Some(access),
            entries: VecDeque::new(),
        },
    );
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 把 Win32 x64 调用方给出的完成键、上下文和状态按入队次序保存。
pub(super) fn post(call: &Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let Some(port) = objects
        .ports
        .get_mut(&call.argument(0)?)
        .filter(|port| port.access.is_some())
    else {
        return Ok(INVALID_HANDLE);
    };
    if port
        .access
        .is_some_and(|access| access & IO_COMPLETION_MODIFY_STATE == 0)
    {
        return Ok(ACCESS_DENIED);
    }
    port.entries.push_back(Entry {
        key: call.argument(1)?,
        context: call.argument(2)?,
        result: IoStatusBlock::new(dword(call.argument(3)?), call.argument(4)?),
        origin: EntryOrigin::Direct,
    });
    Ok(0)
}

/// 取队首记录。空队列由 runtime 按 NT 超时或完成记录唤醒当前线程。
pub(super) fn remove(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
    now: u64,
) -> Result<(u32, Action), Error> {
    let handle = call.argument(0)?;
    let Some(port) = objects
        .ports
        .get_mut(&handle)
        .filter(|port| port.access.is_some())
    else {
        return Ok((INVALID_HANDLE, Action::Continue));
    };
    if port
        .access
        .is_some_and(|access| access & IO_COMPLETION_MODIFY_STATE == 0)
    {
        return Ok((ACCESS_DENIED, Action::Continue));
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
        return Ok((ACCESS_VIOLATION, Action::Continue));
    }
    let timeout = call.argument(4)?;
    let deadline = if timeout == 0 {
        None
    } else {
        match time::deadline(call, timeout, now)? {
            Ok(deadline) => Some(deadline),
            Err(status) => return Ok((status, Action::Continue)),
        }
    };
    if let Some(entry) = objects.take_entry(handle) {
        call.cpu.write(key, &entry.key.to_le_bytes())?;
        call.cpu.write(context, &entry.context.to_le_bytes())?;
        call.cpu.write(status, entry.result.as_bytes())?;
        return Ok((0, Action::Continue));
    }
    Ok(if deadline.is_some_and(|deadline| deadline <= now) {
        (STATUS_TIMEOUT, Action::Continue)
    } else {
        (
            0,
            Action::WaitForIo {
                port: handle,
                deadline,
                through_factory: false,
            },
        )
    })
}
