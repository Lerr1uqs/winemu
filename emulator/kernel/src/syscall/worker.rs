//! 原生 worker factory 对象及其 x64 系统服务。

use std::collections::BTreeSet;

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use super::{
    ACCESS_VIOLATION, Action, CURRENT_PROCESS, Call, CompletionObjects, INFO_LENGTH_MISMATCH,
    INVALID_HANDLE, INVALID_INFO_CLASS, INVALID_PARAMETER, completion::CompletionInformation,
    dword,
};
use crate::{Error, PROCESS_ID};

const ALL_ACCESS: u32 = 0x000f_00ff;
const RELEASE_WORKER: u32 = 0x0001;
const QUERY_INFORMATION: u32 = 0x0008;
const SET_INFORMATION: u32 = 0x0004;
const WAIT: u32 = 0x0002;
const THREAD_MINIMUM: u32 = 4;
const THREAD_MAXIMUM: u32 = 5;
const THREAD_SOFT_MAXIMUM: u32 = 14;
const BASIC_INFORMATION: u32 = 7;
const ACCESS_DENIED: u32 = 0xc000_0022;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const DEFAULT_MAXIMUM_THREADS: u32 = 500;
const REVERT_CONTAINER_IMPERSONATION: u32 = 2;

/// WORKER_FACTORY_DEFERRED_WORK 的 x64 输入。标志位选择等待前的额外操作。
#[derive(FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct DeferredWork {
    alpc_message: U64,
    alpc_port: U64,
    alpc_flags: U32,
    flags: U32,
}

/// 进程内工作线程与完成队列的绑定，状态由原生线程池 API 查询。
pub(super) struct WorkerFactory {
    pub(super) port: u64,
    pub(super) release_count: u32,
    access: u32,
    start_routine: u64,
    start_parameter: u64,
    minimum: u32,
    maximum: u32,
    soft_maximum: u32,
    stack_reserve: u64,
    stack_commit: u64,
    threads: BTreeSet<u32>,
    idle: BTreeSet<u32>,
    last_creation_status: u32,
}

/// 工厂设置最低线程数后，runtime 通过现有调度器实际创建线程。
#[derive(Clone, Copy)]
pub struct WorkerLaunch {
    pub factory: u64,
    pub entry: u64,
    pub parameter: u64,
    pub count: u32,
    pub minimum: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
}

/// x64 WORKER_FACTORY_BASIC_INFORMATION。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct BasicInformation {
    timeout: U64,
    retry_timeout: U64,
    idle_timeout: U64,
    paused: u8,
    timer_set: u8,
    queued_to_worker: u8,
    may_create: u8,
    create_in_progress: u8,
    inserted_into_queue: u8,
    shutdown: u8,
    reserved: u8,
    binding_count: U32,
    minimum_threads: U32,
    maximum_threads: U32,
    pending_workers: U32,
    waiting_workers: U32,
    total_workers: U32,
    release_count: U32,
    alignment: U32,
    infinite_wait_goal: U64,
    start_routine: U64,
    start_parameter: U64,
    process_id: U64,
    stack_reserve: U64,
    stack_commit: U64,
    last_thread_creation_status: U32,
    trailing_padding: U32,
}

impl WorkerFactory {
    /// 编码工厂当前的启动参数及线程计数。
    fn basic_information(&self) -> BasicInformation {
        BasicInformation {
            timeout: U64::ZERO,
            retry_timeout: U64::ZERO,
            idle_timeout: U64::ZERO,
            paused: 0,
            timer_set: 0,
            queued_to_worker: 0,
            may_create: u8::from(self.threads.len() < self.maximum.min(self.soft_maximum) as usize),
            create_in_progress: 0,
            inserted_into_queue: u8::from(self.release_count != 0),
            shutdown: 0,
            reserved: 0,
            binding_count: U32::ZERO,
            minimum_threads: self.minimum.into(),
            maximum_threads: self.maximum.into(),
            pending_workers: (self.threads.len().saturating_sub(self.idle.len()) as u32).into(),
            waiting_workers: (self.idle.len() as u32).into(),
            total_workers: u32::try_from(self.threads.len())
                .expect("worker 数量受 ULONG 限制")
                .into(),
            release_count: self.release_count.into(),
            alignment: U32::ZERO,
            infinite_wait_goal: U64::ZERO,
            start_routine: self.start_routine.into(),
            start_parameter: self.start_parameter.into(),
            process_id: u64::from(PROCESS_ID).into(),
            stack_reserve: self.stack_reserve.into(),
            stack_commit: self.stack_commit.into(),
            last_thread_creation_status: self.last_creation_status.into(),
            trailing_padding: U32::ZERO,
        }
    }

    /// 让 runtime 从该工厂的原版入口建立实际 guest 线程。
    fn launch(&self, handle: u64, count: u32, minimum: u32) -> Action {
        Action::LaunchWorkers(WorkerLaunch {
            factory: handle,
            entry: self.start_routine,
            parameter: self.start_parameter,
            count,
            minimum,
            stack_reserve: self.stack_reserve,
            stack_commit: self.stack_commit,
        })
    }
}

/// 创建绑定到现有 I/O 完成端口的当前进程 worker factory。
pub(super) fn create(call: &mut Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if call.argument(2)? != 0 || access & !ALL_ACCESS != 0 {
        return Ok(NOT_SUPPORTED);
    }
    if call.argument(4)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let port = call.argument(3)?;
    if let Err(status) = objects.factory_port(port) {
        return Ok(status);
    }
    let start_routine = call.argument(5)?;
    if !call.cpu.allows_access(start_routine, 1, Prot::EXEC)? {
        return Ok(ACCESS_VIOLATION);
    }
    let start_parameter = call.argument(6)?;
    let maximum = match dword(call.argument(7)?) {
        0 => DEFAULT_MAXIMUM_THREADS,
        value => value,
    };
    let stack_reserve = call.argument(8)?;
    let stack_commit = call.argument(9)?;
    if stack_reserve != 0 && stack_commit > stack_reserve {
        return Ok(INVALID_PARAMETER);
    }
    let handle = objects.next_handle();
    objects.factories.insert(
        handle,
        WorkerFactory {
            port,
            release_count: 0,
            access,
            start_routine,
            start_parameter,
            minimum: 0,
            maximum,
            soft_maximum: maximum,
            stack_reserve,
            stack_commit,
            threads: BTreeSet::new(),
            idle: BTreeSet::new(),
            last_creation_status: 0,
        },
    );
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 在工厂的完成端口投递工作通知。没有工作线程时安排第一个 guest worker。
pub(super) fn release(
    call: &Call<'_>,
    objects: &mut CompletionObjects,
) -> Result<(u32, Action), Error> {
    let handle = call.argument(0)?;
    let Some(factory) = objects.factories.get_mut(&handle) else {
        return Ok((INVALID_HANDLE, Action::Continue));
    };
    if factory.access & RELEASE_WORKER == 0 {
        return Ok((ACCESS_DENIED, Action::Continue));
    }
    let action = if factory.threads.is_empty() {
        factory.launch(handle, 1, factory.minimum)
    } else {
        Action::Continue
    };
    factory.release_count += 1;
    let port = factory.port;
    objects.post_worker_release(port, handle);
    Ok((0, action))
}

/// 当前工厂线程登记就绪，随后可进入完成队列等待。
pub(super) fn ready(
    call: &Call<'_>,
    objects: &mut CompletionObjects,
    thread: u32,
) -> Result<u32, Error> {
    let Some(factory) = objects.factories.get_mut(&call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if !factory.threads.contains(&thread) {
        return Ok(INVALID_PARAMETER);
    }
    factory.idle.insert(thread);
    Ok(0)
}

/// 消费工厂端口上的完成批次，端口为空时让调度器保存并重试当前原生入口。
pub(super) fn wait(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
    thread: u32,
) -> Result<(u32, Action), Error> {
    let handle = call.argument(0)?;
    let Some(factory) = objects.factories.get(&handle) else {
        return Ok((INVALID_HANDLE, Action::Continue));
    };
    if factory.access & WAIT == 0 {
        return Ok((ACCESS_DENIED, Action::Continue));
    }
    let port = factory.port;
    let output = call.argument(1)?;
    let capacity = dword(call.argument(2)?);
    let removed = call.argument(3)?;
    let deferred = call.argument(4)?;
    if capacity == 0 {
        return Ok((INVALID_PARAMETER, Action::Continue));
    }
    let stride = size_of::<CompletionInformation>() as u64;
    if !call
        .cpu
        .allows_access(output, u64::from(capacity) * stride, Prot::WRITE)?
        || !call.cpu.allows_access(removed, 4, Prot::WRITE)?
    {
        return Ok((ACCESS_VIOLATION, Action::Continue));
    }
    if deferred != 0 {
        if !call
            .cpu
            .allows_access(deferred, size_of::<DeferredWork>() as u64, Prot::READ)?
        {
            return Ok((ACCESS_VIOLATION, Action::Continue));
        }
        let mut work = DeferredWork::new_zeroed();
        call.cpu.read(deferred, work.as_mut_bytes())?;
        // 原版 worker 执行过回调后会请求恢复容器身份。当前 guest 的线程没有容器模拟身份。
        if work.flags.get() & !REVERT_CONTAINER_IMPERSONATION != 0 {
            return Ok((NOT_SUPPORTED, Action::Continue));
        }
    }
    let mut count = 0_u32;
    while count < capacity {
        let Some(entry) = objects.take_worker_completion(port) else {
            break;
        };
        call.cpu
            .write(output + u64::from(count) * stride, entry.as_bytes())?;
        count += 1;
    }
    let factory = objects.factories.get_mut(&handle).expect("当前工厂");
    if count == 0 {
        if factory.threads.contains(&thread) {
            factory.idle.insert(thread);
        }
        return Ok((
            0,
            Action::WaitForIo {
                port,
                deadline: None,
                through_factory: true,
            },
        ));
    }
    factory.idle.remove(&thread);
    call.cpu.write(removed, &count.to_le_bytes())?;
    Ok((0, Action::Continue))
}

/// 设置工厂的线程数上下限，新增 worker 由 runtime 进入真实 guest 入口执行。
pub(super) fn set(
    call: &Call<'_>,
    objects: &mut CompletionObjects,
) -> Result<(u32, Action), Error> {
    let handle = call.argument(0)?;
    let Some(factory) = objects.factories.get_mut(&handle) else {
        return Ok((INVALID_HANDLE, Action::Continue));
    };
    if factory.access & SET_INFORMATION == 0 {
        return Ok((ACCESS_DENIED, Action::Continue));
    }
    let class = dword(call.argument(1)?);
    if !matches!(class, THREAD_MINIMUM | THREAD_MAXIMUM | THREAD_SOFT_MAXIMUM) {
        return Ok((INVALID_INFO_CLASS, Action::Continue));
    }
    if dword(call.argument(3)?) != 4 {
        return Ok((INFO_LENGTH_MISMATCH, Action::Continue));
    }
    let address = call.argument(2)?;
    if !call.cpu.allows_access(address, 4, Prot::READ)? {
        return Ok((ACCESS_VIOLATION, Action::Continue));
    }
    let mut value = [0; 4];
    call.cpu.read(address, &mut value)?;
    let value = u32::from_le_bytes(value);
    if class == THREAD_SOFT_MAXIMUM {
        if value == 0 || value > factory.maximum {
            return Ok((INVALID_PARAMETER, Action::Continue));
        }
        factory.soft_maximum = value;
        return Ok((0, Action::Continue));
    }
    if class == THREAD_MAXIMUM {
        if value == 0 || value < factory.minimum {
            return Ok((INVALID_PARAMETER, Action::Continue));
        }
        factory.maximum = value;
        return Ok((0, Action::Continue));
    }
    if value > factory.maximum {
        return Ok((INVALID_PARAMETER, Action::Continue));
    }
    let count = value
        .saturating_sub(u32::try_from(factory.threads.len()).expect("worker 数量受 ULONG 限制"));
    if count == 0 {
        factory.minimum = value;
        return Ok((0, Action::Continue));
    }
    Ok((0, factory.launch(handle, count, value)))
}

impl CompletionObjects {
    /// 登记实际启动的新线程，供工厂查询与线程退出时使用。
    pub fn factory_worker_started(&mut self, factory: u64, thread: u32) {
        self.factories
            .get_mut(&factory)
            .expect("当前 syscall 的工厂")
            .threads
            .insert(thread);
    }

    /// 所需 worker 都已成功启动后，发布新的最低线程数。
    pub fn factory_launch_result(&mut self, factory: u64, minimum: u32, status: u32) {
        let object = self
            .factories
            .get_mut(&factory)
            .expect("当前 syscall 的工厂");
        if status == 0 {
            object.minimum = minimum;
        }
        object.last_creation_status = status;
    }

    /// guest worker 离开后，从所属工厂的活动线程数中移除它。
    pub fn factory_worker_exited(&mut self, thread: u32) {
        for object in self.factories.values_mut() {
            if object.threads.remove(&thread) {
                object.idle.remove(&thread);
                break;
            }
        }
    }
}

/// 读取指定工厂的窗口、计数及启动参数，输出 x64 固定长度结构。
pub(super) fn query(call: &mut Call<'_>, objects: &CompletionObjects) -> Result<u32, Error> {
    let Some(factory) = objects.factories.get(&call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if factory.access & QUERY_INFORMATION == 0 {
        return Ok(ACCESS_DENIED);
    }
    if dword(call.argument(1)?) != BASIC_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let length = size_of::<BasicInformation>() as u32;
    if dword(call.argument(3)?) != length {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let output = call.argument(2)?;
    let returned = call.argument(4)?;
    if !call
        .cpu
        .allows_access(output, u64::from(length), Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 4, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu
        .write(output, factory.basic_information().as_bytes())?;
    if returned != 0 {
        call.cpu.write(returned, &length.to_le_bytes())?;
    }
    Ok(0)
}
