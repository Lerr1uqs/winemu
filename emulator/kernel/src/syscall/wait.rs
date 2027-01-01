//! NT 对象等待与 guest 调度器交接。

use winemu_backend_unicorn::Prot;

use super::{
    ACCESS_VIOLATION, Action, Call, CompletionObjects, Environment, INVALID_PARAMETER,
    STATUS_TIMEOUT, SchedulerServices, WaitGroup, WaitObject, WaitState, dword, time,
};
use crate::{Error, processes::Processes};

const NOT_SUPPORTED: u32 = 0xc000_00bb;

/// 验证数组中的全部句柄，再按参数顺序尝试等待，或挂起当前线程。
pub(super) fn multiple(call: &Call<'_>, env: Environment<'_>) -> Result<(u32, Action), Error> {
    let count = dword(call.argument(0)?);
    let kind = dword(call.argument(2)?);
    if !(1..=64).contains(&count) || kind > 1 {
        return Ok((INVALID_PARAMETER, Action::Continue));
    }
    if call.argument(3)? & 0xff != 0 {
        return Ok((NOT_SUPPORTED, Action::Continue));
    }
    let timeout = call.argument(4)?;
    let deadline = if timeout == 0 {
        None
    } else {
        match time::deadline(call, timeout, env.clock_ms)? {
            Ok(deadline) => Some(deadline),
            Err(status) => return Ok((status, Action::Continue)),
        }
    };
    let input = call.argument(1)?;
    let mut handles = vec![[0; 8]; count as usize];
    if !call
        .cpu
        .allows_access(input, u64::from(count) * 8, Prot::READ)?
    {
        return Ok((ACCESS_VIOLATION, Action::Continue));
    }
    call.cpu.read(input, handles.as_flattened_mut())?;
    let mut group = WaitGroup {
        objects: Vec::with_capacity(count as usize),
        wait_all: kind == 0,
    };
    for handle in handles.into_iter().map(u64::from_le_bytes) {
        let object = if env.processes.is_signaled(handle) {
            Ok(WaitObject::ExitedProcess(handle))
        } else if let Some(timer) = env.completions.timer_wait_handle(handle) {
            timer.map(|()| WaitObject::Timer(handle))
        } else {
            env.scheduler.wait_object(handle)
        };
        let object = match object {
            Ok(object) => object,
            Err(status) => return Ok((status, Action::Continue)),
        };
        if group.wait_all && group.objects.contains(&object) {
            return Ok((INVALID_PARAMETER, Action::Continue));
        }
        group.objects.push(object);
    }
    if let Some(status) = env.scheduler.take_wait_group(&group, env.completions) {
        return Ok((status, Action::Continue));
    }
    if deadline.is_some_and(|deadline| deadline <= env.clock_ms) {
        return Ok((STATUS_TIMEOUT, Action::Continue));
    }
    Ok((0, Action::WaitForObjects { group, deadline }))
}

/// 按 NT 超时解释等待，成功消费对象状态，或交由调度器阻塞。
pub(super) fn single(
    call: &Call<'_>,
    scheduler: &mut dyn SchedulerServices,
    objects: &mut CompletionObjects,
    processes: &Processes,
    now: u64,
) -> Result<(u32, Action), Error> {
    if call.argument(1)? & 0xff != 0 {
        return Ok((NOT_SUPPORTED, Action::Continue));
    }
    let timeout = call.argument(2)?;
    let deadline = if timeout == 0 {
        None
    } else {
        match time::deadline(call, timeout, now)? {
            Ok(deadline) => Some(deadline),
            Err(status) => return Ok((status, Action::Continue)),
        }
    };
    let handle = call.argument(0)?;
    if processes.is_signaled(handle) {
        return Ok((0, Action::Continue));
    }
    let object = match objects.timer_wait_handle(handle) {
        Some(Ok(())) => {
            if objects.take_timer_signal(handle) {
                return Ok((0, Action::Continue));
            }
            WaitObject::Timer(handle)
        }
        Some(Err(status)) => return Ok((status, Action::Continue)),
        None => match scheduler.take_wait_object(handle) {
            Ok(WaitState::Signaled(status)) | Err(status) => return Ok((status, Action::Continue)),
            Ok(WaitState::Pending(object)) => object,
        },
    };
    if deadline.is_some_and(|deadline| deadline <= now) {
        return Ok((STATUS_TIMEOUT, Action::Continue));
    }
    Ok((0, Action::WaitForObject { object, deadline }))
}
