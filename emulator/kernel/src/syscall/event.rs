//! NT 事件服务和 Windows x64 参数约定。

use winemu_backend_unicorn::Prot;

use super::{
    ACCESS_VIOLATION, Call, CompletionObjects, INVALID_PARAMETER, SchedulerServices, dword,
};
use crate::Error;

/// Windows 事件对象支持的具体访问位。
pub const EVENT_ALL_ACCESS: u32 = 0x001f_0003;
const NOT_SUPPORTED: u32 = 0xc000_00bb;

/// 校验无名事件的创建参数，随后在共享对象表发布句柄。
pub(super) fn create(
    call: &mut Call<'_>,
    scheduler: &mut dyn SchedulerServices,
) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if call.argument(2)? != 0 || access & !EVENT_ALL_ACCESS != 0 {
        return Ok(NOT_SUPPORTED);
    }
    // NotificationEvent 手动复位，SynchronizationEvent 自动复位。
    let manual = match dword(call.argument(3)?) {
        0 => true,
        1 => false,
        _ => return Ok(INVALID_PARAMETER),
    };
    // InitialState 是栈上的 BOOLEAN，只读取参数槽中的低字节。
    let signaled = call.argument(4)? & 0xff != 0;
    let handle = scheduler.create_event(access, manual, signaled);
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 改变事件状态，正常置位时同时通知同步等待和 I/O 完成端口。
pub(super) fn change(
    call: &mut Call<'_>,
    objects: &mut CompletionObjects,
    scheduler: &mut dyn SchedulerServices,
    signal: bool,
    with_previous: bool,
) -> Result<u32, Error> {
    let previous = if with_previous { call.argument(1)? } else { 0 };
    if previous != 0 && !call.cpu.allows_access(previous, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let (id, was_signaled) = match scheduler.change_signal(call.argument(0)?, signal) {
        Ok(result) => result,
        Err(status) => return Ok(status),
    };
    if signal {
        objects.signal_event(id, scheduler);
    }
    if previous != 0 {
        call.cpu
            .write(previous, &u32::from(was_signaled).to_le_bytes())?;
    }
    Ok(0)
}
