//! 第二代 NT 可等待定时器，使用 guest 虚拟时钟。

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, Immutable,
    byteorder::little_endian::{I64, U32},
};

use super::{
    ACCESS_VIOLATION, Call, CompletionObjects, INVALID_HANDLE, INVALID_PARAMETER, dword, time,
};
use crate::{Error, system::TICKS_PER_MILLISECOND};

const TIMER_ALL_ACCESS: u32 = 0x001f_0003;
const TIMER_MODIFY_STATE: u32 = 2;
const SYNCHRONIZE: u32 = 0x0010_0000;
const NOTIFICATION: u32 = 0x8000_0000;
const ACCESS_DENIED: u32 = 0xc000_0022;
const NOT_SUPPORTED: u32 = 0xc000_00bb;

/// 定时器信号与到期状态。绝对截止时间和周期在边界转换成虚拟毫秒。
pub(super) struct NativeTimer {
    pub(super) access: Option<u32>,
    manual: bool,
    signaled: bool,
    deadline: Option<u64>,
    period: u64,
}

/// NtSetTimer2 的版本化参数，保留系统 ABI 的对齐字段。
#[derive(FromBytes, Immutable)]
#[repr(C)]
struct SetParameters {
    version: U32,
    reserved: U32,
    no_wake_tolerance: I64,
}

impl NativeTimer {
    /// 到期后保留信号。周期定时器以原始截止时间为基准跳过已经过去的周期。
    pub(super) fn expire(&mut self, now: u64) -> bool {
        let Some(due) = self.deadline.filter(|due| *due <= now) else {
            return false;
        };
        self.deadline = if self.period == 0 {
            None
        } else {
            now.checked_add(self.period - (now - due) % self.period)
        };
        self.signaled = true;
        true
    }
}

impl CompletionObjects {
    /// 查询指定句柄可否作为等待目标。找不到定时器时由调用方检查其他对象类型。
    pub fn timer_wait_handle(&self, handle: u64) -> Option<Result<(), u32>> {
        self.timers.get(&handle).map(|timer| match timer.access {
            Some(access) if access & SYNCHRONIZE != 0 => Ok(()),
            Some(_) => Err(ACCESS_DENIED),
            None => Err(INVALID_HANDLE),
        })
    }

    /// 供调度器选取正在等待的定时器的下次到期时刻。
    pub fn timer_deadline(&self, handle: u64) -> Option<u64> {
        self.timers.get(&handle)?.deadline
    }

    /// 已触发时返回复位方式，供调度器唤醒一位或所有等待者。
    pub fn timer_signal(&self, handle: u64) -> Option<bool> {
        let timer = self.timers.get(&handle)?;
        timer.signaled.then_some(timer.manual)
    }

    /// 消费同步定时器的信号，手动复位定时器保持已触发状态。
    pub fn take_timer_signal(&mut self, handle: u64) -> bool {
        let Some(timer) = self.timers.get_mut(&handle) else {
            return false;
        };
        let signaled = timer.signaled;
        timer.signaled &= timer.manual;
        signaled
    }

    /// 校验定时器句柄在启用和取消操作中需要的权限。
    fn modify_timer(&mut self, handle: u64) -> Result<&mut NativeTimer, u32> {
        let timer = self.timers.get_mut(&handle).ok_or(INVALID_HANDLE)?;
        if timer.access.ok_or(INVALID_HANDLE)? & TIMER_MODIFY_STATE == 0 {
            return Err(ACCESS_DENIED);
        }
        Ok(timer)
    }
}

/// 创建未启动的无名 Timer2。高精度和低唤醒类型共用 guest 时钟。
pub(super) fn create(call: &mut Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let flags = dword(call.argument(3)?);
    let access = dword(call.argument(4)?);
    if call.argument(1)? != 0
        || call.argument(2)? != 0
        || !matches!(flags & !NOTIFICATION, 0 | 4 | 8 | 12)
        || access & !TIMER_ALL_ACCESS != 0
    {
        return Ok(NOT_SUPPORTED);
    }
    let handle = objects.next_handle();
    objects.timers.insert(
        handle,
        NativeTimer {
            access: Some(access),
            manual: flags & NOTIFICATION != 0,
            signaled: false,
            deadline: None,
            period: 0,
        },
    );
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 设置绝对或相对到期时刻，并清除上次的触发状态。
pub(super) fn set(
    call: &Call<'_>,
    objects: &mut CompletionObjects,
    now: u64,
) -> Result<u32, Error> {
    let timer = match objects.modify_timer(call.argument(0)?) {
        Ok(timer) => timer,
        Err(status) => return Ok(status),
    };
    let deadline = match time::deadline(call, call.argument(1)?, now)? {
        Ok(value) => value,
        Err(status) => return Ok(status),
    };
    let period = call.argument(2)?;
    let ticks = if period != 0 {
        if !call.cpu.allows_access(period, 8, Prot::READ)? {
            return Ok(ACCESS_VIOLATION);
        }
        let mut bytes = [0; 8];
        call.cpu.read(period, &mut bytes)?;
        let Ok(ticks) = u64::try_from(i64::from_le_bytes(bytes)) else {
            return Ok(INVALID_PARAMETER);
        };
        ticks
    } else {
        0
    };
    let address = call.argument(3)?;
    if address != 0 {
        let mut bytes = [0; size_of::<SetParameters>()];
        if !call
            .cpu
            .allows_access(address, bytes.len() as u64, Prot::READ)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.read(address, &mut bytes)?;
        let params = SetParameters::read_from_bytes(&bytes).expect("定时器参数长度已经校验");
        if params.version.get() != 0 || params.no_wake_tolerance.get() < -1 {
            return Ok(INVALID_PARAMETER);
        }
    }
    timer.deadline = Some(deadline.max(now));
    timer.period = ticks.div_ceil(TICKS_PER_MILLISECOND);
    timer.signaled = false;
    Ok(0)
}

/// 取消下一次到期和后续周期，保留已触发的信号。
pub(super) fn cancel(call: &Call<'_>, objects: &mut CompletionObjects) -> Result<u32, Error> {
    let timer = match objects.modify_timer(call.argument(0)?) {
        Ok(timer) => timer,
        Err(status) => return Ok(status),
    };
    timer.deadline = None;
    timer.period = 0;
    Ok(0)
}
