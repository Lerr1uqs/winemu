//! NT 计时查询共用 guest 调度器的虚拟毫秒时钟。

use winemu_backend_unicorn::{Machine, Prot};

use super::{ACCESS_VIOLATION, Action, Call, INVALID_PARAMETER};
use crate::Error;

// 从 1601 到 2020-01-01 的 100ns 刻度。
const SYSTEM_TIME_EPOCH: u64 = 132_223_104_000_000_000;
const COUNTER_FREQUENCY: u64 = 10_000_000;
const TICKS_PER_MILLISECOND: u64 = COUNTER_FREQUENCY / 1000;

/// 填充性能计数以及可选的计数频率。
pub(super) fn counter(call: &mut Call<'_>, clock_ms: u64) -> Result<u32, Error> {
    let value = call.argument(0)?;
    let frequency = call.argument(1)?;
    if !call.cpu.allows_access(value, 8, Prot::WRITE)?
        || (frequency != 0 && !call.cpu.allows_access(frequency, 8, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(
        value,
        &clock_ms.saturating_mul(TICKS_PER_MILLISECOND).to_le_bytes(),
    )?;
    if frequency != 0 {
        call.cpu
            .write(frequency, &COUNTER_FREQUENCY.to_le_bytes())?;
    }
    Ok(0)
}

/// 发布共享页的 InterruptTime 和 SystemTime，采用 KSYSTEM_TIME 的两个高位副本。
pub(super) fn update_shared_page(cpu: &mut Machine, page: u64, clock_ms: u64) -> Result<(), Error> {
    let ticks = clock_ms.saturating_mul(TICKS_PER_MILLISECOND);
    for (offset, time) in [
        (0x08, ticks),
        (0x14, SYSTEM_TIME_EPOCH.saturating_add(ticks)),
    ] {
        let mut bytes = [0; 12];
        let value = time.to_le_bytes();
        bytes[..8].copy_from_slice(&value);
        bytes[8..].copy_from_slice(&value[4..]);
        cpu.write(page + offset, &bytes)?;
    }
    Ok(())
}

/// 将非 alertable NT 延时换成 guest 时钟截止时间。
pub(super) fn delay(call: &Call<'_>, now: u64) -> Result<(u32, Action), Error> {
    if call.argument(0)? & 0xff != 0 {
        return Ok((INVALID_PARAMETER, Action::Continue));
    }
    let address = call.argument(1)?;
    if !call.cpu.allows_access(address, 8, Prot::READ)? {
        return Ok((ACCESS_VIOLATION, Action::Continue));
    }
    let mut bytes = [0; 8];
    call.cpu.read(address, &mut bytes)?;
    let ticks = i64::from_le_bytes(bytes);
    let deadline = if ticks < 0 {
        now.saturating_add(ticks.unsigned_abs().div_ceil(TICKS_PER_MILLISECOND))
    } else {
        ticks
            .unsigned_abs()
            .saturating_sub(SYSTEM_TIME_EPOCH)
            .div_ceil(TICKS_PER_MILLISECOND)
    };
    Ok((
        0,
        if deadline > now {
            Action::WaitUntil(deadline)
        } else {
            Action::Continue
        },
    ))
}
