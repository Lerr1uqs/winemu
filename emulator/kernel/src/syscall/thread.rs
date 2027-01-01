//! 原生线程信息服务。

use winemu_backend_unicorn::Prot;

use crate::{Error, Process};

use super::{
    ACCESS_VIOLATION, Call, INFO_LENGTH_MISMATCH, INVALID_HANDLE, INVALID_INFO_CLASS,
    INVALID_PARAMETER, SchedulerServices,
};

const CURRENT_THREAD: u64 = u64::MAX - 1;
const THREAD_ZERO_TLS_CELL: u64 = 10;

/// 释放动态 TLS 索引时清空进程内每个线程的对应槽，索引位图由 ntdll 更新。
pub(super) fn set(call: &mut Call<'_>, scheduler: &dyn SchedulerServices) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    if call.argument(1)? != THREAD_ZERO_TLS_CELL {
        return Ok(INVALID_INFO_CLASS);
    }
    if handle != CURRENT_THREAD && !scheduler.is_thread_handle(handle) {
        return Ok(INVALID_HANDLE);
    }
    if call.argument(3)? != 4 {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let information = call.argument(2)?;
    if !call.cpu.allows_access(information, 4, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut bytes = [0; 4];
    call.cpu.read(information, &mut bytes)?;
    let slot = u32::from_le_bytes(bytes);
    if slot >= Process::TLS_SLOT_COUNT + Process::TLS_EXPANSION_COUNT {
        return Ok(INVALID_PARAMETER);
    }
    for teb in scheduler.active_teb_addresses() {
        let address = if slot < Process::TLS_SLOT_COUNT {
            teb + Process::TLS_SLOTS_OFFSET + 8 * u64::from(slot)
        } else {
            // 未分配扩展数组的线程已经没有该槽的值。
            let mut pointer = [0; 8];
            call.cpu
                .read(teb + Process::TLS_EXPANSION_SLOTS_OFFSET, &mut pointer)?;
            let base = u64::from_le_bytes(pointer);
            if base == 0 {
                continue;
            }
            base + 8 * u64::from(slot - Process::TLS_SLOT_COUNT)
        };
        call.cpu.write(address, &[0; 8])?;
    }
    Ok(0)
}
