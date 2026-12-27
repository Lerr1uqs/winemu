//! NT 进程信息查询中由 guest 进程身份派生的字段。

use winemu_backend_unicorn::Prot;

use crate::{Error, PROCESS_ID, THREAD_ID};

use super::{
    ACCESS_VIOLATION, CURRENT_PROCESS, Call, INFO_LENGTH_MISMATCH, INVALID_HANDLE,
    INVALID_INFO_CLASS,
};

const PROCESS_COOKIE: u64 = 36;

/// 堆引导使用当前 guest 的 `ProcessCookie`。
pub(super) fn query(call: &mut Call<'_>) -> Result<u32, Error> {
    if call.argument(0)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    if call.argument(1)? != PROCESS_COOKIE {
        return Ok(INVALID_INFO_CLASS);
    }
    if call.argument(3)? != 4 {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let buffer = call.argument(2)?;
    let returned = call.argument(4)?;
    if !call.cpu.allows_access(buffer, 4, Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 4, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let cookie = (PROCESS_ID << 16) | THREAD_ID;
    call.cpu.write(buffer, &cookie.to_le_bytes())?;
    if returned != 0 {
        call.cpu.write(returned, &4_u32.to_le_bytes())?;
    }
    Ok(0)
}
