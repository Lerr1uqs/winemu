//! NT 进程信息查询中由 guest 进程身份派生的字段。

use winemu_backend_unicorn::Prot;

use crate::{Error, PEB_ADDRESS, PROCESS_ID, THREAD_ID};

use super::{
    ACCESS_VIOLATION, CURRENT_PROCESS, Call, INFO_LENGTH_MISMATCH, INVALID_HANDLE,
    INVALID_INFO_CLASS, INVALID_PARAMETER, OBJECT_NAME_NOT_FOUND,
};

const PROCESS_COOKIE: u64 = 36;
const PROCESS_BASIC_INFORMATION: u64 = 0;

/// 返回当前 guest 进程的基本身份或堆管理器用到的 Cookie。
pub(super) fn query(call: &mut Call<'_>) -> Result<u32, Error> {
    if call.argument(0)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let class = call.argument(1)?;
    let basic = [259, PEB_ADDRESS, 1, 8, u64::from(PROCESS_ID), 0].map(u64::to_le_bytes);
    let cookie = ((PROCESS_ID << 16) | THREAD_ID).to_le_bytes();
    let data = match class {
        PROCESS_COOKIE => cookie.as_slice(),
        PROCESS_BASIC_INFORMATION => {
            // x64 结构依次保存退出状态、PEB、亲和性、优先级、PID 和父 PID。
            zerocopy::IntoBytes::as_bytes(&basic)
        }
        _ => return Ok(INVALID_INFO_CLASS),
    };
    let length = u32::try_from(data.len()).expect("系统结构长度");
    let size = call.argument(3)?;
    if size < u64::from(length) || (class == PROCESS_COOKIE && size != u64::from(length)) {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let buffer = call.argument(2)?;
    let returned = call.argument(4)?;
    if !call
        .cpu
        .allows_access(buffer, u64::from(length), Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 4, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(buffer, data)?;
    if returned != 0 {
        call.cpu.write(returned, &length.to_le_bytes())?;
    }
    Ok(0)
}

/// 查询当前 guest 的产品策略。基础配置没有加载任何授权描述符。
pub(super) fn query_license(call: &Call<'_>) -> Result<u32, Error> {
    match call.unicode_string(call.argument(0)?)? {
        Err(status) => return Ok(status),
        Ok(name) if name.is_empty() => return Ok(INVALID_PARAMETER),
        Ok(_) => {}
    }
    if !call.cpu.allows_access(call.argument(4)?, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    Ok(OBJECT_NAME_NOT_FOUND)
}
