//! NT 主令牌与有效线程令牌的只读查询。

use winemu_backend_unicorn::Prot;

use super::{
    ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_INFO_CLASS, INVALID_PARAMETER,
    SchedulerServices, dword,
};
use crate::{
    Error,
    processes::Processes,
    token::{Information, TOKEN_QUERY},
};

const ACCESS_DENIED: u32 = 0xc000_0022;
const BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const NO_TOKEN: u32 = 0xc000_007c;

/// 区分不存在的线程句柄和当前 guest 线程没有模拟令牌的正常结果。
pub(super) fn open_thread(
    call: &Call<'_>,
    scheduler: &dyn SchedulerServices,
    extended: bool,
) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    if handle != u64::MAX - 1 && !scheduler.is_thread_handle(handle) {
        return Ok(INVALID_HANDLE);
    }
    if !call
        .cpu
        .allows_access(call.argument(if extended { 4 } else { 3 })?, 8, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    Ok(NO_TOKEN)
}

/// 打开当前进程主令牌，共用 Win32 开放的查询访问掩码。
pub(super) fn open(
    call: &mut Call<'_>,
    processes: &mut Processes,
    extended: bool,
) -> Result<u32, Error> {
    let output = call.argument(if extended { 3 } else { 2 })?;
    if extended && dword(call.argument(2)?) != 0 {
        return Ok(INVALID_PARAMETER);
    }
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    match processes.open_token(call.argument(0)?, dword(call.argument(1)?)) {
        Ok(handle) => {
            call.cpu.write(output, &handle.to_le_bytes())?;
            Ok(0)
        }
        Err(5) => Ok(ACCESS_DENIED),
        Err(_) => Ok(INVALID_HANDLE),
    }
}

/// 解析真实主令牌句柄或伪句柄，按 NT 的长度探测约定填充输出。
pub(super) fn query(call: &mut Call<'_>, processes: &Processes) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    match handle as i64 {
        -5 => return Ok(NO_TOKEN),
        -4 | -6 => {}
        _ => match processes.token_access(handle) {
            Some(access) if access & TOKEN_QUERY != 0 => {}
            Some(_) => return Ok(ACCESS_DENIED),
            None => return Ok(INVALID_HANDLE),
        },
    }
    let Some(info) = Information::from_class(dword(call.argument(1)?)) else {
        return Ok(INVALID_INFO_CLASS);
    };
    let returned = call.argument(4)?;
    let required = info.length();
    if returned != 0 {
        if !call.cpu.allows_access(returned, 4, Prot::WRITE)? {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.write(returned, &required.to_le_bytes())?;
    }
    if dword(call.argument(3)?) < required {
        return Ok(BUFFER_TOO_SMALL);
    }
    let output = call.argument(2)?;
    if !call
        .cpu
        .allows_access(output, u64::from(required), Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    info.write(output, |bytes| call.cpu.write(output, bytes))
        .ok_or(Error::SyscallArgument)??;
    Ok(0)
}
