//! Windows 原生信号量的创建、查询、释放。

use winemu_backend_unicorn::Prot;
use zerocopy::{Immutable, IntoBytes, byteorder::little_endian::U32};

use super::{
    ACCESS_VIOLATION, Call, INFO_LENGTH_MISMATCH, INVALID_INFO_CLASS, INVALID_PARAMETER,
    SchedulerServices, dword,
};
use crate::Error;

const ALL_ACCESS: u32 = 0x001f_0003;
const NOT_SUPPORTED: u32 = 0xc000_00bb;

/// SemaphoreBasicInformation 的固定布局。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct BasicInformation {
    count: U32,
    maximum: U32,
}

/// 创建无名信号量，计数和最大值为非负的 LONG。
pub(super) fn create(
    call: &mut Call<'_>,
    scheduler: &mut dyn SchedulerServices,
) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if call.argument(2)? != 0 || access & !ALL_ACCESS != 0 {
        return Ok(NOT_SUPPORTED);
    }
    let initial = dword(call.argument(3)?);
    let maximum = dword(call.argument(4)?);
    if maximum == 0 || maximum > i32::MAX as u32 || initial > maximum {
        return Ok(INVALID_PARAMETER);
    }
    let handle = scheduler.create_semaphore(access, initial, maximum);
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 释放一个或多个计数，并写回未释放前的信号量计数。
pub(super) fn release(
    call: &mut Call<'_>,
    scheduler: &mut dyn SchedulerServices,
) -> Result<u32, Error> {
    let count = dword(call.argument(1)?);
    if count == 0 || count > i32::MAX as u32 {
        return Ok(INVALID_PARAMETER);
    }
    let previous = call.argument(2)?;
    if previous != 0 && !call.cpu.allows_access(previous, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let count = match scheduler.release_semaphore(call.argument(0)?, count) {
        Ok(value) => value,
        Err(status) => return Ok(status),
    };
    if previous != 0 {
        call.cpu.write(previous, &count.to_le_bytes())?;
    }
    Ok(0)
}

/// 读取实际信号量计数和上限。
pub(super) fn query(call: &mut Call<'_>, scheduler: &dyn SchedulerServices) -> Result<u32, Error> {
    if dword(call.argument(1)?) != 0 {
        return Ok(INVALID_INFO_CLASS);
    }
    let length = size_of::<BasicInformation>() as u32;
    if dword(call.argument(3)?) != length {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let (count, maximum) = match scheduler.query_semaphore(call.argument(0)?) {
        Ok(value) => value,
        Err(status) => return Ok(status),
    };
    let output = call.argument(2)?;
    let returned = call.argument(4)?;
    if !call
        .cpu
        .allows_access(output, u64::from(length), Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 4, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let info = BasicInformation {
        count: count.into(),
        maximum: maximum.into(),
    };
    call.cpu.write(output, info.as_bytes())?;
    if returned != 0 {
        call.cpu.write(returned, &length.to_le_bytes())?;
    }
    Ok(0)
}
