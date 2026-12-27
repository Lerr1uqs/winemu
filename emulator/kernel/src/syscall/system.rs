//! NT 系统信息查询使用的 guest 地址空间和内存布局。

use winemu_backend_unicorn::Prot;
use winemu_pe::PAGE_SIZE;
use zerocopy::IntoBytes;

use crate::{
    Error,
    memory::{GUEST_MEMORY_CAPACITY, MIN_USER_ADDRESS, SCRATCH_END},
    system::{BasicSystemInformation, SystemInfoArgs},
};

use super::{
    ACCESS_VIOLATION, ALLOCATION_GRANULARITY, Call, INFO_LENGTH_MISMATCH, INVALID_INFO_CLASS, dword,
};

const SYSTEM_BASIC_INFORMATION: u64 = 0;
const SYSTEM_EMULATION_BASIC_INFORMATION: u64 = 62;

/// 原生堆引导时读取与 guest 虚拟页布局一致的系统元数据。
pub(super) fn query(call: &mut Call<'_>) -> Result<u32, Error> {
    // 堆管理器同时读取本机和仿真地址空间的基本信息；WinEmu 只提供 x64 布局。
    if !matches!(
        call.argument(0)?,
        SYSTEM_BASIC_INFORMATION | SYSTEM_EMULATION_BASIC_INFORMATION
    ) {
        return Ok(INVALID_INFO_CLASS);
    }
    let result = BasicSystemInformation::x64(
        &SystemInfoArgs {
            page_size: u32::try_from(PAGE_SIZE).expect("x64 页大小"),
            minimum_address: MIN_USER_ADDRESS,
            maximum_address: SCRATCH_END - 1,
            allocation_granularity: u32::try_from(ALLOCATION_GRANULARITY).expect("x64 分配粒度"),
        },
        u32::try_from(GUEST_MEMORY_CAPACITY / PAGE_SIZE).expect("guest 物理页数"),
    );
    let data = result.as_bytes();
    let required = u32::try_from(data.len()).expect("x64 系统基本信息结构长度");
    let output = call.argument(1)?;
    let size = dword(call.argument(2)?);
    let returned = call.argument(3)?;
    if returned != 0 {
        if !call.cpu.allows_access(returned, 4, Prot::WRITE)? {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.write(returned, &required.to_le_bytes())?;
    }
    if size < required {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    if !call
        .cpu
        .allows_access(output, data.len() as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(output, data)?;
    Ok(0)
}
