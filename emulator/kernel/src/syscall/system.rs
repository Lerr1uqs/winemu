//! NT 系统信息查询使用的 guest 地址空间和内存布局。

use winemu_backend_unicorn::Prot;
use winemu_pe::PAGE_SIZE;
use zerocopy::IntoBytes;

use crate::{
    Error,
    memory::{GUEST_MEMORY_CAPACITY, MIN_USER_ADDRESS, SCRATCH_END},
    system::{BasicSystemInformation, ProcessorGroupInformation, SystemInfoArgs},
};

use super::{
    ACCESS_VIOLATION, ALLOCATION_GRANULARITY, Call, INFO_LENGTH_MISMATCH, INVALID_INFO_CLASS,
    INVALID_PARAMETER, dword,
};

const SYSTEM_BASIC_INFORMATION: u64 = 0;
const SYSTEM_EMULATION_BASIC_INFORMATION: u64 = 62;
const SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION: u32 = 107;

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
    write_information(call, result.as_bytes(), 1)
}

/// 查询原生线程池启动需要的处理器组及活动掩码。
pub(super) fn query_extended(call: &mut Call<'_>) -> Result<u32, Error> {
    if dword(call.argument(0)?) != SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    if dword(call.argument(2)?) != 4 {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let input = call.argument(1)?;
    if !call.cpu.allows_access(input, 4, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut relationship = [0; 4];
    call.cpu.read(input, &mut relationship)?;
    if u32::from_le_bytes(relationship) != ProcessorGroupInformation::RELATION_GROUP {
        return Ok(INVALID_PARAMETER);
    }
    write_information(call, ProcessorGroupInformation::x64().as_bytes(), 3)
}

/// 两种系统信息接口均以长度查询和可写缓冲区发布结构。
fn write_information(call: &mut Call<'_>, data: &[u8], output_arg: usize) -> Result<u32, Error> {
    let required = u32::try_from(data.len()).expect("x64 系统基本信息结构长度");
    let output = call.argument(output_arg)?;
    let size = dword(call.argument(output_arg + 1)?);
    let returned = call.argument(output_arg + 2)?;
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
