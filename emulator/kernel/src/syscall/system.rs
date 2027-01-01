//! NT 系统信息查询使用的 guest 地址空间和内存布局。

use winemu_backend_unicorn::Prot;
use winemu_pe::PAGE_SIZE;
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32},
};

use crate::{
    Error,
    memory::{GUEST_MEMORY_CAPACITY, MIN_USER_ADDRESS, SCRATCH_END},
    system::{
        BasicSystemInformation, NumaNodeInformation, NumaProcessorMap, ProcessorGroupInformation,
        SystemInfoArgs,
    },
};

use super::{
    ACCESS_VIOLATION, ALLOCATION_GRANULARITY, Call, INFO_LENGTH_MISMATCH, INVALID_INFO_CLASS,
    INVALID_PARAMETER, dword,
};

const SYSTEM_BASIC_INFORMATION: u64 = 0;
const SYSTEM_NUMA_PROCESSOR_MAP: u64 = 55;
const SYSTEM_EMULATION_BASIC_INFORMATION: u64 = 62;
const SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION: u32 = 107;

/// Win32 电量查询使用的 SYSTEM_BATTERY_STATE。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct BatteryState {
    ac_online: u8,
    battery_present: u8,
    charging: u8,
    discharging: u8,
    spare: [u8; 3],
    tag: u8,
    max_capacity: U32,
    remaining_capacity: U32,
    rate: U32,
    estimated_time: U32,
    default_alert_1: U32,
    default_alert_2: U32,
}

/// 基础 guest 以外部电源供电，设备树没有电池。
pub(super) fn power_information(call: &mut Call<'_>) -> Result<u32, Error> {
    if dword(call.argument(0)?) != 5 {
        return Ok(INVALID_INFO_CLASS);
    }
    if call.argument(1)? != 0 || dword(call.argument(2)?) != 0 {
        return Ok(INVALID_PARAMETER);
    }
    let length = size_of::<BatteryState>() as u32;
    if dword(call.argument(4)?) < length {
        return Ok(0xc000_0023);
    }
    let output = call.argument(3)?;
    if !call
        .cpu
        .allows_access(output, u64::from(length), Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let battery = BatteryState {
        ac_online: 1,
        battery_present: 0,
        charging: 0,
        discharging: 0,
        spare: [0; 3],
        tag: 0,
        max_capacity: U32::ZERO,
        remaining_capacity: U32::ZERO,
        rate: U32::ZERO,
        estimated_time: u32::MAX.into(),
        default_alert_1: U32::ZERO,
        default_alert_2: U32::ZERO,
    };
    call.cpu.write(output, battery.as_bytes())?;
    Ok(0)
}

/// 处理器编号输出中的组号、组内编号和保留字节。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct ProcessorNumber {
    group: U16,
    number: u8,
    reserved: u8,
}

/// 单逻辑处理器 guest 的组号与组内编号均为零。
pub(super) fn current_processor(call: &mut Call<'_>) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if output != 0 {
        let number = ProcessorNumber {
            group: U16::ZERO,
            number: 0,
            reserved: 0,
        };
        if !call
            .cpu
            .allows_access(output, size_of::<ProcessorNumber>() as u64, Prot::WRITE)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.write(output, number.as_bytes())?;
    }
    Ok(0)
}

/// 原生进程引导读取 guest 的内存布局和 NUMA 拓扑。
pub(super) fn query(call: &mut Call<'_>) -> Result<u32, Error> {
    let class = call.argument(0)?;
    if class == SYSTEM_NUMA_PROCESSOR_MAP {
        let map = NumaProcessorMap::x64();
        let data = if dword(call.argument(2)?) < size_of::<NumaProcessorMap>() as u32 {
            map.header()
        } else {
            map.as_bytes()
        };
        return write_information(call, data, 1);
    }
    // 堆管理器同时读取本机和仿真地址空间的基本信息；WinEmu 只提供 x64 布局。
    if !matches!(
        class,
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

/// 查询处理器组或 NUMA 节点的实际活动掩码。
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
    match u32::from_le_bytes(relationship) {
        ProcessorGroupInformation::RELATION_GROUP => {
            write_information(call, ProcessorGroupInformation::x64().as_bytes(), 3)
        }
        NumaNodeInformation::RELATION_NUMA_NODE | NumaNodeInformation::RELATION_NUMA_NODE_EX => {
            write_information(call, NumaNodeInformation::x64().as_bytes(), 3)
        }
        _ => Ok(INVALID_PARAMETER),
    }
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
