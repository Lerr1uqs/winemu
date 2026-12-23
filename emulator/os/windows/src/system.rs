//! 由模拟器架构和地址布局提供的 `SYSTEM_INFO`。

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

/// x64 `SYSTEM_INFO` 的内存表示。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct SystemInfo {
    architecture: U16,
    reserved: U16,
    page_size: U32,
    min_address: U64,
    max_address: U64,
    active_mask: U64,
    processor_count: U32,
    processor_type: U32,
    allocation_granularity: U32,
    processor_level: U16,
    processor_revision: U16,
}

pub struct SystemInfoArgs {
    pub page_size: u32,
    pub minimum_address: u64,
    pub maximum_address: u64,
    pub allocation_granularity: u32,
}

impl SystemInfo {
    /// 投影 `WinEmu` 的 x64 单虚拟 CPU 和实际地址空间参数。
    #[must_use]
    pub fn x64(args: &SystemInfoArgs) -> Self {
        Self {
            architecture: 9.into(),
            reserved: U16::ZERO,
            page_size: args.page_size.into(),
            min_address: args.minimum_address.into(),
            max_address: args.maximum_address.into(),
            active_mask: 1.into(),
            processor_count: 1.into(),
            processor_type: 8664.into(),
            allocation_granularity: args.allocation_granularity.into(),
            processor_level: U16::ZERO,
            processor_revision: U16::ZERO,
        }
    }
}
