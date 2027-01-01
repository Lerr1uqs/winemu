//! 由模拟器架构和地址布局提供的 `SYSTEM_INFO`。

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

// FILETIME 从 1601-01-01 起计数，guest 的毫秒时钟从 2020-01-01 UTC 开始。
pub(crate) const GUEST_EPOCH_FILETIME: u64 = 132_223_104_000_000_000;
pub(crate) const TICKS_PER_MILLISECOND: u64 = 10_000;
pub const PERFORMANCE_FREQUENCY: u64 = TICKS_PER_MILLISECOND * 1000;
pub(crate) const ACTIVE_PROCESSOR_COUNT: u8 = 1;
pub(crate) const ACTIVE_GROUP_COUNT: u8 = 1;
pub(crate) const ACTIVE_PROCESSOR_MASK: u64 = 1;
/// 已配对 System32 资产的 guest 系统版本。
pub const OS_MAJOR_VERSION: u32 = 10;
pub const OS_MINOR_VERSION: u32 = 0;
pub const OS_BUILD_NUMBER: u16 = 26100;
pub const OS_PLATFORM_ID: u32 = 2; // VER_PLATFORM_WIN32_NT
pub const OS_PRODUCT_TYPE: u8 = 1; // VER_NT_WORKSTATION

/// 读取固定频率的性能计数，与 guest 毫秒时钟同步推进。
#[must_use]
pub fn performance_counter(clock_ms: u64) -> u64 {
    clock_ms.saturating_mul(TICKS_PER_MILLISECOND)
}

/// 把调度器毫秒转换成 Win32 和 NT 共用的绝对时间。
#[must_use]
pub fn file_time(clock_ms: u64) -> u64 {
    GUEST_EPOCH_FILETIME.saturating_add(performance_counter(clock_ms))
}

/// Windows `SYSTEMTIME`，A/W 调用共享同一份 UTC guest 时钟。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct SystemTime {
    year: U16,
    month: U16,
    day_of_week: U16,
    day: U16,
    hour: U16,
    minute: U16,
    second: U16,
    millisecond: U16,
}

impl SystemTime {
    /// 将同一个 FILETIME 按公历拆分成日历字段，1601-01-01 为周一。
    #[must_use]
    pub fn from_guest_clock(clock_ms: u64) -> Self {
        const MILLIS_PER_DAY: u64 = 86_400_000;
        const DAYS_PER_CYCLE: u64 = 146_097; // 公历每 400 年重复一次闰年分布。
        let milliseconds = file_time(clock_ms) / TICKS_PER_MILLISECOND;
        let days = milliseconds / MILLIS_PER_DAY;
        let mut year = 1601 + 400 * (days / DAYS_PER_CYCLE);
        let mut day = days % DAYS_PER_CYCLE;
        let leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        loop {
            let length = 365 + u64::from(leap(year));
            if day < length {
                break;
            }
            day -= length;
            year += 1;
        }
        let mut month = 1;
        for length in [
            31,
            28 + u64::from(leap(year)),
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ] {
            if day < length {
                break;
            }
            day -= length;
            month += 1;
        }
        let word = |value| U16::new(u16::try_from(value).expect("FILETIME 日历各字段小于 65536"));
        Self {
            year: word(year),
            month: word(month),
            day_of_week: word((days + 1) % 7),
            day: word(day + 1),
            hour: word(milliseconds / 3_600_000 % 24),
            minute: word(milliseconds / 60_000 % 60),
            second: word(milliseconds / 1_000 % 60),
            millisecond: word(milliseconds % 1_000),
        }
    }
}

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
            active_mask: ACTIVE_PROCESSOR_MASK.into(),
            processor_count: u32::from(ACTIVE_PROCESSOR_COUNT).into(),
            processor_type: 8664.into(),
            allocation_granularity: args.allocation_granularity.into(),
            processor_level: U16::ZERO,
            processor_revision: U16::ZERO,
        }
    }
}

/// `NtQuerySystemInformation` 的 x64 `SystemBasicInformation` 布局。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct BasicSystemInformation {
    reserved: U32,
    timer_resolution: U32,
    page_size: U32,
    physical_pages: U32,
    first_page: U32,
    last_page: U32,
    allocation_granularity: U32,
    alignment: U32,
    minimum_address: U64,
    maximum_address: U64,
    processor_mask: U64,
    processor_count: u8,
    tail: [u8; 7],
}

impl BasicSystemInformation {
    /// 根据 guest 地址布局和可分配池构造系统查询结果。
    #[must_use]
    pub fn x64(args: &SystemInfoArgs, physical_pages: u32) -> Self {
        Self {
            reserved: U32::ZERO,
            timer_resolution: 10_000.into(),
            page_size: args.page_size.into(),
            physical_pages: physical_pages.into(),
            first_page: 1.into(),
            last_page: physical_pages.into(),
            allocation_granularity: args.allocation_granularity.into(),
            alignment: U32::ZERO,
            minimum_address: args.minimum_address.into(),
            maximum_address: args.maximum_address.into(),
            processor_mask: ACTIVE_PROCESSOR_MASK.into(),
            processor_count: ACTIVE_PROCESSOR_COUNT,
            tail: [0; 7],
        }
    }
}

/// x64 SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX 的单组记录。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub(crate) struct ProcessorGroupInformation {
    relationship: U32,
    size: U32,
    maximum_group_count: U16,
    active_group_count: U16,
    reserved: [u8; 20],
    maximum_processor_count: u8,
    active_processor_count: u8,
    group_reserved: [u8; 38],
    active_processor_mask: U64,
}

impl ProcessorGroupInformation {
    pub(crate) const RELATION_GROUP: u32 = 4;

    /// 与 SYSTEM_INFO、系统基本信息和共享页使用相同的单 CPU 拓扑。
    pub(crate) fn x64() -> Self {
        Self {
            relationship: Self::RELATION_GROUP.into(),
            size: u32::try_from(size_of::<Self>())
                .expect("处理器组结构长度")
                .into(),
            maximum_group_count: u16::from(ACTIVE_GROUP_COUNT).into(),
            active_group_count: u16::from(ACTIVE_GROUP_COUNT).into(),
            reserved: [0; 20],
            maximum_processor_count: ACTIVE_PROCESSOR_COUNT,
            active_processor_count: ACTIVE_PROCESSOR_COUNT,
            group_reserved: [0; 38],
            active_processor_mask: ACTIVE_PROCESSOR_MASK.into(),
        }
    }
}

/// Windows x64 GROUP_AFFINITY。基础 guest 的唯一处理器位于第零组。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct GroupAffinity {
    mask: U64,
    group: U16,
    reserved: [U16; 3],
}

impl GroupAffinity {
    /// 供 NUMA 查询共用的单组活动掩码。
    fn guest() -> Self {
        Self {
            mask: ACTIVE_PROCESSOR_MASK.into(),
            group: U16::ZERO,
            reserved: [U16::ZERO; 3],
        }
    }
}

/// SystemNumaProcessorMap 返回最高节点号和从节点零开始的组掩码。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub(crate) struct NumaProcessorMap {
    highest_node: U32,
    reserved: U32,
    affinity: GroupAffinity,
}

impl NumaProcessorMap {
    /// 单节点 guest 的变长输出只包含第零项。
    pub(crate) fn x64() -> Self {
        Self {
            highest_node: U32::ZERO,
            reserved: U32::ZERO,
            affinity: GroupAffinity::guest(),
        }
    }

    /// 缓冲区只容得下节点号时，内核仅返回最高节点号。
    pub(crate) fn header(&self) -> &[u8] {
        self.highest_node.as_bytes()
    }
}

/// SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX 的单节点 NUMA 记录。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub(crate) struct NumaNodeInformation {
    relationship: U32,
    size: U32,
    node: U32,
    reserved: [u8; 18],
    group_count: U16,
    affinity: GroupAffinity,
}

impl NumaNodeInformation {
    pub(crate) const RELATION_NUMA_NODE: u32 = 1;
    pub(crate) const RELATION_NUMA_NODE_EX: u32 = 6;

    /// 两种请求都返回 RelationNumaNode 记录，扩展查询可携带多个组。
    pub(crate) fn x64() -> Self {
        Self {
            relationship: Self::RELATION_NUMA_NODE.into(),
            size: (size_of::<Self>() as u32).into(),
            node: U32::ZERO,
            reserved: [0; 18],
            group_count: u16::from(ACTIVE_GROUP_COUNT).into(),
            affinity: GroupAffinity::guest(),
        }
    }
}

/// Windows x64 MEMORYSTATUSEX 的布局，数值来自虚拟分配账本。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct MemoryStatus {
    length: U32,
    load: U32,
    total_physical: U64,
    available_physical: U64,
    total_page_file: U64,
    available_page_file: U64,
    total_virtual: U64,
    available_virtual: U64,
    available_extended_virtual: U64,
}

pub struct MemoryStatusArgs {
    pub capacity: u64,
    pub virtual_capacity: u64,
    pub reserved: u64,
    pub committed: u64,
}

impl MemoryStatus {
    /// 将分配上限、预留页和提交页投影成 guest 独立的内存视图。
    ///
    /// # Panics
    ///
    /// 调用方传入的容量必须大于零，提交与预留都必须在容量内。
    #[must_use]
    pub fn from_usage(args: &MemoryStatusArgs) -> Self {
        let load = u32::try_from(args.committed * 100 / args.capacity).expect("百分比不超过 100");
        let physical = args.capacity - args.committed;
        Self {
            length: 64.into(),
            load: load.into(),
            total_physical: args.capacity.into(),
            available_physical: physical.into(),
            total_page_file: args.capacity.into(),
            available_page_file: physical.into(),
            total_virtual: args.virtual_capacity.into(),
            available_virtual: (args.virtual_capacity - args.reserved).into(),
            available_extended_virtual: U64::ZERO,
        }
    }
}

/// Windows 时区结构，固定 UTC guest 没有夏令时切换。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct TimeZoneInformation {
    bias: U32,
    standard_name: [U16; 32],
    standard_date: [u8; 16],
    standard_bias: U32,
    daylight_name: [U16; 32],
    daylight_date: [u8; 16],
    daylight_bias: U32,
}

impl TimeZoneInformation {
    /// 返回 UTC 的静态时区元数据。
    #[must_use]
    pub fn utc() -> Self {
        let mut standard_name = [U16::ZERO; 32];
        for (slot, unit) in standard_name
            .iter_mut()
            .zip("Coordinated Universal Time".encode_utf16())
        {
            *slot = unit.into();
        }
        Self {
            bias: U32::ZERO,
            standard_name,
            standard_date: [0; 16],
            standard_bias: U32::ZERO,
            daylight_name: [U16::ZERO; 32],
            daylight_date: [0; 16],
            daylight_bias: U32::ZERO,
        }
    }
}
