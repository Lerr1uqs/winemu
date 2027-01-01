//! Windows 固定地址的用户态共享数据页。

use winemu_backend_unicorn::{Machine, Prot};
use winemu_pe::PAGE_SIZE;
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32},
};

use crate::{
    Error,
    system::{
        ACTIVE_GROUP_COUNT, ACTIVE_PROCESSOR_COUNT, OS_BUILD_NUMBER, OS_MAJOR_VERSION,
        OS_MINOR_VERSION, OS_PRODUCT_TYPE, file_time, performance_counter,
    },
};

const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;

/// 与 PEB 一致的内核版本及产品类型，从共享页的 NtBuildNumber 开始。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct SharedVersion {
    build: U32,
    product_type: U32,
    product_type_is_valid: u8,
    reserved: u8,
    processor_architecture: U16,
    major: U32,
    minor: U32,
}

/// 固定共享页中供锁和线程池使用的处理器数据，从 CyclesPerYield 开始。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct SharedProcessorData {
    cycles_per_yield: U16,
    reserved_before_counts: [u8; 0xe8],
    active_processors: U32,
    active_groups: u8,
}

/// 保存当前 guest 已经发布到共享页的虚拟时间。
pub struct SharedUserData {
    clock_ms: u64,
}

impl SharedUserData {
    /// 创建 guest 进程时映射只读页并写入初始时间。
    pub fn install(cpu: &mut Machine) -> Result<Self, Error> {
        // 分派标志沿用清零页，原生 ntdll 的 thunk 使用 x64 SYSCALL。
        cpu.map(KUSER_SHARED_DATA, PAGE_SIZE, Prot::READ)?;
        let version = SharedVersion {
            build: u32::from(OS_BUILD_NUMBER).into(),
            product_type: u32::from(OS_PRODUCT_TYPE).into(),
            product_type_is_valid: 1,
            reserved: 0,
            processor_architecture: 9.into(), // PROCESSOR_ARCHITECTURE_AMD64
            major: OS_MAJOR_VERSION.into(),
            minor: OS_MINOR_VERSION.into(),
        };
        cpu.write(KUSER_SHARED_DATA + 0x260, version.as_bytes())?;
        // 使用 Windows 启动阶段的 10 周期校准值，原生 SRW 锁用它计算自旋次数。
        let processors = SharedProcessorData {
            cycles_per_yield: 10.into(),
            reserved_before_counts: [0; 0xe8],
            active_processors: u32::from(ACTIVE_PROCESSOR_COUNT).into(),
            active_groups: ACTIVE_GROUP_COUNT,
        };
        cpu.write(KUSER_SHARED_DATA + 0x2d6, processors.as_bytes())?;
        Self::write_clock(cpu, 0)?;
        Ok(Self { clock_ms: 0 })
    }

    /// 当前虚拟时钟变化时，在恢复 guest 执行前发布新的时间。
    pub fn publish_clock(&mut self, cpu: &mut Machine, clock_ms: u64) -> Result<(), Error> {
        if clock_ms != self.clock_ms {
            Self::write_clock(cpu, clock_ms)?;
            self.clock_ms = clock_ms;
        }
        Ok(())
    }

    /// 按 KSYSTEM_TIME 的布局写入 InterruptTime 和 SystemTime 及其高位副本。
    fn write_clock(cpu: &mut Machine, clock_ms: u64) -> Result<(), Error> {
        for (offset, time) in [
            (0x08, performance_counter(clock_ms)),
            (0x14, file_time(clock_ms)),
        ] {
            let value = time.to_le_bytes();
            let mut bytes = [0; 12];
            bytes[..8].copy_from_slice(&value);
            bytes[8..].copy_from_slice(&value[4..]);
            cpu.write(KUSER_SHARED_DATA + offset, &bytes)?;
        }
        Ok(())
    }
}
