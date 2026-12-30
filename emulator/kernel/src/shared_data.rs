//! Windows 固定地址的用户态共享数据页。

use winemu_backend_unicorn::{Machine, Prot};
use winemu_pe::PAGE_SIZE;

use crate::{
    Error,
    system::{ACTIVE_GROUP_COUNT, ACTIVE_PROCESSOR_COUNT, file_time, performance_counter},
};

const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;

/// 保存当前 guest 已经发布到共享页的虚拟时间。
pub struct SharedUserData {
    clock_ms: u64,
}

impl SharedUserData {
    /// 创建 guest 进程时映射只读页并写入初始时间。
    pub fn install(cpu: &mut Machine) -> Result<Self, Error> {
        // 分派标志沿用清零页，原生 ntdll 的 thunk 使用 x64 SYSCALL。
        cpu.map(KUSER_SHARED_DATA, PAGE_SIZE, Prot::READ)?;
        // 线程池直接读取共享页上的活动逻辑处理器与组数量。
        cpu.write(
            KUSER_SHARED_DATA + 0x3c0,
            &u32::from(ACTIVE_PROCESSOR_COUNT).to_le_bytes(),
        )?;
        cpu.write(KUSER_SHARED_DATA + 0x3c4, &[ACTIVE_GROUP_COUNT])?;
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
