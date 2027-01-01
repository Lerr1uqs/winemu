//! Win32 临界区与条件变量在同一个 guest 调度器上阻塞和恢复。

use winemu_backend_unicorn::Register;

use crate::{
    Error, GuestRuntime,
    scheduler::{WAIT_TIMEOUT, Wait, WaitResume, WaitTarget},
};

use super::{Builtin, Effect, dword};

/// 条件等待醒来之后，必须重新取得临界区才能返回给调用方。
#[derive(Clone, Copy)]
pub(crate) enum ConditionResume {
    Waiting,
    Reacquire(bool),
}

/// x64 RTL_CRITICAL_SECTION 中由进入和离开操作维护的字段。
struct CriticalSection {
    recursion: u32,
    owner: u64,
}

impl CriticalSection {
    /// 读取递归深度和拥有者，二者与 guest 内存向外暴露的结构一致。
    fn read(runtime: &GuestRuntime, address: u64) -> Result<Self, Error> {
        let mut fields = [0; 12];
        runtime.read(address + 12, &mut fields)?;
        Ok(Self {
            recursion: u32::from_le_bytes(fields[..4].try_into().expect("递归计数长 4 字节")),
            owner: u64::from_le_bytes(fields[4..].try_into().expect("线程句柄长 8 字节")),
        })
    }

    /// 同步更新 LockCount、RecursionCount 和 OwningThread。
    fn write(&self, runtime: &mut GuestRuntime, address: u64) -> Result<(), Error> {
        let mut fields = [0; 16];
        fields[..4].copy_from_slice(&self.recursion.wrapping_sub(1).to_le_bytes());
        fields[4..8].copy_from_slice(&self.recursion.to_le_bytes());
        fields[8..].copy_from_slice(&self.owner.to_le_bytes());
        runtime.write(address + 8, &fields)
    }
}

impl GuestRuntime {
    /// 创建、进入、离开和删除 Windows 临界区。
    pub(super) fn critical_api(&mut self, api: Builtin) -> Result<Effect, Error> {
        let address = self.win_arg(0)?;
        let value = match api {
            Builtin::CriticalInitialize(spin) => {
                let count = if spin { dword(self.win_arg(1)?) } else { 0 };
                let mut data = [0; 40];
                data[8..12].fill(0xff); // LockCount 为 -1 时，空闲且无拥有者。
                data[32..36].copy_from_slice(&count.to_le_bytes());
                self.write(address, &data)?;
                u64::from(spin)
            }
            Builtin::CriticalEnter | Builtin::CriticalTryEnter => {
                let entered = self.acquire_critical(address)?;
                if matches!(api, Builtin::CriticalTryEnter) {
                    u64::from(entered)
                } else if entered {
                    0
                } else {
                    return self.park_on_critical(address);
                }
            }
            Builtin::CriticalLeave => {
                self.release_critical(address)?;
                0
            }
            Builtin::CriticalDelete => {
                if CriticalSection::read(self, address)?.recursion != 0 {
                    return Err(Error::Input("不能删除仍被持有的临界区"));
                }
                self.write(address, &[0; 40])?;
                0
            }
            _ => unreachable!("只派发临界区 API"),
        };
        Ok(Effect::Return(value))
    }

    /// 查询临界区是否可取得；同一线程可递归进入。
    fn acquire_critical(&mut self, address: u64) -> Result<bool, Error> {
        let mut lock = CriticalSection::read(self, address)?;
        let thread = u64::from(self.scheduler.current);
        if lock.recursion != 0 && lock.owner != thread {
            return Ok(false);
        }
        lock.owner = thread;
        lock.recursion += 1;
        lock.write(self, address)?;
        Ok(true)
    }

    /// 释放一层临界区，最后一层释放后允许已停驻的线程重新竞争。
    fn release_critical(&mut self, address: u64) -> Result<(), Error> {
        let mut lock = CriticalSection::read(self, address)?;
        if lock.recursion == 0 || lock.owner != u64::from(self.scheduler.current) {
            return Err(Error::Input("当前线程没有持有该临界区"));
        }
        lock.recursion -= 1;
        if lock.recursion == 0 {
            lock.owner = 0;
            self.scheduler.wake(address);
        }
        lock.write(self, address)
    }

    /// 保留当前 API 入口，等待临界区释放后重试。
    fn park_on_critical(&mut self, address: u64) -> Result<Effect, Error> {
        let from = self.scheduler.current;
        self.scheduler
            .park(&mut self.cpu, address, &mut self.completions)?;
        self.record_switch(from)?;
        Ok(Effect::Continue)
    }

    /// 条件变量等待期间释放临界区，收到信号或超时后恢复其持有状态。
    pub(super) fn condition_sleep(&mut self) -> Result<Effect, Error> {
        let condition = self.win_arg(0)?;
        let critical = self.win_arg(1)?;
        let thread = self.scheduler.current;
        let Some(resume) = self.condition_waits.get(&thread).copied() else {
            let timeout = dword(self.win_arg(2)?);
            if CriticalSection::read(self, critical)?.recursion != 1 {
                return Err(Error::Input("条件变量要求临界区只持有一层"));
            }
            self.release_critical(critical)?;
            self.condition_waits
                .insert(thread, ConditionResume::Waiting);
            self.suspend(Some(Wait {
                target: Some(WaitTarget::Condition(condition)),
                deadline: (timeout != u32::MAX).then(|| self.scheduler.clock + u64::from(timeout)),
                resume: WaitResume::Status,
            }))?;
            return Ok(Effect::Continue);
        };
        let signaled = match resume {
            ConditionResume::Waiting => self.cpu.reg(Register::RAX)? != WAIT_TIMEOUT,
            ConditionResume::Reacquire(signaled) => signaled,
        };
        if !self.acquire_critical(critical)? {
            self.condition_waits
                .insert(thread, ConditionResume::Reacquire(signaled));
            return self.park_on_critical(critical);
        }
        self.condition_waits.remove(&thread);
        if !signaled {
            self.set_last_error(1460)?;
        }
        Ok(Effect::Return(u64::from(signaled)))
    }
}
