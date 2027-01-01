//! 以 guest 线程调度实现 Windows 一次性初始化对象。

use crate::windows::Builtin;

use crate::{
    Error, GuestRuntime,
    windows::{Effect, dword},
};

const CHECK_ONLY: u32 = 1;
const ASYNC: u32 = 2;
const INIT_FAILED: u32 = 4;
const SYNC_PENDING: u64 = 1;
const COMPLETE: u64 = 2;
const ASYNC_PENDING: u64 = 3;

impl GuestRuntime {
    /// 校验 `INIT_ONCE` 的地址并执行一次性初始化路由。
    pub(crate) fn init_once(&mut self, api: Builtin) -> Result<Effect, Error> {
        let address = self.win_arg(0)?;
        if address == 0 || address & 7 != 0 {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        if matches!(api, Builtin::InitOnceInitialize) {
            self.write(address, &[0; 8])?;
            return Ok(Effect::Return(0));
        }
        let mut encoded = [0; 8];
        self.read(address, &mut encoded)?;
        let state = u64::from_le_bytes(encoded);
        if matches!(api, Builtin::InitOnceBegin) {
            self.init_once_begin(address, state)
        } else {
            self.init_once_complete(address, state)
        }
    }

    /// 选择一个同步初始化者。其余同步调用在原 ABI 入口暂停，完成后重读状态。
    fn init_once_begin(&mut self, address: u64, state: u64) -> Result<Effect, Error> {
        let flags = dword(self.win_arg(1)?);
        let pending = self.win_arg(2)?;
        let context = self.win_arg(3)?;
        if pending == 0 || !matches!(flags, 0 | CHECK_ONLY | ASYNC) {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        if state & 3 == COMPLETE {
            self.write(pending, &[0; 4])?;
            if context != 0 {
                self.write(context, &(state & !3).to_le_bytes())?;
            }
            return Ok(Effect::Return(1));
        }
        if flags == CHECK_ONLY {
            self.set_last_error(31)?;
            return Ok(Effect::Return(0));
        }
        match (flags, state) {
            (0, 0) => {
                self.write(address, &SYNC_PENDING.to_le_bytes())?;
                self.once_owners.insert(address, self.scheduler.current);
            }
            (ASYNC, 0) => self.write(address, &ASYNC_PENDING.to_le_bytes())?,
            (ASYNC, ASYNC_PENDING) => {}
            (0, SYNC_PENDING) => {
                let from = self.scheduler.current;
                if self.once_owners.get(&address) == Some(&from) {
                    return Err(Error::Deadlock);
                }
                self.scheduler
                    .park(&mut self.cpu, address, &mut self.completions)?;
                self.record_switch(from)?;
                return Ok(Effect::Continue);
            }
            _ => {
                self.set_last_error(87)?;
                return Ok(Effect::Return(0));
            }
        }
        self.write(pending, &1_u32.to_le_bytes())?;
        Ok(Effect::Return(1))
    }

    /// 发布完成后的上下文；同步失败时重置对象并允许其它调用者重试。
    fn init_once_complete(&mut self, address: u64, state: u64) -> Result<Effect, Error> {
        let flags = dword(self.win_arg(1)?);
        let context = self.win_arg(2)?;
        let sync = state == SYNC_PENDING
            && self.once_owners.get(&address) == Some(&self.scheduler.current);
        let next = match (flags, state, context & 3) {
            (0, SYNC_PENDING, 0) if sync => context | COMPLETE,
            (INIT_FAILED, SYNC_PENDING, 0) if sync && context == 0 => 0,
            (ASYNC, ASYNC_PENDING, 0) => context | COMPLETE,
            (_, state, _) if state & 3 == COMPLETE => {
                self.set_last_error(31)?;
                return Ok(Effect::Return(0));
            }
            _ => {
                self.set_last_error(87)?;
                return Ok(Effect::Return(0));
            }
        };
        self.write(address, &next.to_le_bytes())?;
        if sync {
            self.once_owners.remove(&address);
            self.scheduler.wake(address);
        }
        Ok(Effect::Return(1))
    }
}
