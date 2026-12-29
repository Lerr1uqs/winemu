//! Windows 定时队列使用 guest 虚拟时钟与普通 worker 线程执行回调。

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Error, GuestRuntime, STACK_SIZE,
    scheduler::{Wait, WaitResume, WaitTarget, WorkerStart},
};

use super::{Builtin, Effect, dword};

#[derive(Clone, Copy)]
struct Timer {
    queue: u64,
    callback: u64,
    parameter: u64,
    period: u32,
    worker: Option<u32>,
}

/// 定时器句柄和线程 ID 分开，定时器被删除后，已开始的回调仍可自然退出。
#[derive(Default)]
pub(crate) struct Timers {
    queues: BTreeSet<u64>,
    timers: BTreeMap<u64, Timer>,
    workers: BTreeMap<u32, u64>,
    next: u64,
}

impl Timers {
    /// 队列与定时器共用 guest 句柄编号空间。
    fn next_handle(&mut self) -> u64 {
        let handle = 0x6c00_0000 + self.next;
        self.next += 1;
        handle
    }
}

impl GuestRuntime {
    /// 创建定时队列、登记回调或取消符合条件的定时器。
    pub(super) fn timer_api(&mut self, api: Builtin) -> Result<Effect, Error> {
        match api {
            Builtin::TimerQueueCreate => {
                let queue = self.timers.next_handle();
                self.timers.queues.insert(queue);
                Ok(Effect::Return(queue))
            }
            Builtin::TimerCreate => Ok(Effect::Return(self.create_timer()?)),
            Builtin::TimerDelete => self.delete_timer(),
            _ => unreachable!("只派发定时器 API"),
        }
    }

    /// 用默认或一次性执行方式登记回调，首个 worker 在到期前保持等待。
    fn create_timer(&mut self) -> Result<u64, Error> {
        const WT_EXECUTEONLYONCE: u32 = 8;
        let output = self.win_arg(0)?;
        let queue = self.win_arg(1)?;
        let callback = self.win_arg(2)?;
        let parameter = self.win_arg(3)?;
        let due = dword(self.win_arg(4)?);
        let flags = dword(self.win_arg(6)?);
        if queue != 0 && !self.timers.queues.contains(&queue) {
            self.set_last_error(6)?;
            return Ok(0);
        }
        if output == 0 || callback == 0 || flags & !WT_EXECUTEONLYONCE != 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let period = if flags == 0 {
            dword(self.win_arg(5)?)
        } else {
            0
        };
        let worker = match self.start_timer_worker(callback, parameter, due) {
            Ok(worker) => worker,
            Err(Error::AddressSpace) => {
                self.set_last_error(8)?;
                return Ok(0);
            }
            Err(error) => return Err(error),
        };
        let handle = self.timers.next_handle();
        self.timers.timers.insert(
            handle,
            Timer {
                queue,
                callback,
                parameter,
                period,
                worker: Some(worker),
            },
        );
        self.timers.workers.insert(worker, handle);
        self.write(output, &handle.to_le_bytes())?;
        Ok(1)
    }

    /// TIMERPROC 第二个参数为 TRUE，表示此次回调源于到期事件。
    fn start_timer_worker(
        &mut self,
        callback: u64,
        parameter: u64,
        due: u32,
    ) -> Result<u32, Error> {
        let start = WorkerStart::At(self.scheduler.clock + u64::from(due));
        let worker = self.spawn_worker(callback, &[parameter, 1], start)?;
        self.scheduler.close(worker); // 定时线程只对调度器可见。
        Ok(worker)
    }

    /// 回调完成后按周期登记下一次执行。每个定时器同一时刻只有一个回调。
    pub(crate) fn handle_timer_return(&mut self, thread: u32) -> Result<(), Error> {
        let Some(handle) = self.timers.workers.remove(&thread) else {
            return Ok(());
        };
        let timer = self.timers.timers[&handle];
        let next = if timer.period == 0 {
            None
        } else {
            let worker = self.start_timer_worker(timer.callback, timer.parameter, timer.period)?;
            self.timers.workers.insert(worker, handle);
            Some(worker)
        };
        self.timers
            .timers
            .get_mut(&handle)
            .expect("已登记的定时器")
            .worker = next;
        Ok(())
    }

    /// 未到期的回调可以立即取消。同步模式等待已经开始的其他线程完成。
    fn delete_timer(&mut self) -> Result<Effect, Error> {
        let queue = self.win_arg(0)?;
        let handle = self.win_arg(1)?;
        let completion = self.win_arg(2)?;
        let Some(timer) = self
            .timers
            .timers
            .get(&handle)
            .filter(|timer| timer.queue == queue)
        else {
            self.set_last_error(6)?;
            return Ok(Effect::Return(0));
        };
        if completion != 0 && completion != u64::MAX {
            self.set_last_error(50)?;
            return Ok(Effect::Return(0));
        }
        let worker = timer.worker;
        if completion == u64::MAX && worker == Some(self.scheduler.current) {
            self.set_last_error(87)?;
            return Ok(Effect::Return(0));
        }
        self.timers.timers.remove(&handle);
        if let Some(worker) = worker {
            self.timers.workers.remove(&worker);
            if self.thread_start.remove(&worker) {
                let (teb, top) = self.scheduler.discard_worker(worker);
                self.release_thread_tls(worker)?;
                self.cpu.unmap(teb, crate::TEB_SIZE)?;
                self.cpu.unmap(top - STACK_SIZE, STACK_SIZE)?;
                self.record(crate::GuestEvent::ThreadExited {
                    id: worker,
                    code: 0,
                });
            } else if completion == u64::MAX {
                self.suspend(Some(Wait {
                    target: Some(WaitTarget::Thread(worker)),
                    deadline: None,
                    resume: WaitResume::Win32Success,
                }))?;
                return Ok(Effect::Continue);
            } else {
                self.set_last_error(997)?;
                return Ok(Effect::Return(0));
            }
        }
        Ok(Effect::Return(1))
    }
}
