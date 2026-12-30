//! 单宿主线程上的确定性 Windows guest 线程调度。

use std::collections::BTreeMap;

use winemu_backend_unicorn::{CpuState, Machine, Register};
use winemu_kernel::{
    TEB_ADDRESS, THREAD_ID,
    syscall::{STATUS_ALERTED, SchedulerServices},
};

use crate::{Error, STACK_TOP, abi, windows::objects::Objects};

pub(crate) const QUANTUM: u64 = 1_000;
pub(crate) const WAIT_TIMEOUT: u64 = 258;

enum State {
    Inactive,
    Running,
    Ready(CpuState),
    Suspended(CpuState),
    Waiting(CpuState, Wait),
    Parked(CpuState, u64),
    Exited(u32),
}

/// 等待目标与虚拟毫秒截止时间。
#[derive(Clone, Copy)]
pub(crate) struct Wait {
    pub(crate) target: Option<WaitTarget>,
    pub(crate) deadline: Option<u64>,
    pub(crate) resume: WaitResume,
}

/// 一个同步等待的目标，已发出的信号会记在等待者上直到线程恢复。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitTarget {
    Thread(u32),
    Object(u64),
    Condition(u64),
    Signaled(u64),
    ThreadAlert,
    Alerted,
}

/// 计时器、Win32 ABI 和需要在原地址继续的等待使用各自的恢复方式。
#[derive(Clone, Copy)]
pub(crate) enum WaitResume {
    Continue,
    Win32Return,
    Win32Success,
    Status,
}

/// 一个 worker 的初次调度条件。
pub(crate) enum WorkerStart {
    Ready,
    Suspended,
    At(u64),
}

struct Thread {
    state: State,
    handle_open: bool,
    alert_pending: bool,
    teb: u64,
    stack_top: u64,
}

pub(crate) struct Scheduler {
    threads: BTreeMap<u32, Thread>,
    pub(crate) current: u32,
    next: u32,
    pub(crate) clock: u64,
    pub(crate) objects: Objects,
}

impl Scheduler {
    /// 当前线程让出后是否有其他线程可立即执行。
    pub(crate) fn can_yield(&self) -> bool {
        self.threads.values().any(|thread| match thread.state {
            State::Ready(_) => true,
            State::Waiting(_, wait) => self.wait_result(wait).is_some(),
            _ => false,
        })
    }

    /// 建立主线程，后续线程由 `CreateThread` 发布。
    pub(crate) fn new() -> Self {
        let main = Thread {
            state: State::Inactive,
            handle_open: false,
            alert_pending: false,
            teb: TEB_ADDRESS,
            stack_top: STACK_TOP,
        };
        Self {
            threads: BTreeMap::from([(THREAD_ID, main)]),
            current: THREAD_ID,
            next: THREAD_ID + 1,
            clock: 0,
            objects: Objects::default(),
        }
    }

    /// 读取当前线程的 TEB 和栈顶。
    pub(crate) fn layout(&self) -> (u64, u64) {
        let thread = &self.threads[&self.current];
        (thread.teb, thread.stack_top)
    }

    /// 枚举仍拥有 TEB 的 guest 线程，动态 DLL 的静态 TLS 需要为其分配模板。
    pub(crate) fn active_tebs(&self) -> Vec<(u32, u64)> {
        self.threads
            .iter()
            .filter_map(|(&id, thread)| {
                (!matches!(thread.state, State::Exited(_))).then_some((id, thread.teb))
            })
            .collect()
    }

    /// 为新线程分配确定性线程号。
    pub(crate) fn next_id(&self, reserved: impl Fn(u32) -> bool) -> u32 {
        let mut candidate = self.next;
        while reserved(candidate) {
            candidate += 1;
        }
        candidate
    }

    /// 检查脚本配置的身份是否与调度器已分配的线程号冲突。
    pub(crate) fn owns_thread_id(&self, id: u32) -> bool {
        self.threads.contains_key(&id)
    }

    /// 登记已初始化的线程 CPU 上下文和 guest 句柄。
    pub(crate) fn add(
        &mut self,
        id: u32,
        teb: u64,
        stack_top: u64,
        body: CpuState,
        start: WorkerStart,
    ) {
        let state = match start {
            WorkerStart::Ready => State::Ready(body),
            WorkerStart::Suspended => State::Suspended(body),
            WorkerStart::At(deadline) => State::Waiting(
                body,
                Wait {
                    target: None,
                    deadline: Some(deadline),
                    resume: WaitResume::Continue,
                },
            ),
        };
        self.threads.insert(
            id,
            Thread {
                state,
                handle_open: true,
                alert_pending: false,
                teb,
                stack_top,
            },
        );
        self.next = id + 1;
    }

    /// 开始主线程的一次脚本入口。
    pub(crate) fn start_main(&mut self) {
        self.current = THREAD_ID;
        self.threads.get_mut(&THREAD_ID).expect("主线程").state = State::Running;
    }

    /// 结束当前宿主入口并把主线程切回可再次调用状态。
    pub(crate) fn idle_main(&mut self) {
        if let Some(active) = self.threads.get_mut(&self.current) {
            if matches!(active.state, State::Running) {
                active.state = State::Inactive;
            }
        }
        self.threads.get_mut(&THREAD_ID).expect("主线程").state = State::Inactive;
        self.current = THREAD_ID;
    }

    /// 查询可调度的其他线程。
    pub(crate) fn has_peers(&self) -> bool {
        self.threads.iter().any(|(&id, thread)| {
            id != self.current && matches!(thread.state, State::Ready(_) | State::Waiting(..))
        })
    }

    /// 判断指定线程是否仍有可查询的 guest 桌面。
    pub(crate) fn has_thread(&self, id: u32) -> bool {
        self.threads
            .get(&id)
            .is_some_and(|thread| !matches!(thread.state, State::Exited(_)))
    }

    /// 将 guest HANDLE 映射到有效的线程。
    pub(crate) fn thread_from_handle(&self, handle: u64) -> Option<u32> {
        let id = u32::try_from(handle.checked_sub(0x1000_0000)?).ok()?;
        self.threads
            .get(&id)
            .filter(|thread| thread.handle_open)
            .map(|_| id)
    }

    /// 构造 guest 线程的稳定 HANDLE。
    pub(crate) fn handle(id: u32) -> u64 {
        0x1000_0000 + u64::from(id)
    }

    /// 返回线程的退出码，在运行或等待时返回 None。
    pub(crate) fn exit_code(&self, id: u32) -> Option<u32> {
        match self.threads.get(&id)?.state {
            State::Exited(code) => Some(code),
            _ => None,
        }
    }

    /// 关闭句柄并保留线程的执行及等待状态。
    pub(crate) fn close(&mut self, id: u32) {
        self.threads.get_mut(&id).expect("已验证的句柄").handle_open = false;
    }

    /// 取消尚未开始的定时 worker，返回应解除映射的线程布局。
    pub(crate) fn discard_worker(&mut self, id: u32) -> (u64, u64) {
        let worker = self.threads.remove(&id).expect("已登记的定时线程");
        (worker.teb, worker.stack_top)
    }

    /// 恢复 `CREATE_SUSPENDED` 创建的线程，返回之前的挂起计数。
    pub(crate) fn resume_thread(&mut self, id: u32) -> u64 {
        let thread = self.threads.get_mut(&id).expect("已验证的句柄");
        let old = std::mem::replace(&mut thread.state, State::Inactive);
        let result = u64::from(matches!(old, State::Suspended(_)));
        thread.state = match old {
            State::Suspended(context) => State::Ready(context),
            other => other,
        };
        result
    }

    /// 保存当前 CPU 上下文并让出当前时间片或进入等待。
    pub(crate) fn suspend(&mut self, cpu: &mut Machine, wait: Option<Wait>) -> Result<(), Error> {
        let context = cpu.snapshot()?;
        self.threads.get_mut(&self.current).expect("当前线程").state = match wait {
            Some(wait) => State::Waiting(context, wait),
            None => State::Ready(context),
        };
        self.select(cpu)
    }

    /// 保留当前 API 入口，等待一次性初始化对象发生状态变更。
    pub(crate) fn park(&mut self, cpu: &mut Machine, object: u64) -> Result<(), Error> {
        let context = cpu.snapshot()?;
        self.threads.get_mut(&self.current).expect("当前线程").state =
            State::Parked(context, object);
        self.select(cpu)
    }

    /// 让等待该对象的线程重新进入其 API 入口。
    pub(crate) fn wake(&mut self, object: u64) {
        for thread in self.threads.values_mut() {
            if matches!(thread.state, State::Parked(_, target) if target == object) {
                let State::Parked(context, _) =
                    std::mem::replace(&mut thread.state, State::Inactive)
                else {
                    unreachable!("已验证等待对象")
                };
                thread.state = State::Ready(context);
            }
        }
    }

    /// 手动复位事件释放全部现有等待者，自动复位事件释放一位或保留信号。
    pub(crate) fn signal_event(&mut self, id: u64, manual: bool) {
        if let Some(thread) = self.signal_waiters(WaitTarget::Object(id), manual, 0) {
            if !manual {
                self.objects.take(id, thread);
            }
        }
    }

    /// 唤醒一个等待者并当场把互斥体交给它，保留 Windows 的遗弃返回值。
    pub(crate) fn transfer_mutex(&mut self, id: u64, abandoned: bool) {
        let status = if abandoned { 0x80 } else { 0 };
        if let Some(thread) = self.signal_waiters(WaitTarget::Object(id), false, status) {
            self.objects.take(id, thread);
        }
    }

    /// 标记一位或全部等待者已收到信号，保留结果直到它们恢复。
    pub(crate) fn signal_waiters(
        &mut self,
        target: WaitTarget,
        all: bool,
        value: u64,
    ) -> Option<u32> {
        let mut signaled = None;
        for (&id, thread) in &mut self.threads {
            if let State::Waiting(_, wait) = &mut thread.state {
                if wait.target == Some(target) && wait.deadline.is_none_or(|time| time > self.clock)
                {
                    wait.target = Some(WaitTarget::Signaled(value));
                    signaled.get_or_insert(id);
                    if !all {
                        break;
                    }
                }
            }
        }
        signaled
    }

    /// 标记工作线程退出并唤醒可继续执行的线程。
    pub(crate) fn finish(&mut self, cpu: &mut Machine, code: u32) -> Result<(), Error> {
        self.threads.get_mut(&self.current).expect("当前线程").state = State::Exited(code);
        for mutex in self.objects.abandon(self.current) {
            self.transfer_mutex(mutex, true);
        }
        self.select(cpu)
    }

    /// 根据完成目标或虚拟时钟，判断当前等待是否可以结束。
    fn wait_result(&self, wait: Wait) -> Option<u64> {
        if wait.target == Some(WaitTarget::Alerted) {
            return Some(u64::from(STATUS_ALERTED));
        }
        if let Some(WaitTarget::Signaled(value)) = wait.target {
            return Some(value);
        }
        if match wait.target {
            Some(WaitTarget::Thread(id)) => self.exit_code(id).is_some(),
            _ => false,
        } {
            Some(0)
        } else if wait.deadline.is_some_and(|time| time <= self.clock) {
            Some(if wait.target.is_some() {
                WAIT_TIMEOUT
            } else {
                0
            })
        } else {
            None
        }
    }

    /// 以线程号循环选择下一条可运行线程，必要时将虚拟时间推进到最近计时器。
    fn select(&mut self, cpu: &mut Machine) -> Result<(), Error> {
        use std::ops::Bound::{Excluded, Unbounded};

        let ready = |state: &State, scheduler: &Self| match state {
            State::Ready(_) => true,
            State::Waiting(_, wait) => scheduler.wait_result(*wait).is_some(),
            _ => false,
        };
        let next = loop {
            if let Some((&id, _)) = self
                .threads
                .range((Excluded(self.current), Unbounded))
                .chain(self.threads.range(..=self.current))
                .find(|(_, thread)| ready(&thread.state, self))
            {
                break id;
            }
            let timer = self
                .threads
                .values()
                .filter_map(|thread| match thread.state {
                    State::Waiting(_, wait) => wait.deadline,
                    _ => None,
                })
                .min();
            self.clock = timer.ok_or(Error::Deadlock)?;
        };
        let thread = self.threads.get_mut(&next).expect("选中的可运行线程");
        let state = std::mem::replace(&mut thread.state, State::Running);
        let (context, result) = match state {
            State::Ready(context) => (context, None),
            State::Waiting(context, wait) => (
                context,
                self.wait_result(wait).map(|value| (wait.resume, value)),
            ),
            _ => unreachable!("只选择就绪或等待已结束的线程"),
        };
        self.current = next;
        cpu.restore(&context)?;
        match result {
            Some((WaitResume::Win32Return, value)) => abi::return_to_caller(cpu, value)?,
            Some((WaitResume::Win32Success, _)) => abi::return_to_caller(cpu, 1)?,
            Some((WaitResume::Status, value)) => cpu.set_reg(Register::RAX, value)?,
            _ => {}
        }
        Ok(())
    }
}

impl SchedulerServices for Scheduler {
    /// 将原生事件登记到 Win32 等待和设置操作使用的对象表。
    fn create_event(&mut self, access: u32, manual: bool, signaled: bool) -> u64 {
        self.objects.create_unnamed_event(access, manual, signaled)
    }

    /// 关闭线程或同步对象的句柄。
    fn close_handle(&mut self, handle: u64) -> bool {
        if let Some(id) = self.thread_from_handle(handle) {
            self.close(id);
            true
        } else {
            self.objects.close(handle)
        }
    }

    /// 唤醒同一 guest 的线程，或把信号保留给它下一次按线程 ID 等待。
    fn alert_thread(&mut self, id: u32) -> bool {
        let Some(thread) = self.threads.get_mut(&id) else {
            return false;
        };
        match &mut thread.state {
            State::Exited(_) => return false,
            State::Waiting(_, wait)
                if wait.target == Some(WaitTarget::ThreadAlert)
                    && wait.deadline.is_none_or(|time| time > self.clock) =>
            {
                wait.target = Some(WaitTarget::Alerted);
            }
            _ => thread.alert_pending = true,
        }
        true
    }

    /// 消耗当前线程在进入等待之前收到的信号。
    fn consume_alert(&mut self) -> bool {
        let thread = self.threads.get_mut(&self.current).expect("当前线程");
        std::mem::take(&mut thread.alert_pending)
    }
}
