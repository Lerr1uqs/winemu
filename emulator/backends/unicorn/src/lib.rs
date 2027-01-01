//! Unicorn x86-64 后端，负责机器状态和可恢复的执行停点。

use std::{
    cell::UnsafeCell,
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    rc::Rc,
};

use thiserror::Error;
use unicorn_engine::{
    Arch, Context, HookType, MemType, Mode, UcHookId, Unicorn, X86Insn, uc_error,
};
pub use unicorn_engine::{Prot, RegisterX86 as Register};
use zerocopy::IntoBytes;

// 单独保留一页给 x64 的段描述表，和进程、线程的用户内存分开。
const GDT_BASE: u64 = 0x7000_1000_0000;
const USER_DATA_SEGMENT: u64 = 0x2b;
const USER_CODE_SEGMENT: u64 = 0x33;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Unicorn 错误：{0:?}")]
    Unicorn(#[from] uc_error),
    #[error("guest 在 RIP={rip:#x} 执行失败：{cause:?}")]
    Execution {
        rip: u64,
        cause: uc_error,
        access: Option<MemoryAccess>,
    },
    #[error("Unicorn 在 RIP={0:#x} 意外停止")]
    UnexpectedStop(u64),
    #[error("已有活动的指令 trace")]
    TraceActive,
}

/// 运行时需要处理的机器停点。
#[derive(Debug, Clone, Copy)]
pub enum Stop {
    Return,
    Trap(u64),
    Breakpoint(u64),
    Budget(u64),
    Syscall(u64),
    Interrupt { vector: u32, pc: u64 },
    Timeslice,
    DebugLimit(u64),
    Watchpoint(MemoryAccess),
}

/// 一条 guest 指令对虚拟地址的访问。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryAccess {
    pub thread: u32,
    pub pc: u64,
    pub address: u64,
    pub size: usize,
    pub kind: &'static str,
}

/// 用户配置的读写监视范围。
struct Watchpoint {
    range: Range<u64>,
    read: bool,
    write: bool,
}

struct Control {
    return_address: u64,
    traps: Range<u64>,
    breakpoints: BTreeSet<u64>,
    remaining: u64,
    slice: u64,
    trace: Option<Trace>,
    thread: u32,
    skip_breakpoint: Option<u64>,
    stop: Option<Stop>,
    fault: Option<MemoryAccess>,
    watchpoints: BTreeMap<u64, Watchpoint>,
    watch_hit: Option<MemoryAccess>,
    debug_left: Option<u64>,
}

/// 持有单线程 Unicorn 实例和每次入口调用的初始 CPU 状态。
pub struct CpuState(Context);

/// 一条 guest 指令，记录执行前的线程、地址与长度。
#[derive(Clone, Copy, Debug)]
pub struct Instruction {
    pub thread: u32,
    pub address: u64,
    pub size: u32,
}

struct Trace {
    range: Range<u64>,
    limit: usize,
    instructions: Vec<Instruction>,
    dropped: u64,
}

/// 一段归属单个 guest 的共享 backing，可同时映射到 Unicorn 的多个地址。
#[derive(Clone)]
pub struct SharedMemory(Rc<[UnsafeCell<u8>]>);

impl SharedMemory {
    /// 创建一段清零的共享存储。已映射的字节只通过 Unicorn 访问。
    #[must_use]
    pub fn zeroed(size: usize) -> Self {
        Self((0..size).map(|_| UnsafeCell::new(0)).collect())
    }
}

/// 独占的机器及其运行控制。
pub struct Machine {
    uc: Unicorn<'static, Control>,
    initial: Context,
    watch_hook: Option<UcHookId>,
    next_watch: u64,
    shared_views: BTreeMap<u64, (u64, SharedMemory)>,
}

impl Machine {
    /// 初始化 x64 CPU，设置 GS 基址并安装统一的执行停点。
    pub fn new(teb: u64, return_address: u64, traps: Range<u64>) -> Result<Self, Error> {
        let control = Control {
            return_address,
            traps,
            breakpoints: BTreeSet::new(),
            remaining: 0,
            slice: 0,
            trace: None,
            thread: 0,
            skip_breakpoint: None,
            stop: None,
            fault: None,
            watchpoints: BTreeMap::new(),
            watch_hit: None,
            debug_left: None,
        };
        let mut uc = Unicorn::new_with_data(Arch::X86, Mode::MODE_64, control)?;
        Self::install_user_segments(&mut uc)?;
        uc.reg_write(Register::GS_BASE, teb)?;
        uc.reg_write(Register::EFLAGS, 2)?;
        let initial = uc.context_init()?;

        uc.add_code_hook(1, 0, |uc, pc, size| {
            let state = uc.get_data_mut();
            let stop = if let Some(hit) = state.watch_hit.take() {
                Some(Stop::Watchpoint(hit))
            } else if pc == state.return_address {
                Some(Stop::Return)
            } else if state.debug_left == Some(0) {
                Some(Stop::DebugLimit(pc))
            } else if state.skip_breakpoint.take() != Some(pc) && state.breakpoints.contains(&pc) {
                Some(Stop::Breakpoint(pc))
            } else if state.remaining == 0 {
                Some(Stop::Budget(pc))
            } else {
                if state.slice == 0 {
                    state.stop = Some(Stop::Timeslice);
                    let _ = uc.emu_stop();
                    return;
                }
                state.slice -= 1;
                if let Some(left) = &mut state.debug_left {
                    *left -= 1;
                }
                if !state.traps.contains(&pc) {
                    if let Some(trace) = &mut state.trace {
                        if trace.range.contains(&pc) {
                            if trace.instructions.len() < trace.limit {
                                trace.instructions.push(Instruction {
                                    thread: state.thread,
                                    address: pc,
                                    size,
                                });
                            } else {
                                trace.dropped += 1;
                            }
                        }
                    }
                }
                // API 跳板也占一个配额，反复调用 stub 的 guest 仍受同一次调用预算限制。
                state.remaining -= 1;
                state.traps.contains(&pc).then_some(Stop::Trap(pc))
            };
            if let Some(stop) = stop {
                state.stop = Some(stop);
                let _ = uc.emu_stop();
            }
        })?;
        for instruction in [X86Insn::SYSCALL, X86Insn::SYSENTER] {
            uc.add_insn_sys_hook(instruction, 1, 0, |uc| {
                // 直接系统调用没有用户态 Win32 语义，遇到时保留指令地址。
                uc.get_data_mut().stop =
                    Some(Stop::Syscall(uc.reg_read(Register::RIP).unwrap_or(0)));
                let _ = uc.emu_stop();
            })?;
        }
        uc.add_intr_hook(|uc, vector| {
            let pc = uc.reg_read(Register::RIP).unwrap_or(0);
            uc.get_data_mut().stop = Some(Stop::Interrupt { vector, pc });
            let _ = uc.emu_stop();
        })?;
        uc.add_mem_hook(
            HookType::MEM_INVALID,
            1,
            0,
            |uc, event, address, size, _| {
                let kind = match event {
                    MemType::READ_UNMAPPED | MemType::READ_PROT => "read",
                    MemType::WRITE_UNMAPPED | MemType::WRITE_PROT => "write",
                    _ => "execute",
                };
                let pc = uc.reg_read(Register::RIP).unwrap_or(0);
                let state = uc.get_data_mut();
                state.fault = Some(MemoryAccess {
                    thread: state.thread,
                    pc,
                    address,
                    size,
                    kind,
                });
                false
            },
        )?;
        Ok(Self {
            uc,
            initial,
            watch_hook: None,
            shared_views: BTreeMap::new(),
            next_watch: 0,
        })
    }

    /// 配置 Windows x64 用户态代码和栈段，让原版上下文捕获及 IRETQ 使用合法选择子。
    fn install_user_segments(uc: &mut Unicorn<'_, Control>) -> Result<(), Error> {
        let entries = [
            0_u64,
            0,
            0,
            0,
            0,
            0x00cf_f300_0000_ffff,
            0x00af_fb00_0000_ffff,
        ]
        .map(u64::to_le_bytes);
        uc.mem_map(GDT_BASE, 4096, Prot::READ)?;
        uc.mem_write(GDT_BASE, entries.as_bytes())?;
        // uc_x86_mmr 的 selector 和对齐占首字，随后是 base、limit 和 flags。
        let gdtr = [0_u64, GDT_BASE, size_of_val(&entries) as u64 - 1];
        uc.reg_write_long(Register::GDTR, gdtr.as_bytes())?;
        uc.reg_write(Register::CS, USER_CODE_SEGMENT)?;
        for segment in [Register::SS, Register::DS, Register::ES] {
            uc.reg_write(segment, USER_DATA_SEGMENT)?;
        }
        Ok(())
    }

    /// 恢复独立入口调用的 CPU 初始状态，并设置整次调用共享的预算。
    pub fn begin(&mut self, budget: u64) -> Result<(), Error> {
        self.uc.context_restore(&self.initial)?;
        let state = self.uc.get_data_mut();
        state.remaining = budget;
        state.skip_breakpoint = None;
        state.watch_hit = None;
        Ok(())
    }

    /// 注册 guest 指令地址上的前置断点。
    pub fn breakpoint(&mut self, address: u64) {
        self.uc.get_data_mut().breakpoints.insert(address);
    }

    /// 移除指令断点，保留其他执行停点。
    pub fn remove_breakpoint(&mut self, address: u64) {
        self.uc.get_data_mut().breakpoints.remove(&address);
    }

    /// 使用一次调试配额，跨 syscall 等内部停点累计执行指令数。
    pub fn set_debug_limit(&mut self, limit: Option<u64>) {
        self.uc.get_data_mut().debug_left = limit;
    }

    /// 添加 guest 指令访存监视，命中后在下一条指令前交付现场。
    pub fn watchpoint(&mut self, range: Range<u64>, read: bool, write: bool) -> Result<u64, Error> {
        if self.watch_hook.is_none() {
            let hook = self.uc.add_mem_hook(
                HookType::MEM_READ | HookType::MEM_WRITE,
                1,
                0,
                |uc, event, address, size, _| {
                    let read = event == MemType::READ;
                    let state = uc.get_data();
                    let end = address.saturating_add(size as u64);
                    if state.debug_left.is_some()
                        && state.watch_hit.is_none()
                        && state.watchpoints.values().any(|watch| {
                            address < watch.range.end
                                && end > watch.range.start
                                && if read { watch.read } else { watch.write }
                        })
                    {
                        let pc = uc.reg_read(Register::RIP).unwrap_or(0);
                        let state = uc.get_data_mut();
                        state.watch_hit = Some(MemoryAccess {
                            thread: state.thread,
                            pc,
                            address,
                            size,
                            kind: if read { "read" } else { "write" },
                        });
                    }
                    true
                },
            )?;
            self.watch_hook = Some(hook);
        }
        self.next_watch += 1;
        self.uc
            .get_data_mut()
            .watchpoints
            .insert(self.next_watch, Watchpoint { range, read, write });
        Ok(self.next_watch)
    }

    /// 注销指定监视，最后一项移除后卸载正常访存钩子。
    pub fn remove_watchpoint(&mut self, id: u64) -> Result<bool, Error> {
        let watches = &mut self.uc.get_data_mut().watchpoints;
        let removed = watches.remove(&id).is_some();
        if watches.is_empty() {
            if let Some(hook) = self.watch_hook.take() {
                self.uc.remove_hook(hook)?;
            }
        }
        Ok(removed)
    }

    /// 从当前 RIP 执行到下一个停点。
    pub fn resume(&mut self, quantum: u64, thread: u32) -> Result<Stop, Error> {
        let pc = self.reg(Register::RIP)?;
        let state = self.uc.get_data_mut();
        state.stop = None;
        state.fault = None;
        state.slice = quantum;
        state.thread = thread;
        if let Err(cause) = self.uc.emu_start(pc, 0, 0, 0) {
            return Err(Error::Execution {
                rip: self.reg(Register::RIP)?,
                cause,
                access: self.uc.get_data_mut().fault.take(),
            });
        }
        match self.uc.get_data_mut().stop.take() {
            Some(stop @ Stop::Breakpoint(address)) => {
                // 继续时只跳过这一次断点，后续循环回到同一地址会再次暂停。
                self.uc.get_data_mut().skip_breakpoint = Some(address);
                Ok(stop)
            }
            Some(stop) => Ok(stop),
            None => Err(Error::UnexpectedStop(self.reg(Register::RIP)?)),
        }
    }

    /// 取走当前断点的一次性恢复标记，避免嵌套运行消费外层标记。
    pub fn take_breakpoint_resume(&mut self) -> Option<u64> {
        self.uc.get_data_mut().skip_breakpoint.take()
    }

    /// 恢复外层调用的断点标记，或者允许显式调用原始函数。
    pub fn set_breakpoint_resume(&mut self, address: Option<u64>) {
        self.uc.get_data_mut().skip_breakpoint = address;
    }

    /// 保存当前寄存器、标志和段基址，用于 guest 线程切换。
    pub fn snapshot(&self) -> Result<CpuState, Error> {
        Ok(CpuState(self.uc.context_init()?))
    }

    /// 恢复线程寄存器而保留共享 guest 内存及指令预算。
    pub fn restore(&mut self, context: &CpuState) -> Result<(), Error> {
        Ok(self.uc.context_restore(&context.0)?)
    }

    /// 初始化新的 guest 线程寄存器和 GS 基址。
    pub fn fresh(&mut self, teb: u64) -> Result<(), Error> {
        self.uc.context_restore(&self.initial)?;
        self.set_reg(Register::GS_BASE, teb)
    }

    /// 记录给定地址范围内的指令，并限制单次采集体积。
    pub fn start_trace(&mut self, range: Range<u64>, limit: usize) -> Result<(), Error> {
        let state = self.uc.get_data_mut();
        if state.trace.is_some() {
            return Err(Error::TraceActive);
        }
        state.trace = Some(Trace {
            range,
            limit,
            instructions: Vec::new(),
            dropped: 0,
        });
        Ok(())
    }

    /// 停止采集并取出记录及超过上限的条数。
    pub fn stop_trace(&mut self) -> (Vec<Instruction>, u64) {
        self.uc.get_data_mut().trace.take().map_or_else(
            || (Vec::new(), 0),
            |trace| (trace.instructions, trace.dropped),
        )
    }

    /// 解除 guest 页映射。
    pub fn unmap(&mut self, address: u64, size: u64) -> Result<(), Error> {
        self.uc.mem_unmap(address, size)?;
        if self
            .shared_views
            .get(&address)
            .is_some_and(|view| view.0 == size)
        {
            self.shared_views.remove(&address);
        }
        Ok(())
    }

    /// 映射对齐的 guest 页。
    pub fn map(&mut self, address: u64, size: u64, permissions: Prot) -> Result<(), Error> {
        Ok(self.uc.mem_map(address, size, permissions)?)
    }

    /// 映射共享区间，Machine 将 backing 至少持有到完整视图解除映射。
    #[allow(unsafe_code, reason = "Unicorn 共享映射边界")]
    pub fn map_shared(
        &mut self,
        address: u64,
        size: u64,
        permissions: Prot,
        backing: &SharedMemory,
        offset: usize,
    ) -> Result<(), Error> {
        let count = usize::try_from(size).map_err(|_| uc_error::ARG)?;
        if self.shared_views.contains_key(&address)
            || count == 0
            || count > backing.0.len().saturating_sub(offset)
        {
            return Err(uc_error::ARG.into());
        }
        let pointer = backing.0.as_ptr().wrapping_add(offset).cast_mut();
        // 安全性：区间在连续 UnsafeCell 内，Machine 保留一份所有权且先销毁 Unicorn。
        // Rc 限制于同一宿主线程，Rust 不为共享内容创建 u8 引用。
        unsafe {
            self.uc
                .mem_map_ptr(address, size, permissions, pointer.cast())?
        };
        self.shared_views.insert(address, (size, backing.clone()));
        Ok(())
    }

    /// 设置对齐的 guest 页权限。
    pub fn protect(&mut self, address: u64, size: u64, permissions: Prot) -> Result<(), Error> {
        Ok(self.uc.mem_protect(address, size, permissions)?)
    }

    /// 读取当前 guest 页在 Unicorn 中生效的权限。
    pub fn protection_at(&self, address: u64) -> Result<Option<Prot>, Error> {
        Ok(self
            .uc
            .mem_regions()?
            .into_iter()
            .find(|region| (region.begin..=region.end).contains(&address))
            .map(|region| Prot(region.perms)))
    }

    /// 查询当前页所属映射及其结束位置，或查找下一段已映射内存。
    pub fn mapping_at(&self, address: u64) -> Result<(Option<Prot>, u64), Error> {
        let region = self
            .uc
            .mem_regions()?
            .into_iter()
            .filter(|region| region.end >= address)
            .min_by_key(|region| region.begin);
        Ok(match region {
            Some(region) if region.begin <= address => (Some(Prot(region.perms)), region.end + 1),
            Some(region) => (None, region.begin),
            None => (None, u64::MAX),
        })
    }

    /// 使指定地址范围的已翻译指令失效，供 guest 代码写入后的同步使用。
    pub fn flush_instructions(&mut self, range: Option<Range<u64>>) -> Result<(), Error> {
        match range {
            Some(range) => self.uc.ctl_remove_cache(range.start, range.end)?,
            None => self.uc.ctl_flush_tb()?,
        }
        Ok(())
    }

    /// 判断给定连续 guest 区间是否已映射并具有所需权限。
    pub fn allows_access(&self, start: u64, size: u64, permissions: Prot) -> Result<bool, Error> {
        let Some(last) = start.checked_add(size.saturating_sub(1)) else {
            return Ok(false);
        };
        let mut cursor = start;
        let mut regions = self.uc.mem_regions()?;
        regions.sort_unstable_by_key(|region| region.begin);
        for region in regions {
            if region.end < cursor {
                continue;
            }
            if region.begin > cursor || Prot(region.perms) & permissions != permissions {
                return Ok(false);
            }
            if region.end >= last {
                return Ok(true);
            }
            cursor = region.end + 1;
        }
        Ok(false)
    }

    /// 读取 guest 内存。
    pub fn read(&self, address: u64, bytes: &mut [u8]) -> Result<(), Error> {
        Ok(self.uc.mem_read(address, bytes)?)
    }

    /// 写入 guest 内存。
    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), Error> {
        Ok(self.uc.mem_write(address, bytes)?)
    }

    /// 读取 x64 寄存器。
    pub fn reg(&self, register: Register) -> Result<u64, Error> {
        Ok(self.uc.reg_read(register)?)
    }

    /// 写入 x64 寄存器。
    pub fn set_reg(&mut self, register: Register, value: u64) -> Result<(), Error> {
        Ok(self.uc.reg_write(register, value)?)
    }
}
