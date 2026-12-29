//! 使用 Windows x64 PE 展开信息读取 guest 停点和错误现场。

use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register as DecodedRegister};
use winemu_backend_unicorn::{Machine, MemoryAccess, Register};
use winemu_pe::RuntimeFunction;

use crate::{
    ATTACH_RETURN, Error, GuestRuntime, INTERCEPT_RETURN, NESTED_RETURN, RETURN_ADDRESS, STACK_SIZE,
};

/// 一帧的客体地址及能从 PE 定位的模块和导出。
#[derive(Debug)]
pub struct StackFrame {
    pub address: u64,
    pub stack_pointer: u64,
    pub module: Option<String>,
    pub rva: Option<u32>,
    pub symbol: Option<String>,
}

/// 一次调试停点或运行失败时的同一份现场。
pub struct DebugSnapshot {
    pub thread: u32,
    pub registers: Vec<(&'static str, u64)>,
    pub frames: Vec<StackFrame>,
    pub unwind_end: &'static str,
    pub access: Option<MemoryAccess>,
}

struct Walk<'a> {
    cpu: &'a Machine,
    stack_top: u64,
    pc: u64,
    gpr: [u64; 16],
}

const REGISTERS: [(&str, Register); 16] = [
    ("rax", Register::RAX),
    ("rcx", Register::RCX),
    ("rdx", Register::RDX),
    ("rbx", Register::RBX),
    ("rsp", Register::RSP),
    ("rbp", Register::RBP),
    ("rsi", Register::RSI),
    ("rdi", Register::RDI),
    ("r8", Register::R8),
    ("r9", Register::R9),
    ("r10", Register::R10),
    ("r11", Register::R11),
    ("r12", Register::R12),
    ("r13", Register::R13),
    ("r14", Register::R14),
    ("r15", Register::R15),
];
const SP: usize = 4;

impl GuestRuntime {
    /// 读取寄存器与调用帧，保留原始故障地址供 CLI 和 SDK 共享。
    pub fn debug_snapshot(&self, error: Option<&Error>) -> Result<DebugSnapshot, Error> {
        let mut registers = Vec::with_capacity(18);
        let mut gpr = [0; 16];
        for (index, (name, register)) in REGISTERS.into_iter().enumerate() {
            gpr[index] = self.cpu.reg(register)?;
            registers.push((name, gpr[index]));
        }
        let pc = match error {
            Some(
                Error::NativeSyscall { pc, .. }
                | Error::Interrupt { pc, .. }
                | Error::Syscall(pc)
                | Error::Budget(pc),
            ) => *pc,
            Some(Error::Backend(winemu_backend_unicorn::Error::Execution { rip, .. })) => *rip,
            _ => self.cpu.reg(Register::RIP)?,
        };
        registers.push(("rip", pc));
        registers.push(("rflags", self.cpu.reg(Register::EFLAGS)?));
        let access = match error {
            Some(Error::Backend(winemu_backend_unicorn::Error::Execution { access, .. })) => {
                *access
            }
            _ => None,
        };
        let (_, stack_top) = self.scheduler.layout();
        let mut walk = Walk {
            cpu: &self.cpu,
            stack_top,
            pc,
            gpr,
        };
        let (frames, unwind_end) = self.walk_stack(&mut walk);
        Ok(DebugSnapshot {
            thread: self.thread(),
            registers,
            frames,
            unwind_end,
            access,
        })
    }

    /// 沿当前线程的栈读取 PE 帧，并识别 WinEmu 添加的返回跳板。
    fn walk_stack(&self, walk: &mut Walk<'_>) -> (Vec<StackFrame>, &'static str) {
        let mut frames = Vec::new();
        let mut intercepted = self
            .interceptions
            .get(&self.thread())
            .into_iter()
            .flatten()
            .rev();
        while frames.len() < 64 {
            match walk.pc {
                RETURN_ADDRESS => return (frames, "guest_entry"),
                ATTACH_RETURN | NESTED_RETURN => return (frames, "runtime_boundary"),
                INTERCEPT_RETURN => {
                    let Some(frame) = intercepted.next() else {
                        return (frames, "runtime_boundary");
                    };
                    walk.pc = frame.destination;
                    continue;
                }
                _ => {}
            }
            // 返回地址指向 call 的下一条指令，查表时回到调用者范围。
            let lookup = if frames.is_empty() {
                walk.pc
            } else {
                walk.pc.saturating_sub(1)
            };
            let location = self.modules.locate_instruction(lookup);
            frames.push(StackFrame {
                address: walk.pc,
                stack_pointer: walk.gpr[SP],
                module: location.map(|record| record.0.name.clone()),
                rva: location.and_then(|record| u32::try_from(walk.pc - record.0.base).ok()),
                symbol: location.and_then(|record| record.2.map(str::to_owned)),
            });
            let result = if let Some((module, rva, _, function)) = location {
                if let Some(function) = function {
                    let actual_rva = rva + u32::from(lookup != walk.pc);
                    walk.frame(module.base, actual_rva, function)
                } else {
                    // 已装载 PE 中没有函数表项的叶函数按 RET 恢复。
                    walk.pop_return()
                }
            } else if self.apis.route(walk.pc).is_some() {
                walk.pop_return()
            } else {
                return (frames, "no_module_unwind");
            };
            if let Err(reason) = result {
                return (frames, reason);
            }
        }
        (frames, "frame_limit")
    }
}

impl Walk<'_> {
    /// 读取栈内保存的寄存器值，避免将其他映射当作调用帧。
    fn stack_word(&self, address: u64) -> Result<u64, &'static str> {
        if !(self.stack_top - STACK_SIZE..=self.stack_top - 8).contains(&address) {
            return Err("stack_bounds");
        }
        let mut bytes = [0; 8];
        self.cpu
            .read(address, &mut bytes)
            .map_err(|_| "unreadable_stack")?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// 展开一条机器返回指令。
    fn pop_return(&mut self) -> Result<(), &'static str> {
        self.pc = self.stack_word(self.gpr[SP])?;
        self.gpr[SP] += 8;
        Ok(())
    }

    /// 执行一帧的 prolog 或 epilog 还原，支持链式 UNWIND_INFO。
    fn frame(
        &mut self,
        base: u64,
        rva: u32,
        mut function: RuntimeFunction,
    ) -> Result<(), &'static str> {
        let mut executed = rva - function.start;
        for chain in 0..8 {
            let address = base + u64::from(function.unwind);
            let mut header = [0; 4];
            self.cpu
                .read(address, &mut header)
                .map_err(|_| "unreadable_unwind")?;
            if header[0] & 7 != 1 {
                return Err("unsupported_unwind_version");
            }
            if chain == 0
                && rva < function.end
                && executed >= u32::from(header[1])
                && self.epilog(base, rva, function.end)?
            {
                return Ok(());
            }
            let mut codes = [0; 512];
            let count = usize::from(header[2]);
            let aligned = (count + 1) & !1;
            self.cpu
                .read(address + 4, &mut codes[..aligned * 2])
                .map_err(|_| "unreadable_unwind")?;
            self.codes(&codes[..count * 2], executed, header[3])?;
            if header[0] & (4 << 3) == 0 {
                return self.pop_return();
            }
            let mut chained = [0; 12];
            self.cpu
                .read(address + 4 + (aligned * 2) as u64, &mut chained)
                .map_err(|_| "unreadable_unwind")?;
            function = RuntimeFunction::from_bytes(&chained).ok_or("invalid_unwind_chain")?;
            executed = u32::MAX;
        }
        Err("unwind_chain_limit")
    }

    /// 逆序撤销 prolog 的栈分配、帧指针设置和非易失寄存器保存。
    fn codes(&mut self, mut slots: &[u8], executed: u32, frame: u8) -> Result<(), &'static str> {
        while let [end, op, ..] = slots {
            let code = op & 15;
            let argument = usize::from(op >> 4);
            let width = match (code, argument) {
                (1, 0) | (4 | 8, _) => 4,
                (1, 1) | (5 | 9, _) => 6,
                (0 | 2 | 3, _) => 2,
                _ => return Err("unsupported_unwind_opcode"),
            };
            let data = slots.get(..width).ok_or("invalid_unwind_codes")?;
            if u32::from(*end) <= executed {
                let operand = match width {
                    4 => u64::from(u16::from_le_bytes([data[2], data[3]])),
                    6 => u64::from(u32::from_le_bytes(
                        data[2..6].try_into().expect("unwind operand"),
                    )),
                    _ => 0,
                };
                let sp = self.gpr[SP];
                match code {
                    0 => {
                        self.gpr[argument] = self.stack_word(sp)?;
                        self.gpr[SP] = sp + 8;
                    }
                    1 => {
                        self.gpr[SP] = sp
                            .checked_add(if argument == 0 { operand * 8 } else { operand })
                            .ok_or("stack_bounds")?;
                    }
                    2 => {
                        self.gpr[SP] = sp
                            .checked_add((argument as u64) * 8 + 8)
                            .ok_or("stack_bounds")?;
                    }
                    3 => {
                        self.gpr[SP] = self.gpr[usize::from(frame & 15)]
                            .checked_sub(u64::from(frame >> 4) * 16)
                            .ok_or("stack_bounds")?;
                    }
                    4 | 5 => {
                        let offset = if code == 4 { operand * 8 } else { operand };
                        self.gpr[argument] =
                            self.stack_word(sp.checked_add(offset).ok_or("stack_bounds")?)?;
                    }
                    // XMM 保存槽不会改变用于 backtrace 的整数寄存器和 SP。
                    8 | 9 => {}
                    _ => unreachable!("已校验展开操作"),
                }
            }
            slots = &slots[width..];
        }
        Ok(())
    }

    /// 若当前位置位于常见的 x64 epilog，按尚未执行的指令恢复栈。
    fn epilog(&mut self, base: u64, rva: u32, end: u32) -> Result<bool, &'static str> {
        let mut data = [0; 64];
        let size = ((end - rva) as usize).min(data.len());
        if self
            .cpu
            .read(base + u64::from(rva), &mut data[..size])
            .is_err()
        {
            return Ok(false);
        }
        let mut decoder = Decoder::new(64, &data[..size], DecoderOptions::NONE);
        // 先识别整个 epilog，再访问其保存的栈槽。
        let mut gpr = self.gpr;
        let mut adjust = 0;
        let mut pops = Vec::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            match instruction.mnemonic() {
                Mnemonic::Add
                    if decoder.position() == instruction.len()
                        && instruction.op0_register() == DecodedRegister::RSP
                        && matches!(
                            instruction.op1_kind(),
                            iced_x86::OpKind::Immediate8to64 | iced_x86::OpKind::Immediate32to64
                        ) =>
                {
                    adjust = instruction.immediate(1);
                }
                Mnemonic::Pop => {
                    let register = instruction.op0_register() as usize;
                    let index = register.wrapping_sub(DecodedRegister::RAX as usize);
                    if index >= gpr.len() || index == SP {
                        return Ok(false);
                    }
                    pops.push(index);
                }
                Mnemonic::Ret => {
                    let mut sp = gpr[SP].checked_add(adjust).ok_or("stack_bounds")?;
                    for index in pops {
                        gpr[index] = self.stack_word(sp)?;
                        sp += 8;
                    }
                    self.pc = self.stack_word(sp)?;
                    gpr[SP] = sp + 8;
                    self.gpr = gpr;
                    return Ok(true);
                }
                _ => return Ok(false),
            }
        }
        Ok(false)
    }
}
