//! Microsoft x64 整数和指针参数的入口与 API 返回桥。

use winemu_backend_unicorn::{Machine, Register};

use crate::{Error, RETURN_ADDRESS, STACK_BASE, STACK_TOP};

const ARGUMENT_REGISTERS: [Register; 4] =
    [Register::RCX, Register::RDX, Register::R8, Register::R9];
const REGISTER_COUNT: usize = ARGUMENT_REGISTERS.len();
const STACK_ARGUMENT_OFFSET: u64 = 8 + 32;

/// 写入 RCX/RDX/R8/R9，保留 shadow space，并放置第五个及后续参数。
pub(crate) fn enter(
    cpu: &mut Machine,
    address: u64,
    args: &[u64],
    budget: u64,
) -> Result<(), Error> {
    if budget == 0 {
        return Err(Error::Input("指令预算必须大于零"));
    }
    cpu.begin(budget)?;
    frame(
        cpu,
        FrameArgs {
            address,
            args,
            top: STACK_TOP,
            limit: STACK_BASE,
            return_address: RETURN_ADDRESS,
        },
    )
}

/// 为独立调用、线程入口或嵌套回调指定栈边界和返回跳板。
#[derive(Clone, Copy)]
pub(crate) struct FrameArgs<'a> {
    pub(crate) address: u64,
    pub(crate) args: &'a [u64],
    pub(crate) top: u64,
    pub(crate) limit: u64,
    pub(crate) return_address: u64,
}

/// 在指定线程的栈上构造新的函数入口。
pub(crate) fn frame(cpu: &mut Machine, args: FrameArgs<'_>) -> Result<(), Error> {
    let FrameArgs {
        address,
        args,
        top,
        limit,
        return_address,
    } = args;
    let spilled = args.get(REGISTER_COUNT..).unwrap_or_default();
    if top < limit + STACK_ARGUMENT_OFFSET + 15 {
        return Err(Error::Input("guest 栈空间不足"));
    }
    if spilled.len() as u64 > (top.saturating_sub(limit + STACK_ARGUMENT_OFFSET + 15)) / 8 {
        return Err(Error::Input("调用参数超出 guest 栈容量"));
    }
    if address == 0 {
        return Err(Error::Input("调用地址必须大于零"));
    }
    let frame_size = STACK_ARGUMENT_OFFSET + spilled.len() as u64 * 8;
    // 进入被调函数时 RSP 指向返回地址，(RSP + 8) 必须按 16 字节对齐。
    let sp = ((top - frame_size + 8) & !15) - 8;
    cpu.write(sp, &return_address.to_le_bytes())?;
    cpu.write(sp + 8, &[0; 32])?;
    for (index, value) in spilled.iter().enumerate() {
        cpu.write(
            sp + STACK_ARGUMENT_OFFSET + index as u64 * 8,
            &value.to_le_bytes(),
        )?;
    }
    for (register, value) in ARGUMENT_REGISTERS.into_iter().zip(args.iter().copied()) {
        cpu.set_reg(register, value)?;
    }
    cpu.set_reg(Register::RSP, sp)?;
    cpu.set_reg(Register::RIP, address)?;
    Ok(())
}

/// 从 API 入口读取整数参数，包括 shadow space 之后的栈参数。
pub(crate) fn argument(cpu: &Machine, index: usize) -> Result<u64, Error> {
    if let Some(&register) = ARGUMENT_REGISTERS.get(index) {
        return Ok(cpu.reg(register)?);
    }
    let sp = cpu.reg(Register::RSP)?;
    let address = ((index - REGISTER_COUNT) as u64)
        .checked_mul(8)
        .and_then(|offset| offset.checked_add(STACK_ARGUMENT_OFFSET))
        .and_then(|offset| sp.checked_add(offset))
        .ok_or(Error::Input("API 参数索引超出范围"))?;
    let mut bytes = [0; 8];
    cpu.read(address, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// 为内置 API 或脚本 stub 投影 RAX，并按 x64 RET 恢复上一层。
pub(crate) fn return_to_caller(cpu: &mut Machine, value: u64) -> Result<(), Error> {
    let sp = cpu.reg(Register::RSP)?;
    let mut bytes = [0; 8];
    cpu.read(sp, &mut bytes)?;
    cpu.set_reg(Register::RAX, value)?;
    cpu.set_reg(Register::RSP, sp + 8)?;
    cpu.set_reg(Register::RIP, u64::from_le_bytes(bytes))?;
    Ok(())
}
