//! 将 NT 虚拟内存请求、输出参数和状态映射到 guest 页管理器。

use winemu_backend_unicorn::Prot;
use winemu_pe::{PAGE_SIZE, page_align};

use crate::{
    Error,
    memory::{Memory, Protection, SCRATCH_END},
};

use super::{
    ACCESS_VIOLATION, ALLOCATION_GRANULARITY, CURRENT_PROCESS, Call, INVALID_HANDLE,
    INVALID_PARAMETER, dword,
};

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_TOP_DOWN: u32 = 0x10_0000;
const MEM_RESERVE_COMMIT: u32 = MEM_RESERVE | MEM_COMMIT;
const CONFLICTING_ADDRESSES: u32 = 0xc000_0018;

/// 当前分发表绑定的 NT 虚拟内存操作。
#[derive(Clone, Copy)]
pub(super) enum Operation {
    Allocate,
    AllocateEx,
    Free,
    Protect,
}

impl Operation {
    /// 返回对应的 ntdll 导出名，供分发表绑定并记录执行事件。
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Allocate => "NtAllocateVirtualMemory",
            Self::AllocateEx => "NtAllocateVirtualMemoryEx",
            Self::Free => "NtFreeVirtualMemory",
            Self::Protect => "NtProtectVirtualMemory",
        }
    }

    /// 分派当前进程的虚拟内存操作，并把更新后的地址和长度写回 guest。
    pub(super) fn dispatch(
        self,
        call: &mut Call<'_>,
        memory: &mut Memory,
        contains_image: &dyn Fn(u64, u64) -> bool,
    ) -> Result<u32, Error> {
        if call.argument(0)? != CURRENT_PROCESS {
            return Ok(INVALID_HANDLE);
        }
        // 两种分配入口的参数位置不同，统一读取它们共用的地址和长度。
        let base_ptr = call.argument(1)?;
        let standard_allocate = matches!(self, Self::Allocate);
        let allocating = matches!(self, Self::Allocate | Self::AllocateEx);
        let size_ptr = call.argument(if standard_allocate { 3 } else { 2 })?;
        for pointer in [base_ptr, size_ptr] {
            if !call
                .cpu
                .allows_access(pointer, 8, Prot::READ | Prot::WRITE)?
            {
                return Ok(ACCESS_VIOLATION);
            }
        }
        let mut base_bytes = [0; 8];
        let mut size_bytes = [0; 8];
        call.cpu.read(base_ptr, &mut base_bytes)?;
        call.cpu.read(size_ptr, &mut size_bytes)?;
        let requested = u64::from_le_bytes(base_bytes);
        let length = u64::from_le_bytes(size_bytes);
        let flags = dword(call.argument(if standard_allocate { 4 } else { 3 })?);
        // 预留使用 Windows 分配粒度，其他操作按页处理。
        let alignment = if allocating && flags & MEM_RESERVE != 0 {
            ALLOCATION_GRANULARITY
        } else {
            PAGE_SIZE
        };
        let mut base = requested & !(alignment - 1);
        let Some(end) = requested
            .checked_add(length)
            .filter(|end| *end <= SCRATCH_END)
        else {
            return Ok(INVALID_PARAMETER);
        };
        let mut size = if length == 0 {
            0
        } else {
            page_align(end) - base
        };
        let result = match self {
            Self::Allocate | Self::AllocateEx if length != 0 => {
                if standard_allocate && call.argument(2)? != 0 {
                    return Ok(INVALID_PARAMETER);
                }
                if !standard_allocate && !heap_address_requirements(call)? {
                    return Ok(INVALID_PARAMETER);
                }
                let Ok(protection) =
                    Protection::try_from(dword(call.argument(if standard_allocate {
                        5
                    } else {
                        4
                    })?))
                else {
                    return Ok(INVALID_PARAMETER);
                };
                let top_down = flags & MEM_TOP_DOWN != 0;
                match flags & !MEM_TOP_DOWN {
                    MEM_COMMIT if base != 0 => memory
                        .protect(call.cpu, base, size, protection, true)
                        .map(|_| ()),
                    MEM_RESERVE | MEM_RESERVE_COMMIT | MEM_COMMIT => memory
                        .reserve_aligned(
                            call.cpu,
                            base,
                            size,
                            (flags & MEM_COMMIT != 0).then_some(protection),
                            ALLOCATION_GRANULARITY,
                            top_down,
                        )
                        .map(|address| base = address),
                    _ => return Ok(INVALID_PARAMETER),
                }
            }
            Self::Free if flags == MEM_RELEASE && base == requested => memory
                .release_prefix(call.cpu, base, size)
                .map(|released| size = released),
            Self::Free if flags == MEM_DECOMMIT => memory.decommit(call.cpu, base, size),
            Self::Protect if size != 0 => {
                let Ok(protection) = Protection::try_from(flags) else {
                    return Ok(INVALID_PARAMETER);
                };
                let old_ptr = call.argument(4)?;
                if !call.cpu.allows_access(old_ptr, 4, Prot::WRITE)? {
                    return Ok(ACCESS_VIOLATION);
                }
                memory
                    .protect_region(call.cpu, base, size, protection, contains_image)
                    .and_then(|old| Ok(call.cpu.write(old_ptr, &(old as u32).to_le_bytes())?))
            }
            _ => return Ok(INVALID_PARAMETER),
        };
        match result {
            Ok(()) => {
                call.cpu.write(base_ptr, &base.to_le_bytes())?;
                call.cpu.write(size_ptr, &size.to_le_bytes())?;
                Ok(0)
            }
            Err(Error::MemoryRequest) => Ok(CONFLICTING_ADDRESSES),
            Err(error) => Err(error),
        }
    }
}

/// 当前堆引导传入一项全零的地址范围要求，表示由系统选择地址。
fn heap_address_requirements(call: &Call<'_>) -> Result<bool, Error> {
    let count = call.argument(6)?;
    if count == 0 {
        return Ok(true);
    }
    let pointer = call.argument(5)?;
    if count != 1 || !call.cpu.allows_access(pointer, 16, Prot::READ)? {
        return Ok(false);
    }
    let mut parameter = [0; 16];
    call.cpu.read(pointer, &mut parameter)?;
    let kind = u64::from_le_bytes(
        parameter[..8]
            .try_into()
            .expect("MEM_EXTENDED_PARAMETER Type"),
    );
    let requirements = u64::from_le_bytes(
        parameter[8..]
            .try_into()
            .expect("MEM_EXTENDED_PARAMETER Pointer"),
    );
    if kind != 1 || !call.cpu.allows_access(requirements, 24, Prot::READ)? {
        return Ok(false);
    }
    let mut bytes = [0; 24];
    call.cpu.read(requirements, &mut bytes)?;
    Ok(bytes == [0; 24])
}
