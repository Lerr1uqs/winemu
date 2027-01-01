//! 将 NT 虚拟内存请求、输出参数和状态映射到 guest 页管理器。

use winemu_backend_unicorn::Prot;
use winemu_pe::{PAGE_SIZE, page_align};
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::{
    Error,
    memory::{
        Memory, PROCESS_COPY_LIMIT, Protection, Reservation, SCRATCH_END, copy_process_memory,
    },
    processes::{PROCESS_VM_READ, Processes},
};

use super::{
    ACCESS_VIOLATION, ALLOCATION_GRANULARITY, CURRENT_PROCESS, Call, INFO_LENGTH_MISMATCH,
    INVALID_HANDLE, INVALID_INFO_CLASS, INVALID_PARAMETER, dword,
};

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_TOP_DOWN: u32 = 0x10_0000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_PRIVATE: u32 = 0x2_0000;
const MEM_MAPPED: u32 = 0x4_0000;
const MEM_IMAGE: u32 = 0x100_0000;
const MEM_RESERVE_COMMIT: u32 = MEM_RESERVE | MEM_COMMIT;
const CONFLICTING_ADDRESSES: u32 = 0xc000_0018;

/// 当前映射内的 PE 基址和映像长度。
pub struct ImageMapping {
    pub base: u64,
    pub size: u32,
}

/// x64 MemoryImageInformation 查询输出。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct ImageInformation {
    base: U64,
    size: U64,
    flags: U32,
    reserved: U32,
}

/// 读取当前 guest 进程地址，供原版模块和进程信息查询使用。
pub(super) fn read(call: &mut Call<'_>, processes: &Processes) -> Result<u32, Error> {
    let Some((access, remote)) = processes.query_view(call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if remote.is_some() || access & PROCESS_VM_READ == 0 {
        return Ok(0xc000_0022);
    }
    let source = call.argument(1)?;
    let destination = call.argument(2)?;
    let size = call.argument(3)?;
    let returned = call.argument(4)?;
    if size > PROCESS_COPY_LIMIT {
        return Ok(INVALID_PARAMETER);
    }
    if returned != 0 && !call.cpu.allows_access(returned, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let copied = copy_process_memory(call.cpu, source, destination, size)?;
    if returned != 0 {
        let length = if copied { size } else { 0 };
        call.cpu.write(returned, &length.to_le_bytes())?;
    }
    Ok(if copied { 0 } else { 0x8000_000d }) // STATUS_PARTIAL_COPY
}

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
                            Reservation {
                                address: base,
                                size,
                                protection,
                                commit: flags & MEM_COMMIT != 0,
                                alignment: ALLOCATION_GRANULARITY,
                                top_down,
                            },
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

/// 返回 x64 MEMORY_BASIC_INFORMATION 中的页区间、状态和保护。
pub(super) fn query(
    call: &mut Call<'_>,
    memory: &Memory,
    image_mapping: &dyn Fn(u64) -> Option<ImageMapping>,
) -> Result<u32, Error> {
    const MEMORY_BASIC_INFORMATION: u32 = 0;
    const MEMORY_IMAGE_INFORMATION: u32 = 6;
    const LENGTH: u64 = 48;
    if call.argument(0)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let class = dword(call.argument(2)?);
    if class == MEMORY_IMAGE_INFORMATION {
        return query_image(call, image_mapping);
    }
    if class != MEMORY_BASIC_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let base = call.argument(1)? & !(PAGE_SIZE - 1);
    let output = call.argument(3)?;
    let returned = call.argument(5)?;
    if base >= SCRATCH_END {
        return Ok(INVALID_PARAMETER);
    }
    if call.argument(4)? < LENGTH {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    if !call.cpu.allows_access(output, LENGTH, Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 8, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let region = memory.query(call.cpu, base, image_mapping(base).map(|image| image.base))?;
    let state = match (region.allocation, region.current) {
        (None, _) => MEM_FREE,
        (_, None) => MEM_RESERVE,
        (_, Some(_)) => MEM_COMMIT,
    };
    let kind = if region.image {
        MEM_IMAGE
    } else if region.shared {
        MEM_MAPPED
    } else if region.allocation.is_some() {
        MEM_PRIVATE
    } else {
        0
    };
    let mut data = [0; 48];
    data[..8].copy_from_slice(&base.to_le_bytes());
    data[8..16].copy_from_slice(&region.allocation.unwrap_or(0).to_le_bytes());
    data[16..20].copy_from_slice(
        &region
            .initial
            .map_or(0, |protection| protection as u32)
            .to_le_bytes(),
    );
    data[24..32].copy_from_slice(&region.size.to_le_bytes());
    data[32..36].copy_from_slice(&state.to_le_bytes());
    data[36..40].copy_from_slice(
        &region
            .current
            .map_or(0, |protection| protection as u32)
            .to_le_bytes(),
    );
    data[40..44].copy_from_slice(&kind.to_le_bytes());
    call.cpu.write(output, &data)?;
    if returned != 0 {
        call.cpu.write(returned, &LENGTH.to_le_bytes())?;
    }
    Ok(0)
}

/// 返回地址所在映像的完整范围。已提交的私有页没有映像元数据。
fn query_image(
    call: &mut Call<'_>,
    image_mapping: &dyn Fn(u64) -> Option<ImageMapping>,
) -> Result<u32, Error> {
    let length = size_of::<ImageInformation>() as u64;
    if call.argument(4)? < length {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let address = call.argument(1)?;
    let output = call.argument(3)?;
    let returned = call.argument(5)?;
    if !call.cpu.allows_access(output, length, Prot::WRITE)?
        || (returned != 0 && !call.cpu.allows_access(returned, 8, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    if call.cpu.protection_at(address)?.is_none() {
        return Ok(0xc000_0141); // STATUS_INVALID_ADDRESS
    }
    let image = image_mapping(address).unwrap_or(ImageMapping { base: 0, size: 0 });
    let info = ImageInformation {
        base: image.base.into(),
        size: u64::from(image.size).into(),
        // 加载器未为映像断言系统签名级别。
        flags: U32::ZERO,
        reserved: U32::ZERO,
    };
    call.cpu.write(output, info.as_bytes())?;
    if returned != 0 {
        call.cpu.write(returned, &length.to_le_bytes())?;
    }
    Ok(0)
}

/// 使当前进程动态写入过的 guest 指令翻译失效。
pub(super) fn flush(call: &mut Call<'_>) -> Result<u32, Error> {
    if call.argument(0)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let address = call.argument(1)?;
    let size = call.argument(2)?;
    if address == 0 {
        call.cpu.flush_instructions(None)?;
    } else if size != 0 {
        let Some(end) = address.checked_add(size) else {
            return Ok(INVALID_PARAMETER);
        };
        call.cpu.flush_instructions(Some(address..end))?;
    }
    Ok(0)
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
