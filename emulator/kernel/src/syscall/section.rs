//! 原生 section 句柄与 Win32 文件映射共用的对象命名空间。

use winemu_backend_unicorn::Prot;
use winemu_pe::page_align;

use super::{
    ACCESS_VIOLATION, CURRENT_PROCESS, Call, INVALID_HANDLE, INVALID_PARAMETER,
    OBJECT_NAME_NOT_FOUND, dword,
};
use crate::{
    Error,
    memory::Memory,
    sections::{Sections, View},
};

const SECTION_ALL_ACCESS: u32 = 0x000f_001f;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const SEC_COMMIT: u32 = 0x0800_0000;
const MEM_TOP_DOWN: u32 = 0x0010_0000;
// Windows 的 CSR 客户端为系统共享段附带这个系统分配标志。
const CSR_SHARED_ALLOCATION: u32 = 0x0050_0000;

/// 创建匿名页文件 section，初始 backing 全零。
pub(super) fn create(call: &mut Call<'_>, sections: &mut Sections) -> Result<u32, Error> {
    let output = call.argument(0)?;
    let size = call.argument(3)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)?
        || !call.cpu.allows_access(size, 8, Prot::READ)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    let permission = dword(call.argument(4)?);
    if access & !SECTION_ALL_ACCESS != 0
        || !matches!(permission, 2 | 4)
        || dword(call.argument(5)?) != SEC_COMMIT
        || call.argument(2)? != 0
        || call.argument(6)? != 0
    {
        return Ok(NOT_SUPPORTED);
    }
    let mut bytes = [0; 8];
    call.cpu.read(size, &mut bytes)?;
    let size = u64::from_le_bytes(bytes);
    if size > i64::MAX as u64 {
        return Ok(INVALID_PARAMETER);
    }
    let handle = match sections.create_with_access(None, size, permission == 4, access) {
        Ok(handle) => handle,
        Err(error) => return Ok(status(error)),
    };
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}

/// 打开当前 guest 中已有的命名 section，按请求授予映射权限。
pub(super) fn open(call: &mut Call<'_>, sections: &mut Sections) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let access = dword(call.argument(1)?);
    if access & !SECTION_ALL_ACCESS != 0 {
        return Ok(INVALID_PARAMETER);
    }
    let (root, path) = match call.object_name(call.argument(2)?)? {
        Ok(name) => name,
        Err(status) => return Ok(status),
    };
    if root != 0 || !path.starts_with('\\') {
        return Ok(INVALID_PARAMETER);
    }
    let name = path.strip_prefix(r"\BaseNamedObjects\").unwrap_or(&path);
    let Some(object) = sections.named(name) else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    match sections.open(object, access) {
        Ok(handle) => {
            call.cpu.write(output, &handle.to_le_bytes())?;
            Ok(0)
        }
        Err(error) => Ok(status(error)),
    }
}

/// 将已有 section 的视图映射到当前进程并回写页对齐的地址范围。
pub(super) fn map(
    call: &mut Call<'_>,
    memory: &mut Memory,
    sections: &mut Sections,
) -> Result<u32, Error> {
    if call.argument(1)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let base = call.argument(2)?;
    let offset = call.argument(5)?;
    let length = call.argument(6)?;
    if !call.cpu.allows_access(base, 8, Prot::READ | Prot::WRITE)?
        || !call
            .cpu
            .allows_access(length, 8, Prot::READ | Prot::WRITE)?
        || (offset != 0 && !call.cpu.allows_access(offset, 8, Prot::READ)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let permission = dword(call.argument(9)?);
    let allocation = dword(call.argument(8)?);
    let handle = call.argument(0)?;
    let allowed = allocation & !MEM_TOP_DOWN == 0
        || (allocation == CSR_SHARED_ALLOCATION
            && sections.has_name(handle, super::csr::SHARED_SECTION));
    let mut bytes = [0; 8];
    call.cpu.read(base, &mut bytes)?;
    if u64::from_le_bytes(bytes) != 0
        || call.argument(3)? != 0
        || call.argument(4)? != 0
        || !allowed
        || !matches!(permission, 2 | 4)
    {
        return Ok(NOT_SUPPORTED);
    }
    if !matches!(dword(call.argument(7)?), 1 | 2) {
        return Ok(INVALID_PARAMETER);
    }
    let requested_offset = if offset == 0 {
        0
    } else {
        call.cpu.read(offset, &mut bytes)?;
        u64::from_le_bytes(bytes)
    };
    call.cpu.read(length, &mut bytes)?;
    let view = View {
        handle,
        writable: permission == 4,
        offset: requested_offset,
        length: u64::from_le_bytes(bytes),
        top_down: allocation & MEM_TOP_DOWN != 0,
    };
    match sections.map(call.cpu, memory, view)? {
        Ok((address, size)) => {
            call.cpu.write(base, &address.to_le_bytes())?;
            call.cpu.write(length, &page_align(size).to_le_bytes())?;
            Ok(0)
        }
        Err(error) => Ok(status(error)),
    }
}

/// 解除当前进程内的已映射 section 视图。
pub(super) fn unmap(
    call: &mut Call<'_>,
    memory: &mut Memory,
    sections: &mut Sections,
) -> Result<u32, Error> {
    if call.argument(0)? != CURRENT_PROCESS {
        return Ok(INVALID_HANDLE);
    }
    let address = call.argument(1)?;
    Ok(if sections.unmap(call.cpu, memory, address)? {
        0
    } else {
        0xc000_0019
    })
}

/// 将共享 section 对象的 Win32 错误转为对应的 NTSTATUS。
pub(super) fn status(error: u32) -> u32 {
    match error {
        5 => 0xc000_0022,
        6 => INVALID_HANDLE,
        8 => 0xc000_0017,
        1132 => 0xc000_0220,
        _ => INVALID_PARAMETER,
    }
}
