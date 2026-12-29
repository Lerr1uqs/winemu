//! NT 注册表路径与 guest 注册表之间的适配。

use winemu_backend_unicorn::Prot;

use super::{
    ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_INFO_CLASS, INVALID_PARAMETER,
    OBJECT_NAME_NOT_FOUND, OBJECT_PATH_NOT_FOUND, dword,
};
use crate::{
    Error,
    registry::{HKLM, Registry, Value},
};

const ERROR_INVALID_HANDLE: u32 = 6;
const BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const BUFFER_OVERFLOW: u32 = 0x8000_0005;
const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;

/// 按 NT 路径打开 guest 键并返回虚拟句柄。
pub(super) fn open(call: &mut Call<'_>, registry: &mut Registry) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let (root, path) = match call.object_name(call.argument(2)?)? {
        Ok((root, path)) if !path.is_empty() => (root, path.to_ascii_uppercase()),
        Ok(_) => return Ok(INVALID_PARAMETER),
        Err(status) => return Ok(status),
    };
    let (root, path) = if root == 0 {
        let Some(subkey) = path.strip_prefix("\\REGISTRY\\MACHINE\\") else {
            return Ok(OBJECT_PATH_NOT_FOUND);
        };
        (u64::from(HKLM), subkey)
    } else {
        (root, path.as_str())
    };
    match registry.open(root, path, false) {
        Ok((handle, _)) => {
            call.cpu.write(output, &handle.to_le_bytes())?;
            Ok(0)
        }
        Err(status) => Ok(key_status(status)),
    }
}

/// 返回 KEY_VALUE_PARTIAL_INFORMATION 的类型、长度和数据。
pub(super) fn query(call: &mut Call<'_>, registry: &Registry) -> Result<u32, Error> {
    if call.argument(2)? != KEY_VALUE_PARTIAL_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let name = match call.unicode_string(call.argument(1)?)? {
        Ok(name) => name,
        Err(status) => return Ok(status),
    };
    let value = match registry.query(call.argument(0)?, &name) {
        Ok(value) => value,
        Err(status) => return Ok(key_status(status)),
    };
    let output = call.argument(3)?;
    let length = dword(call.argument(4)?);
    let returned = call.argument(5)?;
    let mut header = [0; 12];
    let data_len = u32::try_from(value.data.len()).map_err(|_| Error::SyscallArgument)?;
    let required = data_len.checked_add(12).ok_or(Error::SyscallArgument)?;
    if !call.cpu.allows_access(returned, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(returned, &required.to_le_bytes())?;
    if length < 12 {
        return Ok(BUFFER_TOO_SMALL);
    }
    let available = length.min(required);
    if !call
        .cpu
        .allows_access(output, u64::from(available), Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    header[4..8].copy_from_slice(&value.kind.to_le_bytes());
    header[8..].copy_from_slice(&data_len.to_le_bytes());
    call.cpu.write(output, &header)?;
    if available > 12 {
        call.cpu
            .write(output + 12, &value.data[..(available - 12) as usize])?;
    }
    Ok(if length < required {
        BUFFER_OVERFLOW
    } else {
        0
    })
}

/// 把 guest 写入的数据保存到与 Win32 注册表入口共享的键。
pub(super) fn set(call: &mut Call<'_>, registry: &mut Registry) -> Result<u32, Error> {
    let name = match call.unicode_string(call.argument(1)?)? {
        Ok(name) => name,
        Err(status) => return Ok(status),
    };
    let address = call.argument(4)?;
    let size = dword(call.argument(5)?);
    let kind = dword(call.argument(3)?);
    if size != 0
        && !call
            .cpu
            .allows_access(address, u64::from(size), Prot::READ)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let mut data = vec![0; size as usize];
    if size != 0 {
        call.cpu.read(address, &mut data)?;
    }
    Ok(registry
        .set(call.argument(0)?, &name, Value { kind, data })
        .map_or_else(key_status, |()| 0))
}

/// 将注册表账本返回的 Win32 错误映射到当前服务的 NTSTATUS。
fn key_status(status: u32) -> u32 {
    match status {
        ERROR_INVALID_HANDLE => INVALID_HANDLE,
        _ => OBJECT_NAME_NOT_FOUND,
    }
}
