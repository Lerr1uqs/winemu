//! NT 注册表路径与 guest 注册表之间的适配。

use winemu_backend_unicorn::Prot;
use zerocopy::{Immutable, IntoBytes, byteorder::little_endian::U32};

use super::{
    ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_INFO_CLASS, INVALID_PARAMETER, IoStatusBlock,
    OBJECT_NAME_NOT_FOUND, OBJECT_PATH_NOT_FOUND, SchedulerServices, dword,
};
use crate::{
    Error,
    registry::{GUEST_USER_ROOT, HKCU, HKLM, HKU, Notification, Registry, Value},
};

const ERROR_INVALID_HANDLE: u32 = 6;
const BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const BUFFER_OVERFLOW: u32 = 0x8000_0005;
const KEY_VALUE_PARTIAL_INFORMATION: u64 = 2;
const KEY_NAME_INFORMATION: u32 = 3;
const PENDING: u32 = 0x103;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const NOTIFY_FILTER: u32 = 0x1000_000f;

/// KEY_NAME_INFORMATION 的定长头，随后是无终止符的 UTF-16 名称。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct KeyNameInformation {
    name_length: U32,
}

/// 返回注册表句柄所对应的原生绝对名称及实际所需长度。
pub(super) fn query_key(call: &mut Call<'_>, registry: &Registry) -> Result<u32, Error> {
    if dword(call.argument(1)?) != KEY_NAME_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let Some(name) = registry.native_name(call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    let name: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let header_size = size_of::<KeyNameInformation>() as u32;
    let length = u32::try_from(name.len()).map_err(|_| Error::SyscallArgument)?;
    let required = header_size
        .checked_add(length)
        .ok_or(Error::SyscallArgument)?;
    let returned = call.argument(4)?;
    if !call.cpu.allows_access(returned, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(returned, &required.to_le_bytes())?;
    let capacity = dword(call.argument(3)?);
    if capacity < header_size {
        return Ok(BUFFER_TOO_SMALL);
    }
    let output = call.argument(2)?;
    let available = capacity.min(required);
    if !call
        .cpu
        .allows_access(output, u64::from(available), Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let header = KeyNameInformation {
        name_length: length.into(),
    };
    call.cpu.write(output, header.as_bytes())?;
    call.cpu.write(
        output + u64::from(header_size),
        &name[..(available - header_size) as usize],
    )?;
    Ok(if capacity < required {
        BUFFER_OVERFLOW
    } else {
        0
    })
}

/// 按 NT 路径打开 guest 键并返回虚拟句柄。
pub(super) fn open(
    call: &mut Call<'_>,
    registry: &mut Registry,
    extended: bool,
) -> Result<u32, Error> {
    if extended && dword(call.argument(3)?) != 0 {
        return Ok(0xc000_00bb); // STATUS_NOT_SUPPORTED
    }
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
        let Some((hive, subkey)) = native_root(&path) else {
            return Ok(OBJECT_PATH_NOT_FOUND);
        };
        (u64::from(hive), subkey)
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

/// 识别 NT 的系统、用户与 Classes 根。完整名称可重新打开同一路径。
fn native_root(path: &str) -> Option<(u32, &str)> {
    for (root, hive) in [
        ("\\REGISTRY\\MACHINE", HKLM),
        (GUEST_USER_ROOT, HKCU),
        ("\\REGISTRY\\USER", HKU),
    ] {
        if let Some(rest) = path.strip_prefix(root) {
            if rest.is_empty() {
                return Some((hive, rest));
            }
            if let Some(subkey) = rest.strip_prefix('\\') {
                return Some((hive, subkey));
            }
        }
    }
    None
}

/// 注册异步事件通知，监视主键及一个不同 hive 中的可选从键。
pub(super) fn notify(
    call: &mut Call<'_>,
    registry: &mut Registry,
    scheduler: &mut dyn SchedulerServices,
    multiple: bool,
) -> Result<u32, Error> {
    let master = call.argument(0)?;
    let Some(path) = registry.native_name(master) else {
        return Ok(INVALID_HANDLE);
    };
    let mut paths = vec![path];
    if multiple {
        match dword(call.argument(1)?) {
            0 => {}
            1 => {
                let (root, path) = match call.object_name(call.argument(2)?)? {
                    Ok(name) => name,
                    Err(status) => return Ok(status),
                };
                let path = path.to_ascii_uppercase();
                let name = if root == 0 {
                    native_root(&path)
                        .and_then(|(hive, subkey)| registry.subkey_name(u64::from(hive), subkey))
                } else {
                    registry.subkey_name(root, &path)
                };
                let Some(name) = name else {
                    return Ok(OBJECT_NAME_NOT_FOUND);
                };
                paths.push(name);
            }
            _ => return Ok(INVALID_PARAMETER),
        }
    }
    let event_index = if multiple { 3 } else { 1 };
    let event = call.argument(event_index)?;
    let iosb = call.argument(event_index + 3)?;
    let filter = dword(call.argument(event_index + 4)?);
    let tree = call.argument(event_index + 5)? & 0xff != 0;
    if filter & !NOTIFY_FILTER != 0 || filter & 0xf == 0 {
        return Ok(INVALID_PARAMETER);
    }
    if call.argument(event_index + 1)? != 0
        || call.argument(event_index + 7)? & u64::from(u32::MAX) != 0
        || call.argument(event_index + 8)? & 0xff == 0
    {
        return Ok(NOT_SUPPORTED);
    }
    if !call
        .cpu
        .allows_access(iosb, size_of::<IoStatusBlock>() as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    if let Err(status) = scheduler.change_signal(event, false) {
        return Ok(status);
    }
    call.cpu
        .write(iosb, IoStatusBlock::new(PENDING, 0).as_bytes())?;
    registry.watch(
        master,
        paths,
        filter,
        tree,
        Notification {
            event,
            iosb,
            status: 0,
        },
    );
    Ok(PENDING)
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
