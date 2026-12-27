//! NT 注册表路径与 guest 注册表之间的适配。

use winemu_backend_unicorn::Prot;

use crate::{
    Error,
    registry::{HKLM, Registry},
};

use super::{ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_PARAMETER};

const OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
const ERROR_INVALID_HANDLE: u32 = 6;

/// ntdll 读取启动选项时，NT 注册表路径仍由 guest 自己的注册表处理。
pub(super) fn open(call: &mut Call<'_>, registry: &mut Registry) -> Result<u32, Error> {
    let output = call.argument(0)?;
    let attributes = call.argument(2)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)?
        || !call.cpu.allows_access(attributes, 48, Prot::READ)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    // 从 guest 的 OBJECT_ATTRIBUTES 读取根句柄及 UNICODE_STRING 地址。
    let mut object = [0; 48];
    call.cpu.read(attributes, &mut object)?;
    let root = u64::from_le_bytes(
        object[8..16]
            .try_into()
            .expect("OBJECT_ATTRIBUTES RootDirectory"),
    );
    let name = u64::from_le_bytes(
        object[16..24]
            .try_into()
            .expect("OBJECT_ATTRIBUTES ObjectName"),
    );
    if !call.cpu.allows_access(name, 16, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut text = [0; 16];
    call.cpu.read(name, &mut text)?;
    let size = usize::from(u16::from_le_bytes([text[0], text[1]]));
    let buffer = u64::from_le_bytes(text[8..].try_into().expect("UNICODE_STRING Buffer"));
    if size == 0 || size % 2 != 0 {
        return Ok(INVALID_PARAMETER);
    }
    if !call.cpu.allows_access(buffer, size as u64, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut bytes = vec![0; size];
    call.cpu.read(buffer, &mut bytes)?;
    let units: Vec<_> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let Ok(path) = String::from_utf16(&units) else {
        return Ok(INVALID_PARAMETER);
    };
    let path = path.to_ascii_uppercase();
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
        Err(ERROR_INVALID_HANDLE) => Ok(INVALID_HANDLE),
        Err(_) => Ok(OBJECT_NAME_NOT_FOUND),
    }
}
