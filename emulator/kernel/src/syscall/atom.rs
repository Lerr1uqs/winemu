//! 当前 guest 会话的系统 atom 表。

use std::collections::BTreeMap;

use winemu_backend_unicorn::Prot;

use super::{
    ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_PARAMETER, OBJECT_NAME_NOT_FOUND, dword,
};
use crate::Error;

const FIRST_STRING_ATOM: u16 = 0xc000;
const OBJECT_NAME_INVALID: u32 = 0xc000_0033;
const NO_MEMORY: u32 = 0xc000_0017;

/// 系统 atom 引用在 guest 会话内共享。
#[derive(Default)]
pub struct Atoms {
    names: BTreeMap<String, u16>,
    entries: BTreeMap<u16, (String, u32)>,
}

/// 添加或查找大小写无关的 UTF-16 名称，并返回实际的 atom 编号。
pub(super) fn lookup(
    call: &mut Call<'_>,
    atoms: &mut Atoms,
    add: bool,
    extended: bool,
) -> Result<u32, Error> {
    if extended && dword(call.argument(3)?) > 1 {
        return Ok(INVALID_PARAMETER);
    }
    let output = call.argument(2)?;
    if output != 0 && !call.cpu.allows_access(output, 2, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let input = call.argument(0)?;
    let size = dword(call.argument(1)?);
    let id = if size == 0 && (1..u64::from(FIRST_STRING_ATOM)).contains(&input) {
        input as u16
    } else {
        if size == 0 || size > 510 || size % 2 != 0 {
            return Ok(OBJECT_NAME_INVALID);
        }
        if !call.cpu.allows_access(input, u64::from(size), Prot::READ)? {
            return Ok(ACCESS_VIOLATION);
        }
        let mut bytes = vec![0; size as usize];
        call.cpu.read(input, &mut bytes)?;
        let name: Vec<_> = bytes
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        if name.is_empty() {
            return Ok(OBJECT_NAME_INVALID);
        }
        let name = String::from_utf16_lossy(&name).to_uppercase();
        if let Some(integer) = name
            .strip_prefix('#')
            .and_then(|suffix| suffix.parse::<u16>().ok())
        {
            if !(1..FIRST_STRING_ATOM).contains(&integer) {
                return Ok(INVALID_PARAMETER);
            }
            integer
        } else if let Some(&id) = atoms.names.get(&name) {
            if add {
                atoms.entries.get_mut(&id).expect("名称对应已分配的 atom").1 += 1;
            }
            id
        } else if add {
            let Some(id) =
                (FIRST_STRING_ATOM..=u16::MAX).find(|id| !atoms.entries.contains_key(id))
            else {
                return Ok(NO_MEMORY);
            };
            atoms.names.insert(name.clone(), id);
            atoms.entries.insert(id, (name, 1));
            id
        } else {
            return Ok(OBJECT_NAME_NOT_FOUND);
        }
    };
    if output != 0 {
        call.cpu.write(output, &id.to_le_bytes())?;
    }
    Ok(0)
}

/// 释放一份字符串 atom 引用，整数 atom 没有动态表项。
pub(super) fn delete(call: &Call<'_>, atoms: &mut Atoms) -> Result<u32, Error> {
    let id = call.argument(0)? as u16;
    if (1..FIRST_STRING_ATOM).contains(&id) {
        return Ok(0);
    }
    let Some((name, count)) = atoms.entries.get_mut(&id) else {
        return Ok(INVALID_HANDLE);
    };
    *count -= 1;
    if *count == 0 {
        atoms.names.remove(name);
        atoms.entries.remove(&id);
    }
    Ok(0)
}
