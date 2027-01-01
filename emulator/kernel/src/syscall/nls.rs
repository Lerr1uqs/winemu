//! NT 提供给用户态 NLS 的只读语言数据视图。

use std::collections::BTreeMap;

use winemu_backend_unicorn::Prot;

use crate::Error;

use super::{ACCESS_VIOLATION, Call, INVALID_PARAMETER, OBJECT_NAME_NOT_FOUND, dword};

/// 从同批 Windows 资产映射的区域数据及可查询的 NLS section。
#[derive(Default)]
pub struct NlsFiles {
    pub locale: Option<u64>,
    pub sections: BTreeMap<(u32, u32), (u64, u64)>,
}

/// 启动语言库，返回主 locale 视图和 guest 默认 LCID。
pub(super) fn initialize(call: &mut Call<'_>, files: &NlsFiles) -> Result<u32, Error> {
    let Some(locale) = files.locale else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    let mapping = call.argument(0)?;
    let lcid = call.argument(1)?;
    let casing = call.argument(2)?;
    if !call.cpu.allows_access(mapping, 8, Prot::WRITE)?
        || !call.cpu.allows_access(lcid, 4, Prot::WRITE)?
        || (casing != 0 && !call.cpu.allows_access(casing, 8, Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(mapping, &locale.to_le_bytes())?;
    call.cpu.write(lcid, &0x0409_u32.to_le_bytes())?;
    if casing != 0 {
        call.cpu.write(casing, &[0; 8])?;
    }
    Ok(0)
}

/// 按类型和编号返回实际映射的语言表地址及资产长度。
pub(super) fn section(call: &mut Call<'_>, files: &NlsFiles) -> Result<u32, Error> {
    let key = (dword(call.argument(0)?), dword(call.argument(1)?));
    if call.argument(2)? != 0 {
        return Ok(INVALID_PARAMETER);
    }
    let Some(&(table, size)) = files.sections.get(&key) else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    let output = call.argument(3)?;
    let length = call.argument(4)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)?
        || !call.cpu.allows_access(length, 8, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(output, &table.to_le_bytes())?;
    call.cpu.write(length, &size.to_le_bytes())?;
    Ok(0)
}
