//! 由 guest 会话发布的 NT 对象目录与客户端句柄。

use std::collections::{BTreeMap, BTreeSet};

use winemu_backend_unicorn::Prot;

use crate::Error;

use super::{ACCESS_VIOLATION, Call, INVALID_HANDLE, OBJECT_NAME_NOT_FOUND, dword};

/// 对象目录独立于 DOS 文件系统，目录入口由会话提供者登记。
#[derive(Default)]
pub struct ObjectDirectories {
    published: BTreeSet<String>,
    handles: BTreeMap<u64, String>,
    next: u64,
}

impl ObjectDirectories {
    /// 发布会话对象所在的命名空间。
    pub fn publish(&mut self, path: &str) {
        self.published.insert(path.to_uppercase());
    }

    /// 关闭客户端自己的句柄，保留会话目录。
    pub fn close(&mut self, handle: u64) -> bool {
        self.handles.remove(&handle).is_some()
    }
}

/// 按绝对路径或现有目录内的相对路径打开会话对象目录。
pub(super) fn open(call: &mut Call<'_>, directories: &mut ObjectDirectories) -> Result<u32, Error> {
    let output = call.argument(0)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let (root, name) = match call.object_name(call.argument(2)?)? {
        Ok(name) => name,
        Err(status) => return Ok(status),
    };
    let path = if root == 0 {
        name.to_uppercase()
    } else {
        let Some(parent) = directories.handles.get(&root) else {
            return Ok(INVALID_HANDLE);
        };
        format!("{}\\{}", parent.trim_end_matches('\\'), name.to_uppercase())
    };
    if !directories.published.contains(&path) {
        return Ok(OBJECT_NAME_NOT_FOUND);
    }
    // 会话的系统对象目录只授予查询、遍历和读取标准属性。
    if dword(call.argument(1)?) & !0x0002_0003 != 0 {
        return Ok(0xc000_0022);
    }
    let handle = 0x7400_0000 + directories.next;
    directories.next += 1;
    directories.handles.insert(handle, path);
    call.cpu.write(output, &handle.to_le_bytes())?;
    Ok(0)
}
