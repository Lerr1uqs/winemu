//! 显式挂载的 Windows guest 只读文件和每个打开句柄的游标。

use std::{collections::BTreeMap, sync::Arc};

struct OpenFile {
    bytes: Arc<[u8]>,
    position: u64,
}

pub struct Files {
    directory: String,
    nodes: BTreeMap<String, Arc<[u8]>>,
    handles: BTreeMap<u64, OpenFile>,
    next: u64,
}

impl Default for Files {
    /// 默认从虚拟 C:\\ 解析相对路径。
    fn default() -> Self {
        Self {
            directory: "C:\\".into(),
            nodes: BTreeMap::new(),
            handles: BTreeMap::new(),
            next: 0x3000_0100,
        }
    }
}

impl Files {
    /// 把 drive、分隔符、大小写和相对路径投影到统一的 guest 路径。
    fn path(&self, path: &str) -> Option<String> {
        if path.is_empty() || path.contains('\0') {
            return None;
        }
        let path = path.replace('/', "\\");
        let path = if path.as_bytes().get(1) == Some(&b':') {
            path
        } else if path.starts_with('\\') {
            format!("{}{}", &self.directory[..2], path)
        } else {
            format!("{}\\{path}", self.directory.trim_end_matches('\\'))
        };
        let (drive, rest) = path.split_once(':')?;
        if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() || !rest.starts_with('\\')
        {
            return None;
        }
        let mut components = Vec::new();
        for part in rest.split('\\') {
            match part {
                "" | "." => {}
                ".." => {
                    components.pop();
                }
                part if part.contains([':', '*', '?']) => return None,
                part => components.push(part.to_uppercase()),
            }
        }
        Some(format!(
            "{}:\\{}",
            drive.to_ascii_uppercase(),
            components.join("\\")
        ))
    }

    /// 设置 guest 当前目录。
    pub fn directory(&mut self, path: &str) -> bool {
        let Some(path) = self.path(path) else {
            return false;
        };
        self.directory = path;
        true
    }

    /// 将文件字节挂载到虚拟路径中。
    pub fn mount(&mut self, path: &str, bytes: &[u8]) -> bool {
        let Some(path) = self.path(path) else {
            return false;
        };
        self.nodes.insert(path, Arc::from(bytes));
        true
    }

    /// 打开一个只读节点，创建独立的读取游标。
    pub fn open(&mut self, path: &str) -> Option<u64> {
        let node = self.nodes.get(&self.path(path)?)?.clone();
        let handle = self.next;
        self.next += 1;
        self.handles.insert(
            handle,
            OpenFile {
                bytes: node,
                position: 0,
            },
        );
        Some(handle)
    }

    /// 关闭已打开的文件句柄。
    pub fn close(&mut self, handle: u64) -> bool {
        self.handles.remove(&handle).is_some()
    }

    /// 从游标位置读取数据并推进到实际传输结束处。
    pub fn read(&mut self, handle: u64, size: u32) -> Option<&[u8]> {
        let file = self.handles.get_mut(&handle)?;
        let start = usize::try_from(file.position)
            .unwrap_or(usize::MAX)
            .min(file.bytes.len());
        let end = start + (size as usize).min(file.bytes.len() - start);
        file.position += (end - start) as u64;
        Some(&file.bytes[start..end])
    }

    /// 获取文件的实际长度。
    #[must_use]
    pub fn size(&self, handle: u64) -> Option<u64> {
        Some(self.handles.get(&handle)?.bytes.len() as u64)
    }

    /// 按 `FILE_BEGIN、FILE_CURRENT` 或 `FILE_END` 更新游标。
    pub fn seek(&mut self, handle: u64, offset: i64, origin: u32) -> Result<u64, u32> {
        let file = self.handles.get_mut(&handle).ok_or(6_u32)?;
        let base = match origin {
            0 => 0,
            1 => file.position,
            2 => file.bytes.len() as u64,
            _ => return Err(87),
        };
        file.position = base.checked_add_signed(offset).ok_or(131_u32)?;
        Ok(file.position)
    }
}
