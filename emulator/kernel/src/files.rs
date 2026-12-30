//! 显式挂载的 Windows guest 只读文件和每个打开句柄的游标。

use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

const DIRECTORY: u32 = 0x10;
const NORMAL: u32 = 0x80;

/// 挂载方配置的 Windows 属性和三个 FILETIME，长度仍来自文件字节。
#[derive(Clone, Copy, Default)]
pub struct FileProperties {
    pub attributes: Option<u32>,
    pub times: [u64; 3],
}

/// 一次目录挂载中的文件或目录条目。无字节内容表示目录。
pub struct MountEntry {
    pub path: String,
    pub data: Option<Vec<u8>>,
    pub properties: FileProperties,
}

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

/// Windows 文件属性和时间戳的公共前缀。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct FileAttributes {
    attributes: U32,
    timestamps: [U64; 3],
    size_high: U32,
    size_low: U32,
}

impl FileAttributes {
    /// 从虚拟节点的属性和数据长度构造 Windows 结构。
    fn new(directory: bool, size: u64, properties: FileProperties) -> Self {
        let flags = if directory {
            DIRECTORY | properties.attributes.unwrap_or(0)
        } else {
            properties.attributes.unwrap_or(NORMAL)
        };
        Self {
            attributes: flags.into(),
            timestamps: properties.times.map(U64::new),
            size_high: U32::new((size >> 32) as u32),
            size_low: U32::new(size as u32),
        }
    }

    /// 返回兼容 Win32 的属性标志。
    #[must_use]
    pub fn flags(&self) -> u32 {
        self.attributes.get()
    }

    /// 目录允许同时携带隐藏、系统等属性。
    fn is_directory(&self) -> bool {
        self.flags() & DIRECTORY != 0
    }

    /// 返回创建、访问和写入时间，供 Win32 和 NT 查询共用。
    pub(crate) fn timestamps(&self) -> [U64; 3] {
        self.timestamps
    }

    /// 返回虚拟文件的完整长度，供 NT 文件信息结构复用。
    pub(crate) fn size(&self) -> u64 {
        u64::from(self.size_high.get()) << 32 | u64::from(self.size_low.get())
    }
}

/// FindFirstFileW/FindNextFileW 返回的标准数据布局。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct FindData {
    metadata: FileAttributes,
    reserved: [u8; 8],
    name: [U16; 260],
    short_name: [U16; 14],
}

impl FindData {
    /// 编码虚拟文件的目录项、长度以及 UTF-16 名称。
    fn new(name: &str, metadata: FileAttributes) -> Self {
        let mut encoded = [U16::ZERO; 260];
        for (slot, unit) in encoded.iter_mut().take(259).zip(name.encode_utf16()) {
            *slot = unit.into();
        }
        Self {
            metadata,
            reserved: [0; 8],
            name: encoded,
            short_name: [U16::ZERO; 14],
        }
    }
}

#[derive(Clone)]
struct Node {
    bytes: Arc<[u8]>,
    name: String,
    properties: FileProperties,
}

struct OpenFile {
    bytes: Arc<[u8]>,
    position: u64,
}

pub struct Files {
    directory: String,
    nodes: BTreeMap<String, Node>,
    directories: BTreeMap<String, FileProperties>,
    volumes: BTreeMap<char, u64>,
    searches: BTreeMap<u64, VecDeque<FindData>>,
    handles: BTreeMap<u64, OpenFile>,
    next: u64,
    next_search: u64,
}

impl Default for Files {
    /// 默认从虚拟 C:\\ 解析相对路径。
    fn default() -> Self {
        Self {
            directory: "C:\\".into(),
            nodes: BTreeMap::new(),
            directories: BTreeMap::new(),
            volumes: BTreeMap::new(),
            searches: BTreeMap::new(),
            next_search: 0x3100_0000,
            handles: BTreeMap::new(),
            next: 0x3000_0100,
        }
    }
}

impl Files {
    /// 取得 Win32 路径解析所用的当前 guest 目录。
    #[must_use]
    pub fn current_directory(&self) -> &str {
        &self.directory
    }

    /// 取得挂载节点的只读数据，不建立文件句柄也不改变其他调用者的游标。
    #[must_use]
    pub fn contents(&self, path: &str) -> Option<&[u8]> {
        self.nodes
            .get(&self.path(path)?)
            .map(|node| node.bytes.as_ref())
    }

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
        self.mount_directory(&path);
        self.directory = path;
        true
    }

    /// 为 Windows 配置挂载目录及其父目录。
    pub fn mount_directory(&mut self, name: &str) -> bool {
        let Some(path) = self.path(name) else {
            return false;
        };
        let mut ancestors = path.as_str();
        while let Some((parent, _)) = ancestors.rsplit_once('\\') {
            let entry = self.directories.entry(ancestors.to_owned());
            if matches!(entry, std::collections::btree_map::Entry::Occupied(_)) {
                break;
            }
            entry.or_default();
            ancestors = parent;
        }
        true
    }

    /// 在已存在的虚拟父目录下创建一个空目录。
    pub fn create_directory(&mut self, name: &str) -> Result<(), u32> {
        let path = self.path(name).ok_or(3_u32)?;
        if self.attributes(&path).is_some() {
            return Err(183);
        }
        let (parent, _) = path.rsplit_once('\\').ok_or(3_u32)?;
        let parent = if parent.len() == 2 {
            format!("{parent}\\")
        } else {
            parent.to_owned()
        };
        let Some(attributes) = self.attributes(&parent) else {
            return Err(3);
        };
        if !attributes.is_directory() {
            return Err(3);
        }
        self.directories.insert(path, FileProperties::default());
        Ok(())
    }

    /// 将文件字节挂载到虚拟路径中。
    pub fn mount(&mut self, path: &str, bytes: &[u8]) -> bool {
        let Some(normalized) = self.path(path) else {
            return false;
        };
        self.mount_at(normalized, path, bytes, FileProperties::default())
    }

    /// 提交一组显式条目。遇到路径冲突或配额错误时，已有文件树保持原状。
    pub fn mount_entries(&mut self, entries: &[MountEntry]) -> Result<(), usize> {
        // 文件内容由 Arc 共享，快照只复制映射和元数据。
        let previous_nodes = self.nodes.clone();
        let previous_directories = self.directories.clone();
        for (index, entry) in entries.iter().enumerate() {
            if !self.mount_entry(entry) {
                self.nodes = previous_nodes;
                self.directories = previous_directories;
                return Err(index);
            }
        }
        Ok(())
    }

    /// 在现有文件树上应用已验证的文件或目录条目。
    fn mount_entry(&mut self, entry: &MountEntry) -> bool {
        let Some(path) = self.path(&entry.path) else {
            return false;
        };
        let mut parent = path.as_str();
        while let Some((ancestor, _)) = parent.rsplit_once('\\') {
            if self.nodes.contains_key(ancestor) {
                return false;
            }
            parent = ancestor;
        }
        match &entry.data {
            Some(data) => {
                if self
                    .attributes_at(&path)
                    .is_some_and(|value| value.is_directory())
                {
                    return false;
                }
                self.mount_at(path, &entry.path, data, entry.properties)
            }
            None => {
                if self.nodes.contains_key(&path) {
                    return false;
                }
                self.mount_directory(&path);
                self.directories.insert(path, entry.properties);
                true
            }
        }
    }

    /// 将规范化路径、只读字节和文件属性登记到虚拟盘。
    fn mount_at(
        &mut self,
        normalized: String,
        path: &str,
        bytes: &[u8],
        properties: FileProperties,
    ) -> bool {
        let drive = char::from(normalized.as_bytes()[0]);
        if let Some(&capacity) = self.volumes.get(&drive) {
            let previous = self
                .nodes
                .get(&normalized)
                .map_or(0, |node| node.bytes.len() as u64);
            let used = self.volume_used(drive) - previous;
            if bytes.len() as u64 > capacity - used {
                return false;
            }
        }
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned();
        self.nodes.insert(
            normalized,
            Node {
                bytes: Arc::from(bytes),
                name,
                properties,
            },
        );
        true
    }

    /// 设置虚拟盘的挂载数据配额。
    pub fn configure_volume(&mut self, name: &str, capacity: u64) -> bool {
        let [letter, b':'] = *name.as_bytes() else {
            return false;
        };
        if !letter.is_ascii_alphabetic() {
            return false;
        }
        let drive = char::from(letter.to_ascii_uppercase());
        if capacity < self.volume_used(drive) {
            return false;
        }
        self.volumes.insert(drive, capacity);
        true
    }

    /// 汇总当前目录与已配置或挂载的盘符，A 对应掩码最低位。
    #[must_use]
    pub fn logical_drives(&self) -> u32 {
        let bit = |drive: u8| 1 << (drive - b'A');
        self.volumes
            .keys()
            .map(|drive| bit(u8::try_from(*drive).expect("虚拟盘符为 ASCII")))
            .chain(self.directories.keys().map(|path| bit(path.as_bytes()[0])))
            .fold(bit(self.directory.as_bytes()[0]), |mask, drive| {
                mask | drive
            })
    }

    /// 将 Win32 驱动器查询投影到相同的虚拟盘清单。
    #[must_use]
    pub fn drive_type(&self, root: Option<&str>) -> u64 {
        let drive = match root {
            None => self.directory.as_bytes()[0],
            Some(root) => match *root.as_bytes() {
                [letter, b':'] | [letter, b':', b'\\' | b'/'] if letter.is_ascii_alphabetic() => {
                    letter.to_ascii_uppercase()
                }
                _ => return 1, // DRIVE_NO_ROOT_DIR
            },
        };
        if self.logical_drives() & (1 << (drive - b'A')) != 0 {
            3
        } else {
            1
        }
    }

    /// 从当前挂载节点统计同一卷实际占用的字节。
    fn volume_used(&self, drive: char) -> u64 {
        let prefix = format!("{drive}:\\");
        self.nodes
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(_, node)| node.bytes.len() as u64)
            .sum()
    }

    /// 查询虚拟盘容量。None 表示这个盘还未配置容量。
    pub fn disk_space(&self, directory: Option<&str>) -> Result<Option<(u64, u64)>, u32> {
        let directory = directory
            .map_or_else(|| Some(self.directory.clone()), |name| self.path(name))
            .ok_or(3_u32)?;
        if self
            .attributes(&directory)
            .is_none_or(|entry| !entry.is_directory())
        {
            return Err(3);
        }
        let drive = char::from(directory.as_bytes()[0]);
        Ok(self
            .volumes
            .get(&drive)
            .map(|&capacity| (capacity, capacity - self.volume_used(drive))))
    }

    /// 打开一个只读节点，创建独立的读取游标。
    pub fn open(&mut self, path: &str) -> Option<u64> {
        let node = self.nodes.get(&self.path(path)?)?.bytes.clone();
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
        self.read_at(handle, size, None)
    }

    /// 读取指定位置或当前游标，同步打开的句柄保留读取结束位置。
    pub(crate) fn read_at(
        &mut self,
        handle: u64,
        size: u32,
        position: Option<u64>,
    ) -> Option<&[u8]> {
        let file = self.handles.get_mut(&handle)?;
        let position = position.unwrap_or(file.position);
        if position >= file.bytes.len() as u64 || size == 0 {
            return Some(&[]);
        }
        let start = usize::try_from(position).expect("读取位置已小于文件字节长度");
        let end = start + (size as usize).min(file.bytes.len() - start);
        file.position = end as u64;
        Some(&file.bytes[start..end])
    }

    /// 获取文件的实际长度。
    #[must_use]
    pub fn size(&self, handle: u64) -> Option<u64> {
        Some(self.handles.get(&handle)?.bytes.len() as u64)
    }

    /// 查询虚拟文件或由已挂载文件形成的目录属性。
    #[must_use]
    pub fn attributes(&self, path: &str) -> Option<FileAttributes> {
        let path = self.path(path)?;
        self.attributes_at(&path)
    }

    /// 查询规范化路径的条目，保留原本可由子文件推导出的隐式目录。
    fn attributes_at(&self, path: &str) -> Option<FileAttributes> {
        if let Some(node) = self.nodes.get(path) {
            return Some(FileAttributes::new(
                false,
                node.bytes.len() as u64,
                node.properties,
            ));
        }
        if let Some(&properties) = self.directories.get(path) {
            return Some(FileAttributes::new(true, 0, properties));
        }
        let prefix = format!("{}\\", path.trim_end_matches('\\'));
        let is_directory = path.len() == 3
            || self
                .nodes
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(name, _)| name.starts_with(&prefix));
        is_directory.then(|| FileAttributes::new(true, 0, FileProperties::default()))
    }

    /// 在虚拟路径中寻找匹配的文件和目录，并返回搜索句柄。
    pub fn find_first(&mut self, query: &str) -> Result<(u64, FindData), u32> {
        let (parent, mask) = query.rsplit_once(['/', '\\']).unwrap_or((".", query));
        if mask.is_empty() {
            return Err(3);
        }
        let prefix = self.path(&format!("{parent}/")).ok_or(3_u32)?;
        let prefix = format!("{}\\", prefix.trim_end_matches('\\'));
        let mask: Vec<_> = if mask == "*.*" {
            "*".into()
        } else {
            mask.to_uppercase()
        }
        .chars()
        .collect();
        let mut found = BTreeMap::new();
        for (path, node) in self.nodes.range(prefix.clone()..) {
            let Some(relative) = path.strip_prefix(&prefix) else {
                break;
            };
            let (name, directory) = relative
                .split_once('\\')
                .map_or((relative, false), |(part, _)| (part, true));
            if wildcard(&mask, &name.chars().collect::<Vec<_>>()) {
                found.entry(name).or_insert_with(|| {
                    if directory {
                        let properties = self
                            .directories
                            .get(&format!("{prefix}{name}"))
                            .copied()
                            .unwrap_or_default();
                        FindData::new(name, FileAttributes::new(true, 0, properties))
                    } else {
                        FindData::new(
                            &node.name,
                            FileAttributes::new(false, node.bytes.len() as u64, node.properties),
                        )
                    }
                });
            }
        }
        for (path, properties) in self.directories.range(prefix.clone()..) {
            let Some(relative) = path.strip_prefix(&prefix) else {
                break;
            };
            if relative.is_empty() {
                continue;
            }
            let name = relative.split('\\').next().unwrap_or(relative);
            if wildcard(&mask, &name.chars().collect::<Vec<_>>()) {
                found.entry(name).or_insert_with(|| {
                    FindData::new(name, FileAttributes::new(true, 0, *properties))
                });
            }
        }
        let mut entries: VecDeque<_> = found.into_values().collect();
        let first = entries.pop_front().ok_or(2_u32)?;
        let handle = self.next_search;
        self.next_search += 1;
        self.searches.insert(handle, entries);
        Ok((handle, first))
    }

    /// 推进同一个虚拟文件搜索。
    pub fn find_next(&mut self, search: u64) -> Result<FindData, u32> {
        self.searches
            .get_mut(&search)
            .ok_or(6_u32)?
            .pop_front()
            .ok_or(18)
    }

    /// 释放 `FindFirstFile` 系列的搜索句柄。
    pub fn find_close(&mut self, search: u64) -> bool {
        self.searches.remove(&search).is_some()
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

/// 使用 Windows 文件名的基本星号和问号模式。
fn wildcard(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut n, mut retry) = (0, 0, None);
    while n < name.len() {
        match pattern.get(p) {
            Some(&ch) if ch == '?' || (ch == name[n] && ch != '*') => {
                p += 1;
                n += 1;
            }
            Some('*') => {
                p += 1;
                retry = Some((p, n));
            }
            _ => {
                let Some((next, previous)) = retry else {
                    return false;
                };
                p = next;
                n = previous + 1;
                retry = Some((next, n));
            }
        }
    }
    pattern[p..].iter().all(|&ch| ch == '*')
}
