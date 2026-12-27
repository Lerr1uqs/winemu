//! Windows x64 API-set namespace v6 的宿主映射。

use std::collections::BTreeMap;
use zerocopy::{FromBytes, Immutable, KnownLayout, byteorder::little_endian::U32};

#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Header {
    version: U32,
    size: U32,
    flags: U32,
    count: U32,
    entries: U32,
    hashes: U32,
    factor: U32,
}

#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Entry {
    flags: U32,
    name: U32,
    name_length: U32,
    hashed_length: U32,
    values: U32,
    value_count: U32,
}

#[derive(FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Value {
    flags: U32,
    alias: U32,
    alias_length: U32,
    host: U32,
    host_length: U32,
}

/// 合约的默认宿主及针对导入方的覆盖。
#[derive(Default)]
pub struct Contract {
    default: Option<String>,
    aliases: BTreeMap<String, String>,
}

impl Contract {
    /// 导入方有显式宿主时采用覆盖，否则返回默认宿主。
    pub fn host(&self, importer: Option<&str>) -> Option<&str> {
        importer
            .and_then(|name| self.aliases.get(name))
            .or(self.default.as_ref())
            .map(String::as_str)
    }
}

/// v6 命名空间按去掉末尾版本号的合约名查找。
#[must_use]
pub fn contract_key(name: &str) -> Option<&str> {
    let (key, revision) = name.strip_suffix(".dll")?.rsplit_once('-')?;
    (!revision.is_empty() && revision.bytes().all(|byte| byte.is_ascii_digit())).then_some(key)
}

/// 读取命名空间内部按字节偏移定位的 UTF-16LE 字符串。
fn utf16(bytes: &[u8], offset: U32, size: U32) -> Option<String> {
    let offset = offset.get() as usize;
    let size = size.get() as usize;
    let mut units = bytes.get(offset..)?.get(..size)?.chunks_exact(2);
    if !units.remainder().is_empty() {
        return None;
    }
    String::from_utf16(
        &units
            .by_ref()
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect::<Vec<_>>(),
    )
    .ok()
}

/// 从系统 apisetschema.dll 读取哈希名称及其宿主列表。
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<BTreeMap<String, Contract>> {
    let (header, _) = Header::ref_from_prefix(bytes).ok()?;
    if header.version.get() != 6 {
        return None;
    }
    let bytes = bytes.get(..header.size.get() as usize)?;
    let mut entries = bytes.get(header.entries.get() as usize..)?;
    let mut routes = BTreeMap::new();
    for _ in 0..header.count.get() {
        let (entry, rest) = Entry::ref_from_prefix(entries).ok()?;
        entries = rest;
        let key = utf16(bytes, entry.name, entry.hashed_length)?.to_ascii_lowercase();
        let mut contract = Contract::default();
        let mut values = bytes.get(entry.values.get() as usize..)?;
        for _ in 0..entry.value_count.get() {
            let (value, rest) = Value::ref_from_prefix(values).ok()?;
            values = rest;
            if value.host_length.get() == 0 {
                continue;
            }
            let host = utf16(bytes, value.host, value.host_length)?.to_ascii_lowercase();
            if value.alias_length.get() == 0 {
                contract.default = Some(host);
            } else {
                let alias = utf16(bytes, value.alias, value.alias_length)?.to_ascii_lowercase();
                contract.aliases.insert(alias, host);
            }
        }
        routes.insert(key, contract);
    }
    Some(routes)
}
