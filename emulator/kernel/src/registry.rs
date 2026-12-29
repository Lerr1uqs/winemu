//! 与宿主注册表独立的进程环境注册表。

use std::collections::BTreeMap;

pub const HKCR: u32 = 0x8000_0000;
pub const HKCU: u32 = 0x8000_0001;
pub const HKLM: u32 = 0x8000_0002;
pub const HKU: u32 = 0x8000_0003;
pub const HKCC: u32 = 0x8000_0005;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub kind: u32,
    /// 字符串类型统一存放为以 UTF-16LE 编码的 Windows 数据。
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    hive: u32,
    path: String,
}

#[derive(Default)]
pub struct Registry {
    keys: BTreeMap<Key, BTreeMap<String, Value>>,
    handles: BTreeMap<u64, Key>,
    next_handle: u64,
}

impl Registry {
    /// 将 Win32 HKEY 或预定义根键转为虚拟键。
    fn root(&self, handle: u64) -> Option<Key> {
        #[allow(clippy::cast_possible_truncation)]
        let low = handle as u32;
        match low {
            HKCR | HKCU | HKLM | HKU | HKCC
                if handle == u64::from(low) || handle >> 32 == u64::from(u32::MAX) =>
            {
                Some(Key {
                    hive: low,
                    path: String::new(),
                })
            }
            _ => self.handles.get(&handle).cloned(),
        }
    }

    /// 创建或打开子键，返回 Win32 LSTATUS、虚拟句柄和创建状态。
    pub fn open(&mut self, root: u64, subkey: &str, create: bool) -> Result<(u64, bool), u32> {
        let mut key = self.root(root).ok_or(6_u32)?;
        let parent = key.path.clone();
        let path = subkey.split('\\').filter(|part| !part.is_empty());
        let mut changed = false;
        if create {
            for part in path {
                if !key.path.is_empty() {
                    key.path.push('\\');
                }
                key.path.push_str(&part.to_uppercase());
                changed = !self.keys.contains_key(&key);
                self.keys.entry(key.clone()).or_default();
            }
        } else {
            for part in path {
                if !key.path.is_empty() {
                    key.path.push('\\');
                }
                key.path.push_str(&part.to_uppercase());
            }
            if !key.path.is_empty() && !self.keys.contains_key(&key) {
                return Err(2);
            }
        }
        self.keys.entry(key.clone()).or_default();
        self.next_handle += 1;
        let handle = 0x2000_0000 + self.next_handle;
        self.handles.insert(handle, key.clone());
        Ok((handle, changed && key.path != parent))
    }

    /// 查询键值，空名称对应默认值。
    pub fn query(&self, handle: u64, name: &str) -> Result<&Value, u32> {
        let key = self.root(handle).ok_or(6_u32)?;
        self.keys
            .get(&key)
            .and_then(|values| values.get(&name.to_uppercase()))
            .ok_or(2)
    }

    /// 写入虚拟键值。
    pub fn set(&mut self, handle: u64, name: &str, value: Value) -> Result<(), u32> {
        let key = self.root(handle).ok_or(6_u32)?;
        self.keys
            .entry(key)
            .or_default()
            .insert(name.to_uppercase(), value);
        Ok(())
    }

    /// 释放虚拟键句柄。预定义根键仍可在后续调用中使用。
    pub fn close(&mut self, handle: u64) -> Result<(), u32> {
        self.root(handle).ok_or(6_u32)?;
        self.handles.remove(&handle);
        Ok(())
    }

    /// NtClose 关闭实际打开的键句柄，预定义 HKEY 由 Win32 入口解释。
    pub(crate) fn close_native(&mut self, handle: u64) -> bool {
        self.handles.remove(&handle).is_some()
    }

    /// 在执行脚本前预置注册表值。
    pub fn seed(&mut self, root: u32, key: &str, name: &str, value: Value) -> Result<(), u32> {
        let (handle, _) = self.open(u64::from(root), key, true)?;
        self.set(handle, name, value)?;
        self.close(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [TEST] 嵌套句柄共享同一个键，大小写兼容，根键之间独立。
    #[test]
    fn nested_key_handles_and_hives() {
        let mut registry = Registry::default();
        let user = u64::from(HKCU);
        let machine = u64::from(HKLM);
        let value = Value {
            kind: 4,
            data: 0xFE_u32.to_le_bytes().to_vec(),
        };
        let (parent, created) = registry.open(user, "Software", true).unwrap();
        assert!(created);
        let (path, created) = registry.open(parent, "WinEmu\\nested", true).unwrap();
        assert!(created);
        registry.set(path, "Config", value.clone()).unwrap();

        let (alternate, created) = registry
            .open(user, "SOFTWARE\\WINEMU\\NESTED", false)
            .unwrap();
        assert!(!created);
        assert_eq!(registry.query(alternate, "config"), Ok(&value));
        assert_eq!(
            registry.open(machine, "Software\\WinEmu\\nested", false),
            Err(2)
        );

        registry.close(path).unwrap();
        assert_eq!(registry.query(path, "config"), Err(6));
        assert_eq!(registry.query(alternate, "CONFIG"), Ok(&value));
    }
}
