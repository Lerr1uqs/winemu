//! 查询挂载到 guest 的只读 Windows INI 文件。

use std::borrow::Cow;

use crate::{Error, GuestRuntime};

use super::{dword, shell::Folder};

type Section<'a> = (&'a str, Vec<(&'a str, &'a str)>);

/// 一个 INI 文件的节与键，保留文件顺序供枚举调用使用。
struct Profile<'a>(Vec<Section<'a>>);

impl<'a> Profile<'a> {
    /// 读取节标题、键值和注释。键值查找采用 Windows 的大小写无关语义。
    fn parse(text: &'a str) -> Self {
        let mut sections: Vec<Section<'a>> = Vec::new();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with(';'))
        {
            if let Some(name) = line.strip_prefix('[').and_then(|line| line.split_once(']')) {
                sections.push((name.0.trim(), Vec::new()));
            } else if let (Some((_, entries)), Some((key, value))) =
                (sections.last_mut(), line.split_once('='))
            {
                let value = value.trim();
                let unquoted = ['"', '\''].into_iter().find_map(|quote| {
                    value
                        .strip_prefix(quote)
                        .and_then(|stripped| stripped.strip_suffix(quote))
                });
                entries.push((key.trim(), unquoted.unwrap_or(value)));
            }
        }
        Self(sections)
    }

    /// 查找指定节并迭代其中的键值对。
    fn entries(&self, name: &str) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        let name = name.to_uppercase();
        self.0
            .iter()
            .filter(move |(title, _)| title.to_uppercase() == name)
            .flat_map(|(_, entries)| entries.iter().copied())
    }

    /// 读取指定键的首个匹配值。
    fn value(&self, section: &str, key: &str) -> Option<&'a str> {
        let key = key.to_uppercase();
        self.entries(section)
            .find_map(|(name, value)| (name.to_uppercase() == key).then_some(value))
    }
}

impl GuestRuntime {
    /// 读取当前 guest 中的 INI，未带目录的文件名从虚拟 Windows 目录查找。
    fn profile_text(&self, address: u64) -> Result<Option<Cow<'_, str>>, Error> {
        if address == 0 {
            return Ok(None);
        }
        let name = self.string(address, false)?;
        let path = if name.contains(['\\', '/', ':']) {
            name
        } else {
            format!(r"{}\{name}", self.folder_path(Folder::Windows, false))
        };
        Ok(self.files.contents(&path).map(|bytes| {
            if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
                let units: Vec<_> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                Cow::Owned(String::from_utf16_lossy(&units))
            } else {
                String::from_utf8_lossy(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes))
            }
        }))
    }

    /// 查询单个值或双 NUL 结尾的节名、键名列表。
    pub(super) fn private_profile_string(&mut self) -> Result<u64, Error> {
        let output = self.win_arg(3)?;
        let capacity = dword(self.win_arg(4)?) as usize;
        if capacity == 0 || output == 0 {
            return Ok(0);
        }
        let section = self.win_arg(0)?;
        let key = self.win_arg(1)?;
        let text = self.profile_text(self.win_arg(5)?)?;
        let missing = text.is_none();
        let profile = Profile::parse(text.as_deref().unwrap_or_default());
        let mut bytes = Vec::new();
        let terminators = if section == 0 || key == 0 {
            let section_name = (section != 0)
                .then(|| self.string(section, false))
                .transpose()?;
            if let Some(section) = section_name {
                for (key, _) in profile.entries(&section) {
                    bytes.extend(key.as_bytes());
                    bytes.push(0);
                }
            } else {
                for (title, _) in profile.0 {
                    bytes.extend(title.as_bytes());
                    bytes.push(0);
                }
            }
            2
        } else {
            let section = self.string(section, false)?;
            let key = self.string(key, false)?;
            if let Some(value) = profile.value(&section, &key) {
                bytes.extend(value.as_bytes());
            } else if self.win_arg(2)? != 0 {
                let default = self.string(self.win_arg(2)?, false)?;
                bytes.extend(default.trim_end_matches(' ').as_bytes());
            }
            1
        };
        let length = if bytes.len() < capacity {
            let logical = bytes.len();
            if terminators == 2 && logical == 0 && capacity > 1 {
                bytes.push(0);
            }
            bytes.push(0);
            logical
        } else {
            let count = capacity.saturating_sub(terminators);
            bytes.truncate(count);
            bytes.resize(capacity, 0);
            count
        };
        self.write(output, &bytes)?;
        if missing {
            self.set_last_error(2)?;
        }
        Ok(length as u64)
    }

    /// 查询 INI 整数，缺失键返回调用方传入的默认 DWORD。
    pub(super) fn private_profile_int(&self) -> Result<u64, Error> {
        let default = dword(self.win_arg(2)?);
        if self.win_arg(0)? == 0 || self.win_arg(1)? == 0 {
            return Ok(u64::from(default));
        }
        let section = self.string(self.win_arg(0)?, false)?;
        let key = self.string(self.win_arg(1)?, false)?;
        let text = self.profile_text(self.win_arg(3)?)?;
        let profile = Profile::parse(text.as_deref().unwrap_or_default());
        let value = profile.value(&section, &key).map_or(default, |value| {
            let parsed = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .map_or_else(|| value.parse::<i64>(), |hex| i64::from_str_radix(hex, 16));
            dword(u64::from_ne_bytes(parsed.unwrap_or(0).to_ne_bytes()))
        });
        Ok(u64::from(value))
    }
}
