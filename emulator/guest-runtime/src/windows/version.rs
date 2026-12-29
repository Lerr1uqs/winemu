//! Windows 版本信息 API 从已挂载的 PE 资源取数据。

use std::ops::Range;

use winemu_backend_unicorn::Prot;
use winemu_pe::version_resource;

use crate::{Error, GuestRuntime};

use super::{Builtin, dword};

// ANSI 投影使用调用方缓冲区尾部的独立空间，保留原始 UTF-16 资源树。
const ANSI_MARKER: &[u8; 4] = b"ANSI";

struct VersionBlock {
    key: String,
    value: Range<usize>,
    text: bool,
    end: usize,
}

impl VersionBlock {
    /// 按四字节对齐读取版本块头、UTF-16 键名和数据范围。
    fn parse(bytes: &[u8], start: usize, limit: usize) -> Option<Self> {
        let length = usize::from(word(bytes, start)?);
        let words = usize::from(word(bytes, start + 2)?);
        let text = word(bytes, start + 4)? == 1;
        let end = start + length;
        if length < 6 || end > limit {
            return None;
        }
        let mut key = Vec::new();
        let mut offset = start + 6;
        loop {
            if offset + 2 > end {
                return None;
            }
            let unit = word(bytes, offset)?;
            offset += 2;
            if unit == 0 {
                break;
            }
            key.push(unit);
        }
        let value = offset.next_multiple_of(4);
        let value_end = value + if text { words * 2 } else { words };
        if value_end > end {
            return None;
        }
        Some(Self {
            key: String::from_utf16_lossy(&key),
            value: value..value_end,
            text,
            end,
        })
    }

    /// 逐个检查同一版本块的子键，路径名称大小写无关。
    fn child(&self, bytes: &[u8], key: &str) -> Option<Self> {
        let mut start = self.value.end.next_multiple_of(4);
        while start < self.end {
            let item = Self::parse(bytes, start, self.end)?;
            if item.key.eq_ignore_ascii_case(key) {
                return Some(item);
            }
            start = item.end.next_multiple_of(4);
        }
        None
    }
}

impl GuestRuntime {
    /// 从同一虚拟文件读取版本资源，或查询调用方已经取得的缓冲区。
    pub(super) fn file_version(&mut self, api: Builtin) -> Result<u64, Error> {
        let (wide, size_only) = match api {
            Builtin::FileVersionSize(wide) => (wide, true),
            Builtin::FileVersionRead(wide) => (wide, false),
            Builtin::FileVersionQuery(wide) => return self.query_version(wide),
            _ => unreachable!("只派发文件版本 API"),
        };
        let filename = self.win_arg(0)?;
        let filename = if filename == 0 {
            String::new()
        } else {
            self.string(filename, wide)?
        };
        if size_only && self.win_arg(1)? != 0 {
            // GetFileVersionInfoSize 的旧版句柄参数始终写为零。
            self.write(self.win_arg(1)?, &[0; 4])?;
        }
        let resource = self
            .files
            .contents(&filename)
            .ok_or(2_u32)
            .and_then(|file| version_resource(file).map_err(|_| 193_u32)?.ok_or(1813_u32));
        let data = match resource {
            Ok(data) => {
                let length = usize::from(word(data, 0).unwrap_or(0));
                match data
                    .get(..length)
                    .filter(|bytes| VersionBlock::parse(bytes, 0, length).is_some())
                {
                    Some(data) => data,
                    None => {
                        self.set_last_error(1812)?;
                        return Ok(0);
                    }
                }
            }
            Err(code) => {
                self.set_last_error(code)?;
                return Ok(0);
            }
        };
        let raw_size = data.len();
        let scratch = raw_size.next_multiple_of(4);
        if size_only {
            let required = if wide {
                raw_size
            } else {
                scratch + 8 + raw_size * 2
            };
            return Ok(required as u64);
        }
        let capacity = dword(self.win_arg(2)?) as usize;
        let output = self.win_arg(3)?;
        if capacity == 0 || output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        let copy = data[..capacity.min(raw_size)].to_vec();
        self.write(output, &copy)?;
        if !wide && capacity >= scratch + 8 {
            let mut header = [0; 8];
            header[..4].copy_from_slice(ANSI_MARKER);
            header[4..].copy_from_slice(
                &u32::try_from(capacity)
                    .expect("DWORD 缓冲长度")
                    .to_le_bytes(),
            );
            self.write(output + scratch as u64, &header)?;
        }
        Ok(1)
    }

    /// 固定数据和宽字符串直接引用资源。A 版字符串使用同一缓冲区内的转换区。
    fn query_version(&mut self, wide: bool) -> Result<u64, Error> {
        let base = self.win_arg(0)?;
        let query = self.win_arg(1)?;
        let output = self.win_arg(2)?;
        let size = self.win_arg(3)?;
        if base == 0 || query == 0 || output == 0 || size == 0 {
            return Ok(0);
        }
        let path = self.string(query, wide)?;
        let mut header = [0; 2];
        self.read(base, &mut header)?;
        let length = usize::from(u16::from_le_bytes(header));
        let mut bytes = vec![0; length];
        self.read(base, &mut bytes)?;
        let Some(mut block) = VersionBlock::parse(&bytes, 0, length) else {
            return Ok(0);
        };
        for key in path.split('\\').filter(|part| !part.is_empty()) {
            let Some(child) = block.child(&bytes, key) else {
                return Ok(0);
            };
            block = child;
        }
        let mut address = base + block.value.start as u64;
        let mut count = block.value.len();
        if block.text && wide {
            count /= 2;
        } else if block.text {
            let mut ansi = String::from_utf16_lossy(
                &bytes[block.value.clone()]
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>(),
            );
            if !ansi.ends_with('\0') {
                ansi.push('\0');
            }
            let scratch = length.next_multiple_of(4);
            let mut header = [0; 8];
            if !self
                .cpu
                .allows_access(base + scratch as u64, 8, Prot::READ)?
            {
                return Ok(0);
            }
            self.read(base + scratch as u64, &mut header)?;
            let capacity =
                u32::from_le_bytes(header[4..].try_into().expect("DWORD 缓冲长度")) as usize;
            // 用原始值起点计算其转换区，连续查询不同字符串时先前指针仍有效。
            let offset = scratch + 8 + block.value.start * 2;
            address = base + offset as u64;
            count = ansi.len();
            if &header[..4] != ANSI_MARKER
                || offset + count > capacity
                || !self.cpu.allows_access(address, count as u64, Prot::WRITE)?
            {
                return Ok(0);
            }
            self.write(address, ansi.as_bytes())?;
        }
        self.write(output, &address.to_le_bytes())?;
        self.write(
            size,
            &u32::try_from(count)
                .expect("版本字段长度小于 DWORD")
                .to_le_bytes(),
        )?;
        Ok(1)
    }
}

/// 读取按小端编码的资源 WORD 字段。
fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
