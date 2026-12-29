//! Win32 字符串转换按 guest 的 UTF-8 ANSI 约定工作。

use crate::{Error, GuestRuntime};

use super::dword;

impl GuestRuntime {
    /// 将指定字节数或 NUL 结尾的输入转为 UTF-16LE，容量以 WCHAR 计。
    pub(super) fn multibyte_to_wide(&mut self) -> Result<u64, Error> {
        const MB_ERR_INVALID_CHARS: u32 = 8;
        let codepage = dword(self.win_arg(0)?);
        let flags = dword(self.win_arg(1)?);
        let source = self.win_arg(2)?;
        let count = i32::from_le_bytes(dword(self.win_arg(3)?).to_le_bytes());
        let output = self.win_arg(4)?;
        let capacity = i32::from_le_bytes(dword(self.win_arg(5)?).to_le_bytes());
        if !matches!(codepage, 0 | 65001)
            || source == 0
            || count < -1
            || count == 0
            || capacity < 0
            || (capacity > 0 && (output == 0 || output == source))
        {
            self.set_last_error(87)?;
            return Ok(0);
        }
        // CRT 在 CP_ACP 调用中还会携带默认的 MB_PRECOMPOSED。
        let allowed = MB_ERR_INVALID_CHARS | u32::from(codepage == 0);
        if flags & !allowed != 0 {
            self.set_last_error(1004)?;
            return Ok(0);
        }
        let mut bytes = Vec::new();
        if count == -1 {
            for offset in 0..32768 {
                let mut byte = [0];
                self.read(source + offset, &mut byte)?;
                bytes.push(byte[0]);
                if byte[0] == 0 {
                    break;
                }
            }
            if bytes.last() != Some(&0) {
                self.set_last_error(87)?;
                return Ok(0);
            }
        } else {
            if count > 64 * 1024 * 1024 {
                self.set_last_error(87)?;
                return Ok(0);
            }
            bytes.resize(usize::try_from(count).expect("已验证正的输入长度"), 0);
            self.read(source, &mut bytes)?;
        }
        if flags & MB_ERR_INVALID_CHARS != 0 && std::str::from_utf8(&bytes).is_err() {
            self.set_last_error(1113)?;
            return Ok(0);
        }
        let text = String::from_utf8_lossy(&bytes);
        let length = text.encode_utf16().count();
        if capacity != 0 {
            if length > usize::try_from(capacity).expect("已验证正的输出容量") {
                self.set_last_error(122)?;
                return Ok(0);
            }
            let encoded: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            self.write(output, &encoded)?;
        }
        Ok(length as u64)
    }
}
