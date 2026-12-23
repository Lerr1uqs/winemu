//! `WinEmu` 自身的虚拟固件数据及 Windows 查询协议。

use zerocopy::{Immutable, IntoBytes, byteorder::little_endian::U32};

const RAW_SMBIOS: u32 = u32::from_be_bytes(*b"RSMB");
const TABLE_SIZE: u32 = 46;

// SMBIOS 2.8 格式的精简虚拟表。Type 0 的两个字符串标识 WinEmu，自身不声明任何硬件功能。
// 每条记录的字符串区以两个 NUL 结束，Type 127 标记整个表的末端。
const TABLE: &[u8; TABLE_SIZE as usize] = b"\
    \x00\x18\x00\x00\x01\x02\x00\x00\x00\x00\
    \x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\
    WinEmu\0Virtual\0\0\x7f\x04\xff\xff\0\0";

/// `GetSystemFirmwareTable` 的 `RawSMBIOSData` 固定前缀。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct Header {
    calling_method: u8,
    major: u8,
    minor: u8,
    dmi_revision: u8,
    length: U32,
}

/// 仅公开由虚拟机生成的 RSMB 表，错误保留 Win32 错误码。
#[derive(Clone, Copy)]
pub struct FirmwareTable;

impl FirmwareTable {
    /// 按 Windows provider 和 table ID 查找虚拟表。
    ///
    /// # Errors
    /// 当前 guest 仅提供 RSMB，且其唯一 table ID 为 0。
    pub fn query(provider: u32, id: u32) -> Result<Self, u32> {
        match (provider, id) {
            (RAW_SMBIOS, 0) => Ok(Self),
            (RAW_SMBIOS, _) => Err(1168), // ERROR_NOT_FOUND
            _ => Err(50),                 // ERROR_NOT_SUPPORTED
        }
    }

    /// 返回含 `RawSMBIOSData` 前缀的 API 返回长度。
    #[must_use]
    pub fn required_size(self) -> u32 {
        8 + TABLE_SIZE
    }

    /// 序列化 `RawSMBIOSData` 前缀及 SMBIOS 记录。
    #[must_use]
    pub fn bytes(self) -> Vec<u8> {
        let header = Header {
            calling_method: 0,
            major: 2,
            minor: 8,
            dmi_revision: 0,
            length: TABLE_SIZE.into(),
        };
        [header.as_bytes(), TABLE].concat()
    }
}
