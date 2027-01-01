//! 主令牌的查询权限和 Win32、NT 共用的输出结构。

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

pub const TOKEN_QUERY: u32 = 8;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const ACCOUNT_IS_ADMIN: bool = false;

// 普通 guest 账户的 SID，与 HKCU 的原生路径使用同一身份。
const ACCOUNT_SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 232, 3, 0, 0, 146, 16, 0, 0, 234, 7, 0, 0, 232, 3, 0, 0,
];

/// x64 TOKEN_USER，紧接结构头存放其引用的 SID。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct TokenUser {
    address: U64,
    attributes: U32,
    padding: U32,
    sid: [u8; ACCOUNT_SID.len()],
}

/// 当前主令牌支持的定长查询结果。
pub enum Information {
    User,
    Scalar(U32),
}

impl Information {
    /// 选取对应的信息类，主令牌无 UAC 链接和提权状态。
    #[must_use]
    pub fn from_class(class: u32) -> Option<Self> {
        match class {
            1 => Some(Self::User),
            8 | 18 => Some(Self::Scalar(U32::new(1))),
            20 => Some(Self::Scalar(U32::new(u32::from(ACCOUNT_IS_ADMIN)))),
            _ => None,
        }
    }

    /// 返回包含变长数据的完整输出长度。
    #[must_use]
    pub fn length(&self) -> u32 {
        match self {
            Self::User => size_of::<TokenUser>() as u32,
            Self::Scalar(_) => size_of::<U32>() as u32,
        }
    }

    /// 根据实际输出地址填充 SID 指针并交给 guest 内存写入入口。
    pub fn write<T>(&self, output: u64, write: impl FnOnce(&[u8]) -> T) -> Option<T> {
        match self {
            Self::User => {
                let address =
                    output.checked_add((size_of::<TokenUser>() - ACCOUNT_SID.len()) as u64)?;
                let user = TokenUser {
                    address: address.into(),
                    attributes: U32::ZERO,
                    padding: U32::ZERO,
                    sid: ACCOUNT_SID,
                };
                Some(write(user.as_bytes()))
            }
            Self::Scalar(value) => Some(write(value.as_bytes())),
        }
    }
}
