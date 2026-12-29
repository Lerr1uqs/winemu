//! 当前 guest 的只读访问令牌，以及 SID 相关的 Win32 投影。

use std::fmt::Write as _;
use winemu_kernel::processes::{PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION};
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use crate::{
    Error, GuestRuntime, Protection,
    windows::{dword, text_bytes},
};

const TOKEN_QUERY: u32 = 8;
const READ_CONTROL: u32 = 0x0002_0000;
pub(crate) const ACCOUNT_IS_ADMIN: bool = false;
// 合成 guest 的普通账户 SID，权限与宿主账户无关。
const ACCOUNT_SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, // SID 版本、子授权数量、NT Authority
    21, 0, 0, 0, 232, 3, 0, 0, 146, 16, 0, 0, 234, 7, 0, 0, 232, 3, 0, 0,
];

/// x64 `TOKEN_USER`。其 SID 地址指向调用方缓冲区内的账户数据。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct TokenUser {
    address: U64,
    attributes: U32,
    padding: U32,
    sid: [u8; ACCOUNT_SID.len()],
}

impl GuestRuntime {
    /// 普通桌面 guest 的令牌没有要求自动初始化 Windows Runtime 的包策略。
    pub(crate) fn app_policy_thread_initialization(&mut self) -> Result<u64, Error> {
        let token = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        if token == 0 || output == 0 {
            return Ok(87);
        }
        // Windows 的主令牌、线程令牌和有效线程令牌分别使用伪句柄 -4、-5、-6。
        if !matches!(token as i64, -6..=-4) {
            match self.processes.token_access(token) {
                Some(access) if access & TOKEN_QUERY != 0 => {}
                Some(_) => return Ok(5),
                None => return Ok(6),
            }
        }
        self.write(output, &0u32.to_le_bytes())?;
        Ok(0)
    }

    /// 验证 guest 进程权限并返回只读令牌句柄。
    pub(crate) fn open_process_token(&mut self) -> Result<u64, Error> {
        let process = self.win_arg(0)?;
        let access = dword(self.win_arg(1)?);
        let output = self.win_arg(2)?;
        let Some(process_access) = self.processes.current_access(process) else {
            self.set_last_error(6)?;
            return Ok(0);
        };
        if output == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(output, &[0; 8])?;
        if process_access & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION) == 0
            || access & !(TOKEN_QUERY | READ_CONTROL) != 0
        {
            self.set_last_error(5)?;
            return Ok(0);
        }
        let handle = self.processes.open_token(access);
        self.write(output, &handle.to_le_bytes())?;
        Ok(1)
    }

    /// 查询主令牌的 SID 或非提权状态，支持两段式长度探测。
    pub(crate) fn token_information(&mut self) -> Result<u64, Error> {
        let handle = self.win_arg(0)?;
        let info = dword(self.win_arg(1)?);
        let output = self.win_arg(2)?;
        let capacity = dword(self.win_arg(3)?);
        let length = self.win_arg(4)?;
        let Some(access) = self.processes.token_access(handle) else {
            self.set_last_error(6)?;
            return Ok(0);
        };
        if access & TOKEN_QUERY == 0 {
            self.set_last_error(5)?;
            return Ok(0);
        }
        let required = match info {
            1 => 44,          // TokenUser
            8 | 18 | 20 => 4, // TokenType、TokenElevationType、TokenElevation
            _ => {
                self.set_last_error(87)?;
                return Ok(0);
            }
        };
        if length == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(length, &u32::to_le_bytes(required))?;
        if output == 0 || capacity < required {
            self.set_last_error(122)?;
            return Ok(0);
        }
        if info == 1 {
            let address = output.checked_add(16).ok_or(Error::MemoryRequest)?;
            let user = TokenUser {
                address: address.into(),
                attributes: U32::ZERO,
                padding: U32::ZERO,
                sid: ACCOUNT_SID,
            };
            self.write(output, user.as_bytes())?;
        } else {
            self.write(
                output,
                &u32::from(info != 20 || ACCOUNT_IS_ADMIN).to_le_bytes(),
            )?;
        }
        Ok(1)
    }

    /// 把标准变长 SID 转换为 UTF-16 文本，分配交给 `LocalFree` 管理。
    pub(crate) fn sid_string(&mut self) -> Result<u64, Error> {
        let sid = self.win_arg(0)?;
        let output = self.win_arg(1)?;
        if output == 0 || sid == 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.write(output, &[0; 8])?;
        let mut header = [0; 8];
        self.read(sid, &mut header)?;
        let revision = header[0];
        let count = usize::from(header[1]);
        if revision != 1 || count > 15 {
            self.set_last_error(1337)?;
            return Ok(0);
        }
        let mut authority_bytes = [0; 8];
        authority_bytes[2..].copy_from_slice(&header[2..]);
        let authority = u64::from_be_bytes(authority_bytes);
        let mut text = if u32::try_from(authority).is_ok() {
            format!("S-{revision}-{authority}")
        } else {
            format!("S-{revision}-0x{authority:012x}")
        };
        let mut values = [0; 60];
        let address = sid.checked_add(8).ok_or(Error::MemoryRequest)?;
        self.read(address, &mut values[..count * 4])?;
        for value in values[..count * 4].chunks_exact(4) {
            let subauthority = u32::from_le_bytes(value.try_into().expect("SID 子授权为 DWORD"));
            write!(text, "-{subauthority}").expect("String 写入不会失败");
        }
        let bytes = text_bytes(&text, true);
        let buffer = self.allocate_local(bytes.len() as u64)?;
        if buffer == 0 {
            return Ok(0);
        }
        self.write(buffer, &bytes)?;
        self.write(output, &buffer.to_le_bytes())?;
        Ok(1)
    }

    /// 分配 Win32 的固定局部内存并登记 HLOCAL。
    fn allocate_local(&mut self, size: u64) -> Result<u64, Error> {
        match self.allocate(size.max(1), Protection::ReadWrite) {
            Ok(address) => {
                self.local_allocations.insert(address);
                Ok(address)
            }
            Err(Error::MemoryRequest) => {
                self.set_last_error(8)?;
                Ok(0)
            }
            Err(error) => Err(error),
        }
    }

    /// 执行固定内存的 LocalAlloc，支持零初始化标志。
    pub(crate) fn local_alloc(&mut self) -> Result<u64, Error> {
        let flags = dword(self.win_arg(0)?);
        if flags & !0x40 != 0 {
            self.set_last_error(87)?;
            return Ok(0);
        }
        self.allocate_local(self.win_arg(1)?)
    }

    /// 释放属于局部分配器的内存。Windows 以 NULL 报告成功。
    pub(crate) fn local_free(&mut self) -> Result<u64, Error> {
        let address = self.win_arg(0)?;
        if address == 0 {
            return Ok(0);
        }
        if !self.local_allocations.contains(&address) {
            self.set_last_error(6)?;
            return Ok(address);
        }
        self.release(address)?;
        self.local_allocations.remove(&address);
        Ok(0)
    }
}
