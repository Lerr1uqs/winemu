//! 当前 guest 内的页文件映射、命名对象和独立视图。

use winemu_kernel::sections::{MAP_READ, MAP_WRITE, View};

use crate::{Error, GuestRuntime};

use super::{Builtin, dword};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const FILE_MAP_WRITE: u32 = 2;
const FILE_MAP_READ: u32 = 4;
const FILE_MAP_ALL_ACCESS: u32 = 0x000f_001f;

impl GuestRuntime {
    /// 校验映射 API 的参数并返回当前 guest 的对象句柄或视图地址。
    pub(super) fn section_api(&mut self, api: Builtin) -> Result<u64, Error> {
        let result = match api {
            Builtin::FileMappingCreate(wide) => self.create_mapping(wide)?,
            Builtin::FileMappingOpen(wide) => self.open_mapping(wide)?,
            Builtin::FileMappingView => self.map_view()?,
            Builtin::FileMappingUnmap => {
                let address = self.win_arg(0)?;
                if self
                    .sections
                    .unmap(&mut self.cpu, &mut self.memory, address)?
                {
                    Ok(1)
                } else {
                    Err(ERROR_INVALID_PARAMETER)
                }
            }
            _ => unreachable!("只派发映射 API"),
        };
        match result {
            Ok(value) => Ok(value),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 创建零填充的页文件映射，或打开此前已经创建的同名对象。
    fn create_mapping(&mut self, wide: bool) -> Result<Result<u64, u32>, Error> {
        let file = self.win_arg(0)?;
        let attributes = self.win_arg(1)?;
        let permission = dword(self.win_arg(2)?);
        let size = dword_pair(self.win_arg(3)?, self.win_arg(4)?);
        let name = self.object_name(self.win_arg(5)?, wide)?;
        if let Some(id) = name.as_deref().and_then(|name| self.sections.named(name)) {
            self.set_last_error(ERROR_ALREADY_EXISTS)?;
            return Ok(self.sections.reopen(id));
        }
        if name
            .as_deref()
            .is_some_and(|name| self.scheduler.objects.named(name).is_some())
        {
            return Ok(Err(ERROR_INVALID_HANDLE));
        }
        if file != u64::MAX || attributes != 0 || !matches!(permission, 2 | 4) {
            return Ok(Err(ERROR_NOT_SUPPORTED));
        }
        let result = self.sections.create(name, size, permission == 4);
        if result.is_ok() {
            self.set_last_error(0)?;
        }
        Ok(result)
    }

    /// 按名称打开页文件映射，保留此次打开请求的最大视图权限。
    fn open_mapping(&mut self, wide: bool) -> Result<Result<u64, u32>, Error> {
        let access = dword(self.win_arg(0)?);
        let name = self.object_name(self.win_arg(2)?, wide)?;
        let Some(name) = name else {
            return Ok(Err(ERROR_INVALID_PARAMETER));
        };
        let Some(id) = self.sections.named(&name) else {
            return Ok(Err(if self.scheduler.objects.named(&name).is_some() {
                ERROR_INVALID_HANDLE
            } else {
                ERROR_FILE_NOT_FOUND
            }));
        };
        let writable = match write_access(access) {
            Ok(writable) => writable,
            Err(code) => return Ok(Err(code)),
        };
        let access = if writable {
            MAP_READ | MAP_WRITE
        } else {
            MAP_READ
        };
        Ok(self.sections.open(id, access))
    }

    /// 建立指定偏移和长度的视图，写入立即对同一对象的其他视图可见。
    fn map_view(&mut self) -> Result<Result<u64, u32>, Error> {
        let handle = self.win_arg(0)?;
        let access = dword(self.win_arg(1)?);
        let offset = dword_pair(self.win_arg(2)?, self.win_arg(3)?);
        let length = self.win_arg(4)?;
        let writable = match write_access(access) {
            Ok(writable) => writable,
            Err(code) => return Ok(Err(code)),
        };
        let view = View {
            handle,
            writable,
            offset,
            length,
            top_down: false,
        };
        Ok(self
            .sections
            .map(&mut self.cpu, &mut self.memory, view)?
            .map(|(address, _)| address))
    }

    /// 从可选的 A/W 字符串读取对象名，保留 Windows 的大小写。
    pub(super) fn object_name(&self, address: u64, wide: bool) -> Result<Option<String>, Error> {
        if address == 0 {
            return Ok(None);
        }
        let name = self.string(address, wide)?;
        let name = name.strip_prefix(r"Local\").unwrap_or(&name);
        Ok((!name.is_empty()).then(|| name.to_owned()))
    }
}

/// Windows 单独以高、低 DWORD 表示映射长度和偏移。
fn dword_pair(high: u64, low: u64) -> u64 {
    u64::from(dword(high)) << 32 | u64::from(dword(low))
}

/// 解析页文件映射支持的共享读写访问模式。
fn write_access(access: u32) -> Result<bool, u32> {
    match access {
        FILE_MAP_READ => Ok(false),
        FILE_MAP_ALL_ACCESS => Ok(true),
        mode if mode & FILE_MAP_WRITE != 0 && mode & !(FILE_MAP_READ | FILE_MAP_WRITE) == 0 => {
            Ok(true)
        }
        _ => Err(ERROR_NOT_SUPPORTED),
    }
}
