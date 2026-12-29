//! 当前 guest 内的页文件映射、命名对象和独立视图。

use std::collections::BTreeMap;

use winemu_backend_unicorn::SharedMemory;
use winemu_pe::page_align;

use crate::{Error, GuestRuntime, Protection};

use super::{Builtin, dword};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_MAPPED_ALIGNMENT: u32 = 1132;
const FILE_MAP_WRITE: u32 = 2;
const FILE_MAP_READ: u32 = 4;
const FILE_MAP_ALL_ACCESS: u32 = 0x000f_001f;
const SECTION_CAPACITY: u64 = 64 * 1024 * 1024;

struct Section {
    name: Option<String>,
    size: u64,
    writable: bool,
    backing: SharedMemory,
}

struct MappingHandle {
    object: u64,
    writable: bool,
}

#[derive(Default)]
pub(crate) struct Sections {
    objects: BTreeMap<u64, Section>,
    handles: BTreeMap<u64, MappingHandle>,
    views: BTreeMap<u64, u64>,
    next: u64,
}

impl Sections {
    /// 查找命名对象。默认命名空间与显式 Local 在同一个 guest 会话。
    pub(super) fn named(&self, name: &str) -> Option<u64> {
        self.objects
            .iter()
            .find_map(|(&id, section)| (section.name.as_deref() == Some(name)).then_some(id))
    }

    /// 为一次 Create 或 Open 分配独立句柄。
    fn handle(&mut self, object: u64, writable: bool) -> u64 {
        let handle = 0x6a00_0000 + self.next;
        self.next += 1;
        self.handles
            .insert(handle, MappingHandle { object, writable });
        handle
    }

    /// 最后一个句柄和视图都关闭后，才移除名称及共享 backing。
    fn retire(&mut self, id: u64) {
        if !self.handles.values().any(|handle| handle.object == id)
            && !self.views.values().any(|&object| object == id)
        {
            self.objects.remove(&id);
        }
    }

    /// CloseHandle 只关闭指定句柄，已映射视图可以继续使用。
    pub(crate) fn close(&mut self, handle: u64) -> bool {
        if let Some(handle) = self.handles.remove(&handle) {
            self.retire(handle.object);
            return true;
        }
        false
    }
}

impl GuestRuntime {
    /// 校验映射 API 的参数并返回当前 guest 的对象句柄或视图地址。
    pub(super) fn section_api(&mut self, api: Builtin) -> Result<u64, Error> {
        let result = match api {
            Builtin::FileMappingCreate(wide) => self.create_mapping(wide)?,
            Builtin::FileMappingOpen(wide) => self.open_mapping(wide)?,
            Builtin::FileMappingView => self.map_view()?,
            Builtin::FileMappingUnmap => {
                let address = self.win_arg(0)?;
                if let Some(&id) = self.sections.views.get(&address) {
                    self.memory.unmap_shared(&mut self.cpu, address)?;
                    self.sections.views.remove(&address);
                    self.sections.retire(id);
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
            let writable = self.sections.objects[&id].writable;
            self.set_last_error(ERROR_ALREADY_EXISTS)?;
            return Ok(Ok(self.sections.handle(id, writable)));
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
        if size == 0 {
            return Ok(Err(ERROR_INVALID_PARAMETER));
        }
        let allocated: u64 = self
            .sections
            .objects
            .values()
            .map(|s| page_align(s.size))
            .sum();
        if size > SECTION_CAPACITY - allocated {
            return Ok(Err(ERROR_NOT_ENOUGH_MEMORY));
        }
        let id = self.sections.next;
        let writable = permission == 4;
        let rounded = usize::try_from(page_align(size)).expect("映射已限制为 64 MiB");
        self.sections.objects.insert(
            id,
            Section {
                name,
                size,
                writable,
                backing: SharedMemory::zeroed(rounded),
            },
        );
        self.set_last_error(0)?;
        Ok(Ok(self.sections.handle(id, writable)))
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
        if writable && !self.sections.objects[&id].writable {
            return Ok(Err(ERROR_ACCESS_DENIED));
        }
        Ok(Ok(self.sections.handle(id, writable)))
    }

    /// 建立指定偏移和长度的视图，写入立即对同一对象的其他视图可见。
    fn map_view(&mut self) -> Result<Result<u64, u32>, Error> {
        let handle = self.win_arg(0)?;
        let access = dword(self.win_arg(1)?);
        let offset = dword_pair(self.win_arg(2)?, self.win_arg(3)?);
        let length = self.win_arg(4)?;
        let Some(handle) = self.sections.handles.get(&handle) else {
            return Ok(Err(ERROR_INVALID_HANDLE));
        };
        let writable = match write_access(access) {
            Ok(writable) => writable,
            Err(code) => return Ok(Err(code)),
        };
        if writable && !handle.writable {
            return Ok(Err(ERROR_ACCESS_DENIED));
        }
        if offset % 0x1_0000 != 0 {
            return Ok(Err(ERROR_MAPPED_ALIGNMENT));
        }
        let object = &self.sections.objects[&handle.object];
        if offset >= object.size || length > object.size - offset {
            return Ok(Err(ERROR_INVALID_PARAMETER));
        }
        let length = if length == 0 {
            object.size - offset
        } else {
            length
        };
        let protection = if writable {
            Protection::ReadWrite
        } else {
            Protection::Read
        };
        let offset = usize::try_from(offset).expect("映射偏移已验证");
        match self
            .memory
            .map_shared(&mut self.cpu, length, protection, &object.backing, offset)
        {
            Ok(address) => {
                self.sections.views.insert(address, handle.object);
                Ok(Ok(address))
            }
            Err(winemu_kernel::Error::MemoryRequest) => Ok(Err(ERROR_NOT_ENOUGH_MEMORY)),
            Err(error) => Err(error.into()),
        }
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
