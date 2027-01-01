//! NT 和 Win32 共用的 section 对象、句柄和共享视图。

use std::collections::BTreeMap;

use winemu_backend_unicorn::{Machine, SharedMemory};
use winemu_pe::page_align;

use crate::{
    Error,
    memory::{Memory, Protection},
};

const CAPACITY: u64 = 64 * 1024 * 1024;
pub const MAP_READ: u32 = 4;
pub const MAP_WRITE: u32 = 2;

struct Section {
    name: Option<String>,
    size: u64,
    writable: bool,
    backing: SharedMemory,
}

struct Handle {
    object: u64,
    access: u32,
}

/// Section 公开句柄和视图分别持有对象引用。
#[derive(Default)]
pub struct Sections {
    objects: BTreeMap<u64, Section>,
    handles: BTreeMap<u64, Handle>,
    views: BTreeMap<u64, u64>,
    next: u64,
}

/// 映射一个 section 区间所需的句柄、保护和长度。
pub struct View {
    pub handle: u64,
    pub writable: bool,
    pub offset: u64,
    pub length: u64,
    pub top_down: bool,
}

impl Sections {
    /// 按当前 guest 的规范化对象名称查找映射。
    #[must_use]
    pub fn named(&self, name: &str) -> Option<u64> {
        self.objects
            .iter()
            .find_map(|(&id, section)| (section.name.as_deref() == Some(name)).then_some(id))
    }

    /// 核对公开句柄引用的命名 section。
    pub(crate) fn has_name(&self, handle: u64, name: &str) -> bool {
        self.handles
            .get(&handle)
            .is_some_and(|handle| self.objects[&handle.object].name.as_deref() == Some(name))
    }

    /// 创建清零的页文件映射，并按对象的读写属性打开初始句柄。
    pub fn create(&mut self, name: Option<String>, size: u64, writable: bool) -> Result<u64, u32> {
        let access = if writable {
            MAP_READ | MAP_WRITE
        } else {
            MAP_READ
        };
        self.create_with_access(name, size, writable, access)
    }

    /// 创建 backing 并按原生调用请求的访问掩码打开初始句柄。
    pub fn create_with_access(
        &mut self,
        name: Option<String>,
        size: u64,
        writable: bool,
        access: u32,
    ) -> Result<u64, u32> {
        if size == 0 {
            return Err(87);
        }
        if !writable && access & MAP_WRITE != 0 {
            return Err(5);
        }
        let allocated: u64 = self
            .objects
            .values()
            .map(|section| page_align(section.size))
            .sum();
        if size > CAPACITY - allocated {
            return Err(8);
        }
        let object = self.next;
        self.objects.insert(
            object,
            Section {
                name,
                size,
                writable,
                backing: SharedMemory::zeroed(page_align(size) as usize),
            },
        );
        self.open(object, access)
    }

    /// 打开已有对象，记录请求的最大视图权限。
    pub fn open(&mut self, object: u64, access: u32) -> Result<u64, u32> {
        let section = self.objects.get(&object).ok_or(6_u32)?;
        if access & MAP_WRITE != 0 && !section.writable {
            return Err(5);
        }
        let handle = 0x6a00_0000 + self.next;
        self.next += 1;
        self.handles.insert(handle, Handle { object, access });
        Ok(handle)
    }

    /// Win32 创建同名对象时继承之前创建对象的保护属性。
    pub fn reopen(&mut self, object: u64) -> Result<u64, u32> {
        let writable = self.objects.get(&object).ok_or(6_u32)?.writable;
        let access = if writable {
            MAP_READ | MAP_WRITE
        } else {
            MAP_READ
        };
        self.open(object, access)
    }

    /// 建立指定偏移的共享视图，返回分配的基址及实际范围。
    pub fn map(
        &mut self,
        cpu: &mut Machine,
        memory: &mut Memory,
        view: View,
    ) -> Result<Result<(u64, u64), u32>, Error> {
        let Some(handle) = self.handles.get(&view.handle) else {
            return Ok(Err(6));
        };
        let needed = if view.writable { MAP_WRITE } else { MAP_READ };
        if handle.access & needed == 0 {
            return Ok(Err(5));
        }
        if view.offset % 0x1_0000 != 0 {
            return Ok(Err(1132));
        }
        let object = &self.objects[&handle.object];
        if view.offset >= object.size || view.length > object.size - view.offset {
            return Ok(Err(87));
        }
        let length = if view.length == 0 {
            object.size - view.offset
        } else {
            view.length
        };
        let protection = if view.writable {
            Protection::ReadWrite
        } else {
            Protection::Read
        };
        match memory.map_shared(
            cpu,
            length,
            protection,
            &object.backing,
            view.offset as usize,
            view.top_down,
        ) {
            Ok(address) => {
                self.views.insert(address, handle.object);
                Ok(Ok((address, length)))
            }
            Err(Error::MemoryRequest) => Ok(Err(8)),
            Err(error) => Err(error),
        }
    }

    /// 解除已有视图，并回收失去最后一个引用的共享对象。
    pub fn unmap(
        &mut self,
        cpu: &mut Machine,
        memory: &mut Memory,
        address: u64,
    ) -> Result<bool, Error> {
        let Some(&object) = self.views.get(&address) else {
            return Ok(false);
        };
        memory.unmap_shared(cpu, address)?;
        self.views.remove(&address);
        self.retire(object);
        Ok(true)
    }

    /// 关闭公开句柄，已映射视图继续持有其 backing。
    pub fn close(&mut self, handle: u64) -> bool {
        let Some(handle) = self.handles.remove(&handle) else {
            return false;
        };
        self.retire(handle.object);
        true
    }

    /// 最后一个句柄和视图都关闭后，才移除名称及共享 backing。
    fn retire(&mut self, object: u64) {
        if !self.handles.values().any(|handle| handle.object == object)
            && !self.views.values().any(|&id| id == object)
        {
            self.objects.remove(&object);
        }
    }
}
