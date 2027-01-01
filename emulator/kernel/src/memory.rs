//! 显式 guest 用户缓冲区、虚拟分配和页权限。

use crate::{Error, system::MemoryStatusArgs};
use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot, SharedMemory};
use winemu_pe::{PAGE_SIZE, page_align};

/// 单次进程复制支持的最大 guest 缓冲区。
pub const PROCESS_COPY_LIMIT: u64 = 64 * 1024 * 1024;

/// 复制调用入口已限制长度的 guest 缓冲区，核对完整源和目的范围。
pub fn copy_process_memory(
    cpu: &mut Machine,
    source: u64,
    destination: u64,
    size: u64,
) -> Result<bool, Error> {
    if size == 0 {
        return Ok(true);
    }
    if !cpu.allows_access(source, size, Prot::READ)?
        || !cpu.allows_access(destination, size, Prot::WRITE)?
    {
        return Ok(false);
    }
    let mut bytes = vec![0; usize::try_from(size).map_err(|_| Error::MemoryRequest)?];
    cpu.read(source, &mut bytes)?;
    cpu.write(destination, &bytes)?;
    Ok(true)
}
pub const MIN_USER_ADDRESS: u64 = 0x1_0000;
const SCRATCH_BASE: u64 = 0x7200_0000_0000;
pub(crate) const SCRATCH_END: u64 = SCRATCH_BASE + 64 * 1024 * 1024 * 1024;
pub(crate) const GUEST_MEMORY_CAPACITY: u64 = 1024 * 1024 * 1024;

/// Windows 保护标志，与 `VirtualAlloc` 和 `VirtualProtect` 使用同一套值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Protection {
    None = 1,
    Read = 2,
    ReadWrite = 4,
    Execute = 0x10,
    ReadExecute = 0x20,
    ReadWriteExecute = 0x40,
}

impl TryFrom<u32> for Protection {
    type Error = Error;

    /// 校验 Win32 PAGE_* 标志。
    fn try_from(value: u32) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::None),
            2 => Ok(Self::Read),
            4 => Ok(Self::ReadWrite),
            0x10 => Ok(Self::Execute),
            0x20 => Ok(Self::ReadExecute),
            0x40 => Ok(Self::ReadWriteExecute),
            _ => Err(Error::MemoryRequest),
        }
    }
}

impl From<Prot> for Protection {
    /// 将机器中实际生效的页权限投影为 Windows PAGE_* 标志。
    fn from(protection: Prot) -> Self {
        match (
            (protection & Prot::WRITE) != Prot::NONE,
            (protection & Prot::EXEC) != Prot::NONE,
        ) {
            (true, true) => Self::ReadWriteExecute,
            (true, false) => Self::ReadWrite,
            (false, true) if (protection & Prot::READ) != Prot::NONE => Self::ReadExecute,
            (false, true) => Self::Execute,
            (false, false) if (protection & Prot::READ) != Prot::NONE => Self::Read,
            (false, false) => Self::None,
        }
    }
}

impl From<Protection> for Prot {
    /// 映射到机器页权限。
    fn from(value: Protection) -> Self {
        match value {
            Protection::None => Self::NONE,
            Protection::Read => Self::READ,
            Protection::ReadWrite => Self::READ | Self::WRITE,
            Protection::Execute => Self::EXEC,
            Protection::ReadExecute => Self::READ | Self::EXEC,
            Protection::ReadWriteExecute => Self::ALL,
        }
    }
}

struct Allocation {
    size: u64,
    pages: Vec<Option<Protection>>,
    initial: Protection,
    shared: bool,
}

/// Windows 虚拟地址预留和初始提交的设置。
#[derive(Clone, Copy)]
pub(crate) struct Reservation {
    pub address: u64,
    pub size: u64,
    pub protection: Protection,
    pub commit: bool,
    pub alignment: u64,
    pub top_down: bool,
}

/// NtQueryVirtualMemory 查询到的页账本区间。
pub(crate) struct Region {
    pub allocation: Option<u64>,
    pub size: u64,
    pub initial: Option<Protection>,
    pub current: Option<Protection>,
    pub image: bool,
    pub shared: bool,
}

pub struct Memory {
    allocations: BTreeMap<u64, Allocation>,
    committed: u64,
    limit: u64,
}

impl Default for Memory {
    /// 兼容环境沿用现有的虚拟分配区间。
    fn default() -> Self {
        Self {
            allocations: BTreeMap::new(),
            committed: 0,
            limit: SCRATCH_BASE + GUEST_MEMORY_CAPACITY,
        }
    }
}

impl Memory {
    /// 原生堆引导需要数 GiB 的稀疏预留，提交预算保持独立。
    pub fn expand_for_native_heap(&mut self) {
        self.limit = SCRATCH_END;
    }

    /// 汇总 guest 管理池中已预留和实际提交的字节数。
    pub fn usage(&self) -> MemoryStatusArgs {
        let mut usage = MemoryStatusArgs {
            capacity: GUEST_MEMORY_CAPACITY,
            virtual_capacity: self.limit - SCRATCH_BASE,
            reserved: 0,
            committed: self.committed,
        };
        for region in self.allocations.values() {
            usage.reserved += region.size;
        }
        usage
    }

    /// 预留范围，或预留并提交指定页。
    pub fn reserve(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
        protection: Option<Protection>,
    ) -> Result<u64, Error> {
        self.reserve_aligned(
            cpu,
            Reservation {
                address,
                size,
                protection: protection.unwrap_or(Protection::None),
                commit: protection.is_some(),
                alignment: PAGE_SIZE,
                top_down: false,
            },
        )
    }

    /// 为 NT 虚拟内存服务按指定分配粒度选择预留基址。
    pub(crate) fn reserve_aligned(
        &mut self,
        cpu: &mut Machine,
        request: Reservation,
    ) -> Result<u64, Error> {
        self.reserve_region(cpu, request, None)
    }

    /// 为同一共享对象建立一个独立视图，地址按 Windows 分配粒度放置。
    pub fn map_shared(
        &mut self,
        cpu: &mut Machine,
        size: u64,
        protection: Protection,
        backing: &SharedMemory,
        offset: usize,
        top_down: bool,
    ) -> Result<u64, Error> {
        self.reserve_region(
            cpu,
            Reservation {
                address: 0,
                size,
                protection,
                commit: true,
                alignment: 0x1_0000,
                top_down,
            },
            Some((backing, offset)),
        )
    }

    /// 共用地址选择与页账本，实际 backing 由调用方的分配类型决定。
    fn reserve_region(
        &mut self,
        cpu: &mut Machine,
        request: Reservation,
        shared: Option<(&SharedMemory, usize)>,
    ) -> Result<u64, Error> {
        let Reservation {
            address,
            size,
            protection,
            commit,
            alignment,
            top_down,
        } = request;
        if size == 0 || size > self.limit - SCRATCH_BASE {
            return Err(Error::MemoryRequest);
        }
        let size = page_align(size);
        let mut base = if address == 0 {
            SCRATCH_BASE.next_multiple_of(alignment)
        } else {
            address
        };
        if address == 0 && top_down {
            let mut limit = self.limit;
            for (&start, region) in self.allocations.iter().rev() {
                if ((limit - size) & !(alignment - 1)) >= start + region.size {
                    break;
                }
                limit = start;
            }
            base = (limit - size) & !(alignment - 1);
        }
        if base < SCRATCH_BASE || base % PAGE_SIZE != 0 || base > self.limit - size {
            return Err(Error::MemoryRequest);
        }
        for (&start, region) in &self.allocations {
            if base >= start + region.size {
                continue;
            }
            if base + size <= start {
                break;
            }
            if address != 0 || top_down {
                return Err(Error::MemoryRequest);
            }
            base = (start + region.size).next_multiple_of(alignment);
        }
        if base > self.limit - size {
            return Err(Error::MemoryRequest);
        }
        // 预留只登记地址区间。真实堆会预留数 GiB，实际 backing 在提交时才分配。
        if commit {
            if size > GUEST_MEMORY_CAPACITY - self.committed {
                return Err(Error::MemoryRequest);
            }
            if let Some((backing, offset)) = shared {
                cpu.map_shared(base, size, protection.into(), backing, offset)?;
            } else {
                cpu.map(base, size, protection.into())?;
            }
            self.committed += size;
        }
        self.allocations.insert(
            base,
            Allocation {
                size,
                pages: vec![commit.then_some(protection); (size / PAGE_SIZE) as usize],
                initial: protection,
                shared: shared.is_some(),
            },
        );
        Ok(base)
    }

    /// 返回从查询页到属性变更处的连续区间，包含预留区及 PE 映射。
    pub(crate) fn query(
        &self,
        cpu: &Machine,
        address: u64,
        image_base: Option<u64>,
    ) -> Result<Region, Error> {
        if let Some((&base, allocation)) = self
            .allocations
            .range(..=address)
            .next_back()
            .filter(|(base, allocation)| address < **base + allocation.size)
        {
            let index = ((address - base) / PAGE_SIZE) as usize;
            let current = allocation.pages[index];
            let count = allocation.pages[index..]
                .iter()
                .take_while(|page| **page == current)
                .count();
            return Ok(Region {
                allocation: Some(base),
                size: count as u64 * PAGE_SIZE,
                initial: Some(allocation.initial),
                current,
                image: false,
                shared: allocation.shared,
            });
        }
        let (current, end) = cpu.mapping_at(address)?;
        let next_allocation = self
            .allocations
            .range(address..)
            .next()
            .map_or(SCRATCH_END, |(&base, _)| base);
        let current = current.map(Protection::from);
        Ok(Region {
            allocation: image_base.or_else(|| current.map(|_| address)),
            size: end.min(next_allocation).min(SCRATCH_END) - address,
            initial: current,
            current,
            image: image_base.is_some(),
            shared: false,
        })
    }

    /// 修改分配范围内的已提交页，或提交预留页。
    pub fn protect(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
        protection: Protection,
        commit: bool,
    ) -> Result<Protection, Error> {
        let end = address
            .checked_add(size)
            .filter(|end| size != 0 && *end <= self.limit)
            .ok_or(Error::MemoryRequest)?;
        let start = address & !(PAGE_SIZE - 1);
        let end = page_align(end);
        let (&base, region) = self
            .allocations
            .range_mut(..=start)
            .next_back()
            .ok_or(Error::MemoryRequest)?;
        if end > base + region.size
            || (region.shared
                && (commit
                    || !matches!(protection, Protection::None | Protection::Read)
                        && protection != region.initial))
        {
            return Err(Error::MemoryRequest);
        }
        let pages = &mut region.pages
            [((start - base) / PAGE_SIZE) as usize..((end - base) / PAGE_SIZE) as usize];
        if !commit && pages.iter().any(Option::is_none) {
            return Err(Error::MemoryRequest);
        }
        let previous = pages[0].unwrap_or(Protection::None);
        if commit {
            let added = pages.iter().filter(|page| page.is_none()).count() as u64 * PAGE_SIZE;
            if added > GUEST_MEMORY_CAPACITY - self.committed {
                return Err(Error::MemoryRequest);
            }
            // 对已提交页重复 MEM_COMMIT 保持原权限。新映射页由 Unicorn 清零。
            for (index, slot) in pages.iter_mut().enumerate() {
                if slot.is_none() {
                    cpu.map(
                        start + index as u64 * PAGE_SIZE,
                        PAGE_SIZE,
                        protection.into(),
                    )?;
                    *slot = Some(protection);
                    self.committed += PAGE_SIZE;
                }
            }
        } else {
            cpu.protect(start, end - start, protection.into())?;
            pages.fill(Some(protection));
        }
        Ok(previous)
    }

    /// 按加载器提供的映像范围或内核分配账本修改页权限。
    pub fn protect_region(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
        protection: Protection,
        contains_image: &dyn Fn(u64, u64) -> bool,
    ) -> Result<Protection, Error> {
        let start = address & !(PAGE_SIZE - 1);
        let end = address
            .checked_add(size)
            .filter(|_| size != 0)
            .and_then(|end| end.checked_add(PAGE_SIZE - 1))
            .map(|end| end & !(PAGE_SIZE - 1));
        if let Some(end) = end.filter(|end| contains_image(start, *end)) {
            let previous = cpu.protection_at(start)?.ok_or(Error::MemoryRequest)?;
            cpu.protect(start, end - start, protection.into())?;
            return Ok(previous.into());
        }
        self.protect(cpu, address, size, protection, false)
    }

    /// 按 `MEM_RELEASE` 语义释放分配基址对应的整个范围。
    pub fn release(&mut self, cpu: &mut Machine, address: u64) -> Result<(), Error> {
        self.release_prefix(cpu, address, 0).map(|_| ())
    }

    /// 解除共享视图并归还地址区间，其他视图继续持有同一 backing。
    pub fn unmap_shared(&mut self, cpu: &mut Machine, address: u64) -> Result<(), Error> {
        let allocation = self
            .allocations
            .get(&address)
            .filter(|region| region.shared)
            .ok_or(Error::MemoryRequest)?;
        cpu.unmap(address, allocation.size)?;
        self.committed -= allocation.size;
        self.allocations.remove(&address);
        Ok(())
    }

    /// NT 堆引导用非零 `MEM_RELEASE` 裁掉预留范围的前缀；零长度释放全部。
    pub(crate) fn release_prefix(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
    ) -> Result<u64, Error> {
        let region = self
            .allocations
            .get_mut(&address)
            .filter(|region| !region.shared)
            .ok_or(Error::MemoryRequest)?;
        let size = if size == 0 { region.size } else { size };
        if size > region.size || size % PAGE_SIZE != 0 {
            return Err(Error::MemoryRequest);
        }
        let count = (size / PAGE_SIZE) as usize;
        unmap_committed(
            cpu,
            address,
            &mut region.pages[..count],
            &mut self.committed,
        )?;
        let tail = (size < region.size).then(|| Allocation {
            size: region.size - size,
            pages: region.pages.split_off(count),
            initial: region.initial,
            shared: false,
        });
        self.allocations.remove(&address);
        if let Some(tail) = tail {
            self.allocations.insert(address + size, tail);
        }
        Ok(size)
    }

    /// 反提交已预留范围中的页，保留地址空间并清除弃用的数据。
    pub(crate) fn decommit(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
    ) -> Result<(), Error> {
        let (&base, region) = self
            .allocations
            .range_mut(..=address)
            .next_back()
            .filter(|(_, region)| !region.shared)
            .ok_or(Error::MemoryRequest)?;
        let end = if size == 0 && address == base {
            base + region.size
        } else {
            address
                .checked_add(size)
                .filter(|end| *end > address && *end <= base + region.size)
                .ok_or(Error::MemoryRequest)?
        };
        let first = ((address - base) / PAGE_SIZE) as usize;
        let last = ((end - base) / PAGE_SIZE) as usize;
        unmap_committed(
            cpu,
            address,
            &mut region.pages[first..last],
            &mut self.committed,
        )
    }
}

/// 仅解除已提交页的 backing，保留尚未提交范围的账本语义。
fn unmap_committed(
    cpu: &mut Machine,
    mut address: u64,
    pages: &mut [Option<Protection>],
    committed: &mut u64,
) -> Result<(), Error> {
    for run in pages.chunk_by_mut(|first, next| first.is_some() == next.is_some()) {
        let size = run.len() as u64 * PAGE_SIZE;
        if run[0].is_some() {
            cpu.unmap(address, size)?;
            run.fill(None);
            *committed -= size;
        }
        address += size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [TEST] 跨越未提交页的保护请求失败，释放后新分配可复用同一范围。
    #[test]
    fn reserve_commit_and_protect_partial_allocation() {
        let mut machine = Machine::new(0, 0, 0..0).unwrap();
        let mut memory = Memory::default();
        let base = memory
            .reserve(&mut machine, 0, 3 * PAGE_SIZE, None)
            .unwrap();
        let committed = base + PAGE_SIZE;
        memory
            .protect(
                &mut machine,
                committed,
                PAGE_SIZE,
                Protection::ReadWrite,
                true,
            )
            .unwrap();
        machine.write(committed, &[0x33]).unwrap();

        assert!(matches!(
            memory.protect(&mut machine, base, 2 * PAGE_SIZE, Protection::Read, false),
            Err(Error::MemoryRequest)
        ));
        assert_eq!(
            memory
                .protect(&mut machine, committed + 1, 16, Protection::Read, false)
                .unwrap(),
            Protection::ReadWrite
        );
        assert!(matches!(
            memory.release(&mut machine, committed),
            Err(Error::MemoryRequest)
        ));
        memory.release(&mut machine, base).unwrap();

        let new_base = memory
            .reserve(&mut machine, 0, 3 * PAGE_SIZE, Some(Protection::ReadWrite))
            .unwrap();
        assert_eq!(new_base, base);
        let mut data = [0xFF];
        machine.read(new_base + PAGE_SIZE, &mut data).unwrap();
        assert_eq!(data, [0]);
    }

    /// [TEST] 大范围预留只占虚拟地址，释放前缀后仍可提交和反提交尾部。
    #[test]
    fn sparse_top_down_reservation_releases_prefix_and_recommits() {
        let mut machine = Machine::new(0, 0, 0..0).unwrap();
        let mut memory = Memory::default();
        memory.expand_for_native_heap();
        let alignment = 0x1_0000;
        let size = 4 * GUEST_MEMORY_CAPACITY;
        let base = memory
            .reserve_aligned(
                &mut machine,
                Reservation {
                    address: 0,
                    size,
                    protection: Protection::None,
                    commit: false,
                    alignment,
                    top_down: true,
                },
            )
            .unwrap();
        assert_eq!(base, SCRATCH_END - size);
        assert_eq!(memory.usage().committed, 0);
        assert_eq!(
            memory
                .release_prefix(&mut machine, base, alignment)
                .unwrap(),
            alignment
        );
        let tail = base + alignment;
        memory
            .protect(&mut machine, tail, PAGE_SIZE, Protection::ReadWrite, true)
            .unwrap();
        machine.write(tail, &[0xff]).unwrap();
        memory.decommit(&mut machine, tail, PAGE_SIZE).unwrap();
        memory
            .protect(&mut machine, tail, PAGE_SIZE, Protection::ReadWrite, true)
            .unwrap();
        let mut data = [0xff];
        machine.read(tail, &mut data).unwrap();
        assert_eq!(data, [0]);
        assert_eq!(
            memory.release_prefix(&mut machine, tail, 0).unwrap(),
            size - alignment
        );
        assert_eq!(memory.usage().committed, 0);
        assert_eq!(memory.usage().reserved, 0);
    }
}
