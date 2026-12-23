//! 显式 guest 用户缓冲区、虚拟分配和页权限。

use crate::{Error, SCRATCH_BASE, SCRATCH_END};
use std::collections::BTreeMap;
use winemu_backend_unicorn::{Machine, Prot};
use winemu_pe::{PAGE_SIZE, page_align};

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
}

#[derive(Default)]
pub(crate) struct Memory {
    allocations: BTreeMap<u64, Allocation>,
}

impl Memory {
    /// 汇总 guest 管理池中已预留和实际提交的字节数。
    pub(crate) fn usage(&self) -> winemu_windows::system::MemoryStatusArgs {
        let mut usage = winemu_windows::system::MemoryStatusArgs {
            capacity: SCRATCH_END - SCRATCH_BASE,
            reserved: 0,
            committed: 0,
        };
        for region in self.allocations.values() {
            usage.reserved += region.size;
            usage.committed +=
                region.pages.iter().filter(|entry| entry.is_some()).count() as u64 * PAGE_SIZE;
        }
        usage
    }

    /// 预留范围，或预留并提交指定页。
    pub(crate) fn reserve(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
        protection: Option<Protection>,
    ) -> Result<u64, Error> {
        if size == 0 || size > SCRATCH_END - SCRATCH_BASE {
            return Err(Error::MemoryRequest);
        }
        let size = page_align(size);
        let mut base = if address == 0 { SCRATCH_BASE } else { address };
        if base < SCRATCH_BASE || base % PAGE_SIZE != 0 || base > SCRATCH_END - size {
            return Err(Error::MemoryRequest);
        }
        for (&start, region) in &self.allocations {
            if base >= start + region.size {
                continue;
            }
            if base + size <= start {
                break;
            }
            if address != 0 {
                return Err(Error::MemoryRequest);
            }
            base = start + region.size;
        }
        if base > SCRATCH_END - size {
            return Err(Error::MemoryRequest);
        }
        cpu.map(base, size, protection.map_or(Prot::NONE, Prot::from))?;
        self.allocations.insert(
            base,
            Allocation {
                size,
                pages: vec![protection; (size / PAGE_SIZE) as usize],
            },
        );
        Ok(base)
    }

    /// 修改分配范围内的已提交页，或提交预留页。
    pub(crate) fn protect(
        &mut self,
        cpu: &mut Machine,
        address: u64,
        size: u64,
        protection: Protection,
        commit: bool,
    ) -> Result<Protection, Error> {
        let end = address
            .checked_add(size)
            .filter(|end| size != 0 && *end <= SCRATCH_END)
            .ok_or(Error::MemoryRequest)?;
        let start = address & !(PAGE_SIZE - 1);
        let end = page_align(end);
        let (&base, region) = self
            .allocations
            .range_mut(..=start)
            .next_back()
            .ok_or(Error::MemoryRequest)?;
        if end > base + region.size {
            return Err(Error::MemoryRequest);
        }
        let pages = &mut region.pages
            [((start - base) / PAGE_SIZE) as usize..((end - base) / PAGE_SIZE) as usize];
        if !commit && pages.iter().any(Option::is_none) {
            return Err(Error::MemoryRequest);
        }
        let previous = pages[0].unwrap_or(Protection::None);
        if commit {
            // 对已提交页重复 MEM_COMMIT 保持原权限。新提交页保留零初始化语义。
            for (index, slot) in pages.iter_mut().enumerate() {
                if slot.is_none() {
                    cpu.protect(
                        start + index as u64 * PAGE_SIZE,
                        PAGE_SIZE,
                        protection.into(),
                    )?;
                    *slot = Some(protection);
                }
            }
        } else {
            cpu.protect(start, end - start, protection.into())?;
            pages.fill(Some(protection));
        }
        Ok(previous)
    }

    /// 按 `MEM_RELEASE` 语义释放分配基址对应的整个范围。
    pub(crate) fn release(&mut self, cpu: &mut Machine, address: u64) -> Result<(), Error> {
        let region = self.allocations.get(&address).ok_or(Error::MemoryRequest)?;
        cpu.unmap(address, region.size)?;
        self.allocations.remove(&address);
        Ok(())
    }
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
}
