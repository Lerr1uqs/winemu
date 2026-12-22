//! Windows COM 的线程 apartment 初始化状态。

use std::collections::{BTreeMap, btree_map::Entry};

const APARTMENT_THREADED: u32 = 2;
const VALID_FLAGS: u32 = APARTMENT_THREADED | 4 | 8;
const E_INVALIDARG: u32 = 0x8007_0057;
const RPC_E_CHANGED_MODE: u32 = 0x8001_0106;

struct Apartment {
    mode: u32,
    initialized: usize,
}

#[derive(Default)]
pub struct Apartments {
    threads: BTreeMap<u32, Apartment>,
}

impl Apartments {
    /// 为调用线程建立或引用 COM apartment，返回 Windows HRESULT。
    pub fn initialize(&mut self, thread: u32, reserved: u64, flags: u32) -> u32 {
        if reserved != 0 || flags & !VALID_FLAGS != 0 {
            return E_INVALIDARG;
        }
        let mode = flags & APARTMENT_THREADED;
        match self.threads.entry(thread) {
            Entry::Vacant(entry) => {
                entry.insert(Apartment {
                    mode,
                    initialized: 1,
                });
                0
            }
            Entry::Occupied(mut entry) if entry.get().mode == mode => {
                entry.get_mut().initialized += 1;
                1
            }
            Entry::Occupied(_) => RPC_E_CHANGED_MODE,
        }
    }

    /// 匹配同一个线程之前返回 `S_OK` 或 `S_FALSE` 的调用。
    pub fn uninitialize(&mut self, thread: u32) {
        if let Entry::Occupied(mut entry) = self.threads.entry(thread) {
            entry.get_mut().initialized -= 1;
            if entry.get().initialized == 0 {
                entry.remove();
            }
        }
    }

    /// 线程退出时清理其 apartment 状态。
    pub fn thread_exited(&mut self, thread: u32) {
        self.threads.remove(&thread);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [TEST] 已拒绝的模式切换不会增加初始化引用，线程之间独立。
    #[test]
    fn rejects_changes_until_every_initialization_is_released() {
        let mut apartments = Apartments::default();
        assert_eq!(apartments.initialize(1, 1, 0), E_INVALIDARG);
        assert_eq!(apartments.initialize(1, 0, 0x80), E_INVALIDARG);
        assert_eq!(apartments.initialize(1, 0, 6), 0);
        assert_eq!(apartments.initialize(1, 0, 2), 1);
        assert_eq!(apartments.initialize(1, 0, 0), RPC_E_CHANGED_MODE);
        assert_eq!(apartments.initialize(2, 0, 0), 0);

        apartments.uninitialize(1);
        assert_eq!(apartments.initialize(1, 0, 0), RPC_E_CHANGED_MODE);
        apartments.uninitialize(1);
        assert_eq!(apartments.initialize(1, 0, 0), 0);

        apartments.thread_exited(2);
        assert_eq!(apartments.initialize(2, 0, 2), 0);
    }
}
