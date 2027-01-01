//! 当前 guest 中与调度器协作的 Win32 事件和互斥体。

use std::collections::BTreeMap;

use winemu_kernel::syscall::EVENT_ALL_ACCESS;

use crate::{Error, GuestRuntime};

use super::{Builtin, dword};

const SYNCHRONIZE: u32 = 0x0010_0000;
const WAIT_ABANDONED: u64 = 0x80;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Event,
    Mutex,
    Semaphore,
}

impl Kind {
    /// 返回创建对象时授予的 Win32 访问掩码。
    fn all_access(self) -> u32 {
        match self {
            Self::Event => EVENT_ALL_ACCESS,
            Self::Mutex => 0x001f_0001,
            Self::Semaphore => 0x001f_0003,
        }
    }
}

enum State {
    Event {
        manual: bool,
        signaled: bool,
    },
    Mutex {
        owner: u32,
        depth: u32,
        abandoned: bool,
    },
    Semaphore {
        count: u32,
        maximum: u32,
    },
}

struct Object {
    name: Option<String>,
    state: State,
}

/// 多个打开的句柄可引用同一个对象。命名事件和互斥体共用命名空间。
#[derive(Default)]
pub(crate) struct Objects {
    objects: BTreeMap<u64, Object>,
    handles: BTreeMap<u64, (u64, u32)>,
    next: u64,
}

impl Objects {
    /// 查找当前 guest 中具有给定名称的同步对象。
    pub(crate) fn named(&self, name: &str) -> Option<u64> {
        self.objects
            .iter()
            .find_map(|(&id, object)| (object.name.as_deref() == Some(name)).then_some(id))
    }

    /// 查找已经验证的对象类型，用于拒绝跨类型的命名打开和句柄操作。
    fn kind(&self, id: u64) -> Kind {
        match self.objects[&id].state {
            State::Event { .. } => Kind::Event,
            State::Mutex { .. } => Kind::Mutex,
            State::Semaphore { .. } => Kind::Semaphore,
        }
    }

    /// 建立一次独立的对象句柄。
    fn open(&mut self, id: u64, access: u32) -> u64 {
        let handle = self.next + 0x6b00_0000;
        self.next += 1;
        self.handles.insert(handle, (id, access));
        handle
    }

    /// 发布新对象，并为返回的句柄授予指定访问位。
    fn create(&mut self, object: Object, access: u32) -> u64 {
        let id = self.next;
        self.objects.insert(id, object);
        self.open(id, access)
    }

    /// 原生创建入口在同一张对象表登记无名事件。
    pub(crate) fn create_unnamed_event(
        &mut self,
        access: u32,
        manual: bool,
        signaled: bool,
    ) -> u64 {
        self.create(
            Object {
                name: None,
                state: State::Event { manual, signaled },
            },
            access,
        )
    }

    /// 创建由 Win32 和 NT 等待入口共用的计数信号量。
    pub(crate) fn create_semaphore(&mut self, access: u32, count: u32, maximum: u32) -> u64 {
        self.create(
            Object {
                name: None,
                state: State::Semaphore { count, maximum },
            },
            access,
        )
    }

    /// 返回具有查询权的原生信号量计数和上限。
    pub(crate) fn query_semaphore(&self, handle: u64) -> Result<(u32, u32), u32> {
        let &(id, access) = self.handles.get(&handle).ok_or(0xc000_0008_u32)?;
        let State::Semaphore { count, maximum } = self.objects[&id].state else {
            return Err(0xc000_0024);
        };
        if access & 1 == 0 {
            return Err(0xc000_0022);
        }
        Ok((count, maximum))
    }

    /// 提交释放计数，超出上限时保留原计数与已有等待者。
    pub(crate) fn release_semaphore(
        &mut self,
        handle: u64,
        increment: u32,
    ) -> Result<(u64, u32), u32> {
        let &(id, access) = self.handles.get(&handle).ok_or(0xc000_0008_u32)?;
        let State::Semaphore { count, maximum } =
            &mut self.objects.get_mut(&id).expect("有效句柄").state
        else {
            return Err(0xc000_0024);
        };
        if access & 2 == 0 {
            return Err(0xc000_0022);
        }
        if increment > *maximum - *count {
            return Err(0xc000_0047);
        }
        let previous = *count;
        *count += increment;
        Ok((id, previous))
    }

    /// 校验等待所需的访问权并返回对象编号。None 对应其他类型的句柄。
    pub(crate) fn wait_target(&self, handle: u64) -> Option<Result<u64, u32>> {
        let &(id, access) = self.handles.get(&handle)?;
        Some(if access & SYNCHRONIZE == 0 {
            Err(5)
        } else {
            Ok(id)
        })
    }

    /// 检查完成包可等待的事件，返回 NT 状态和其稳定对象编号。
    pub(crate) fn event_id(&self, handle: u64, required_access: u32) -> Result<u64, u32> {
        let &(id, access) = self.handles.get(&handle).ok_or(0xc000_0008_u32)?;
        if self.kind(id) != Kind::Event {
            return Err(0xc000_0024);
        }
        if access & required_access == 0 {
            return Err(0xc000_0022);
        }
        Ok(id)
    }

    /// 完成包消费一个事件信号，自动复位时留待下一次 SetEvent。
    pub(crate) fn take_event_signal(&mut self, id: u64) -> bool {
        let Some(Object {
            state: State::Event { manual, signaled },
            ..
        }) = self.objects.get_mut(&id)
        else {
            return false;
        };
        let ready = *signaled;
        *signaled &= *manual;
        ready
    }

    /// WaitAll 先检查全部对象，所有对象都可取得时才改变信号或所有者。
    pub(crate) fn ready(&self, id: u64, thread: u32) -> bool {
        self.objects
            .get(&id)
            .is_some_and(|object| match object.state {
                State::Event { signaled, .. } => signaled,
                State::Mutex { owner, .. } => owner == 0 || owner == thread,
                State::Semaphore { count, .. } => count != 0,
            })
    }

    /// 消费自动复位事件的信号，或在一次等待中取得互斥体及其遗弃状态。
    pub(crate) fn take(&mut self, id: u64, thread: u32) -> Option<u64> {
        match &mut self.objects.get_mut(&id).expect("有效的同步对象编号").state {
            State::Event { manual, signaled } => {
                let ready = *signaled;
                *signaled &= *manual;
                ready.then_some(0)
            }
            State::Mutex {
                owner,
                depth,
                abandoned,
            } if *owner == 0 || *owner == thread => {
                *owner = thread;
                *depth += 1;
                Some(if std::mem::take(abandoned) {
                    WAIT_ABANDONED
                } else {
                    0
                })
            }
            State::Mutex { .. } => None,
            State::Semaphore { count, .. } if *count > 0 => {
                *count -= 1;
                Some(0)
            }
            State::Semaphore { .. } => None,
        }
    }

    /// 修改事件信号，返回对象 ID、手动复位方式与之前的状态。
    pub(crate) fn set_event(&mut self, handle: u64, value: bool) -> Result<(u64, bool, bool), u32> {
        let &(id, access) = self.handles.get(&handle).ok_or(6_u32)?;
        let State::Event { manual, signaled } =
            &mut self.objects.get_mut(&id).expect("有效句柄").state
        else {
            return Err(6);
        };
        if access & 2 == 0 {
            return Err(5);
        }
        let previous = std::mem::replace(signaled, value);
        Ok((id, *manual, previous))
    }

    /// 释放互斥体的一层所有权，完全释放时返回供调度器交接的对象 ID。
    fn release_mutex(&mut self, handle: u64, thread: u32) -> Result<Option<u64>, u32> {
        let &(id, _) = self.handles.get(&handle).ok_or(6_u32)?;
        let State::Mutex { owner, depth, .. } =
            &mut self.objects.get_mut(&id).expect("有效句柄").state
        else {
            return Err(6);
        };
        if *owner != thread {
            return Err(288);
        }
        *depth -= 1;
        if *depth == 0 {
            *owner = 0;
            return Ok(Some(id));
        }
        Ok(None)
    }

    /// 线程退出时释放它持有的互斥体，下一次获取可观察到遗弃状态。
    pub(crate) fn abandon(&mut self, thread: u32) -> Vec<u64> {
        self.objects
            .iter_mut()
            .filter_map(|(&id, object)| {
                if let State::Mutex {
                    owner,
                    depth,
                    abandoned,
                } = &mut object.state
                {
                    if *owner == thread {
                        *owner = 0;
                        *depth = 0;
                        *abandoned = true;
                        return Some(id);
                    }
                }
                None
            })
            .collect()
    }

    /// 关闭句柄，最后一个引用关闭后释放名称与对象。
    pub(crate) fn close(&mut self, handle: u64) -> bool {
        let Some((id, _)) = self.handles.remove(&handle) else {
            return false;
        };
        if !self.handles.values().any(|&(object, _)| object == id) {
            self.objects.remove(&id);
        }
        true
    }
}

impl GuestRuntime {
    /// 处理事件和互斥体的 A/W 入口，以及关闭之外的状态修改。
    pub(super) fn object_api(&mut self, api: Builtin) -> Result<u64, Error> {
        let result = match api {
            Builtin::EventCreate(wide) | Builtin::MutexCreate(wide) => {
                let is_event = matches!(api, Builtin::EventCreate(_));
                let kind = if is_event { Kind::Event } else { Kind::Mutex };
                let name = self.object_name(self.win_arg(if is_event { 3 } else { 2 })?, wide)?;
                let initial = dword(self.win_arg(1)?) != 0;
                let state = if is_event {
                    State::Event {
                        manual: initial,
                        signaled: dword(self.win_arg(2)?) != 0,
                    }
                } else {
                    State::Mutex {
                        owner: if initial { self.scheduler.current } else { 0 },
                        depth: u32::from(initial),
                        abandoned: false,
                    }
                };
                self.create_sync_object(kind, Object { name, state })?
            }
            Builtin::EventOpen(wide) | Builtin::MutexOpen(wide) => {
                let kind = if matches!(api, Builtin::EventOpen(_)) {
                    Kind::Event
                } else {
                    Kind::Mutex
                };
                self.open_sync_object(kind, wide)?
            }
            Builtin::EventSet | Builtin::EventReset => {
                let signal = matches!(api, Builtin::EventSet);
                let handle = self.win_arg(0)?;
                self.scheduler
                    .objects
                    .set_event(handle, signal)
                    .map(|(id, manual, _)| {
                        if signal {
                            self.scheduler.signal_event(id, manual);
                            self.completions.signal_event(id, &mut self.scheduler);
                        }
                        1
                    })
            }
            Builtin::MutexRelease => {
                let handle = self.win_arg(0)?;
                self.scheduler
                    .objects
                    .release_mutex(handle, self.scheduler.current)
                    .map(|released| {
                        if let Some(id) = released {
                            self.scheduler.transfer_mutex(id, false);
                        }
                        1
                    })
            }
            _ => unreachable!("只派发同步对象 API"),
        };
        match result {
            Ok(value) => Ok(value),
            Err(code) => {
                self.set_last_error(code)?;
                Ok(0)
            }
        }
    }

    /// 创建对象前检查名称与文件映射、其他类型同步对象的冲突。
    fn create_sync_object(
        &mut self,
        kind: Kind,
        object: Object,
    ) -> Result<Result<u64, u32>, Error> {
        if self.win_arg(0)? != 0 {
            return Ok(Err(50));
        }
        if let Some(name) = object.name.as_deref() {
            if self.sections.named(name).is_some() {
                return Ok(Err(6));
            }
            if let Some(id) = self.scheduler.objects.named(name) {
                if self.scheduler.objects.kind(id) != kind {
                    return Ok(Err(6));
                }
                self.set_last_error(183)?;
                return Ok(Ok(self.scheduler.objects.open(id, kind.all_access())));
            }
        }
        self.set_last_error(0)?;
        Ok(Ok(self.scheduler.objects.create(object, kind.all_access())))
    }

    /// 按对象类型及访问掩码打开命名同步对象。
    fn open_sync_object(&mut self, kind: Kind, wide: bool) -> Result<Result<u64, u32>, Error> {
        let access = dword(self.win_arg(0)?);
        let name = self.object_name(self.win_arg(2)?, wide)?;
        let Some(name) = name.filter(|_| access & !kind.all_access() == 0) else {
            return Ok(Err(87));
        };
        let Some(id) = self.scheduler.objects.named(&name) else {
            return Ok(Err(if self.sections.named(&name).is_some() {
                6
            } else {
                2
            }));
        };
        if self.scheduler.objects.kind(id) != kind {
            return Ok(Err(6));
        }
        Ok(Ok(self.scheduler.objects.open(id, access)))
    }
}
