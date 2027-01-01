//! 进程内 ETW 通知与 provider 注册的原生 ABI。

use std::collections::BTreeMap;

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use super::{ACCESS_VIOLATION, Call, INVALID_PARAMETER, SchedulerServices, dword};
use crate::Error;

const REGISTER_PROVIDER: u32 = 0x0f;
const RECEIVE_NOTIFICATION: u32 = 0x10;
const ADD_NOTIFICATION_EVENT: u32 = 0x1b;
const REGISTRATION_HANDLE_BASE: u64 = 0x6e00_0000;
const INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
const UNSUCCESSFUL: u32 = 0xc000_0001;
const NO_MORE_ENTRIES: u32 = 0x8000_001a;

/// NtTraceControl 注册 provider 时的固定大小请求与响应。
#[derive(FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct Registration {
    guid: [u8; 16],
    notification_type: U32,
    index: U16,
    reserved: U16,
    handle: U64,
    callback: U64,
    enable: EnableNotification,
}

/// 当前未启用任何会话时返回关闭的通知记录。
#[derive(FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct EnableNotification {
    notification_type: U32,
    size: U32,
    body: [u8; 0x70],
}

/// guest 进程的 provider 注册与 ETW 通知入口。
#[derive(Default)]
pub struct TraceControl {
    notification_event: Option<u64>,
    providers: BTreeMap<u64, Registration>,
    next: u64,
}

impl TraceControl {
    /// 通过 NT 句柄关闭单个 provider 注册。
    pub fn close(&mut self, handle: u64) -> bool {
        self.providers.remove(&handle).is_some()
    }
}

/// 对当前进程登记通知事件或 provider，查询无待处理通知的队列。
pub(super) fn control(
    call: &mut Call<'_>,
    state: &mut TraceControl,
    scheduler: &dyn SchedulerServices,
) -> Result<u32, Error> {
    let operation = dword(call.argument(0)?);
    let input = call.argument(1)?;
    let input_size = dword(call.argument(2)?);
    let output = call.argument(3)?;
    let output_size = dword(call.argument(4)?);
    let length = call.argument(5)?;
    if length == 0 {
        return Ok(INVALID_PARAMETER);
    }
    if !call.cpu.allows_access(length, 4, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    let written = match operation {
        ADD_NOTIFICATION_EVENT => {
            if input_size != 4 {
                return Ok(INVALID_PARAMETER);
            }
            if !call.cpu.allows_access(input, 4, Prot::READ)? {
                return Ok(ACCESS_VIOLATION);
            }
            let mut bytes = [0; 4];
            call.cpu.read(input, &mut bytes)?;
            let handle = u64::from(u32::from_le_bytes(bytes));
            if handle == 0 {
                return Ok(INVALID_PARAMETER);
            }
            if state.notification_event.is_some() {
                return Ok(UNSUCCESSFUL);
            }
            let id = match scheduler.event_modify_id(handle) {
                Ok(id) => id,
                Err(status) => return Ok(status),
            };
            state.notification_event = Some(id);
            0_u32
        }
        REGISTER_PROVIDER => {
            const SIZE: usize = size_of::<Registration>();
            if input_size != SIZE as u32 || !(SIZE as u32..=0x10000).contains(&output_size) {
                return Ok(INVALID_PARAMETER);
            }
            if !call.cpu.allows_access(input, SIZE as u64, Prot::READ)?
                || !call.cpu.allows_access(output, SIZE as u64, Prot::WRITE)?
            {
                return Ok(ACCESS_VIOLATION);
            }
            let mut bytes = [0; SIZE];
            call.cpu.read(input, &mut bytes)?;
            let mut registration =
                Registration::read_from_bytes(&bytes).expect("provider 结构长度");
            let handle = REGISTRATION_HANDLE_BASE + state.next;
            registration.handle = handle.into();
            registration.enable = EnableNotification {
                notification_type: U32::ZERO,
                size: (SIZE as u32).into(),
                body: [0; 0x70],
            };
            call.cpu.write(output, registration.as_bytes())?;
            state.next += 1;
            state.providers.insert(handle, registration);
            SIZE as u32
        }
        RECEIVE_NOTIFICATION => {
            if input != 0
                || !(0x48..=0x10000).contains(&output_size)
                || (state.notification_event.is_none() && state.providers.is_empty())
            {
                return Ok(INVALID_PARAMETER);
            }
            if !call
                .cpu
                .allows_access(output, u64::from(output_size), Prot::WRITE)?
            {
                return Ok(ACCESS_VIOLATION);
            }
            return Ok(NO_MORE_ENTRIES);
        }
        _ => return Ok(INVALID_DEVICE_REQUEST),
    };
    call.cpu.write(length, &written.to_le_bytes())?;
    Ok(0)
}
