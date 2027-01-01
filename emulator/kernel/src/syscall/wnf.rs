//! Windows 通知设施的 guest 状态查询边界。

use winemu_backend_unicorn::Prot;

use super::{ACCESS_VIOLATION, Call, INVALID_PARAMETER, OBJECT_NAME_NOT_FOUND, SchedulerServices};
use crate::Error;

// 原版 ntdll 为功能配置订阅的系统状态及其 WNF_TYPE_ID。
const FEATURE_CONFIGURATION_CHANGED: u64 = 0x0280_032e_a3bc_0875;
const FEATURE_CONFIGURATION_TYPE: [u8; 16] = [
    0x63, 0x64, 0xf9, 0x48, 0xd6, 0x52, 0x85, 0x4e, 0x9c, 0x02, 0xf2, 0xc1, 0x4e, 0x17, 0x26, 0x4e,
];

/// 原生 WNF 进程的通知事件和已订阅状态。基础功能配置在会话内保持不变。
#[derive(Default)]
pub struct WnfNotifications {
    event: Option<u64>,
    feature_subscription: bool,
}

/// 保留有权接收通知的事件对象身份，供后续订阅使用。
pub(super) fn set_process_event(
    call: &Call<'_>,
    state: &mut WnfNotifications,
    scheduler: &dyn SchedulerServices,
) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    state.event = if handle == 0 {
        None
    } else {
        match scheduler.event_modify_id(handle) {
            Ok(id) => Some(id),
            Err(status) => return Ok(status),
        }
    };
    Ok(0)
}

/// 原生客户端订阅当前已发布的功能配置状态，返回进程内稳定编号。
pub(super) fn subscribe(call: &mut Call<'_>, state: &mut WnfNotifications) -> Result<u32, Error> {
    let name = call.argument(0)?;
    if !call.cpu.allows_access(name, 8, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut bytes = [0; 8];
    call.cpu.read(name, &mut bytes)?;
    if u64::from_le_bytes(bytes) != FEATURE_CONFIGURATION_CHANGED {
        return Ok(OBJECT_NAME_NOT_FOUND);
    }
    if state.event.is_none() || call.argument(2)? == 0 {
        return Ok(INVALID_PARAMETER);
    }
    let id = call.argument(3)?;
    if id != 0 {
        if !call.cpu.allows_access(id, 8, Prot::WRITE)? {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.write(id, &1_u64.to_le_bytes())?;
    }
    state.feature_subscription = true;
    Ok(0)
}

/// 清理用户态已释放的功能配置订阅。
pub(super) fn unsubscribe(call: &Call<'_>, state: &mut WnfNotifications) -> Result<u32, Error> {
    let address = call.argument(0)?;
    if !call.cpu.allows_access(address, 8, Prot::READ)? {
        return Ok(ACCESS_VIOLATION);
    }
    let mut bytes = [0; 8];
    call.cpu.read(address, &mut bytes)?;
    if u64::from_le_bytes(bytes) != FEATURE_CONFIGURATION_CHANGED || !state.feature_subscription {
        return Ok(OBJECT_NAME_NOT_FOUND);
    }
    state.feature_subscription = false;
    Ok(0)
}

/// 功能配置使用会话启动的初始版本。其他未发布的 WNF 状态返回名称不存在。
pub(super) fn query(call: &mut Call<'_>) -> Result<u32, Error> {
    let name = call.argument(0)?;
    let kind = call.argument(1)?;
    let stamp = call.argument(3)?;
    let size = call.argument(5)?;
    if !call.cpu.allows_access(name, 8, Prot::READ)?
        || (kind != 0 && !call.cpu.allows_access(kind, 16, Prot::READ)?)
        || !call.cpu.allows_access(stamp, 4, Prot::WRITE)?
        || !call.cpu.allows_access(size, 4, Prot::READ | Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let mut state = [0; 8];
    call.cpu.read(name, &mut state)?;
    if u64::from_le_bytes(state) != FEATURE_CONFIGURATION_CHANGED {
        return Ok(OBJECT_NAME_NOT_FOUND);
    }
    if call.argument(2)? != 0 {
        return Ok(INVALID_PARAMETER);
    }
    if kind != 0 {
        let mut requested = [0; 16];
        call.cpu.read(kind, &mut requested)?;
        if requested != FEATURE_CONFIGURATION_TYPE {
            return Ok(INVALID_PARAMETER);
        }
    }
    // 保持原版用户态读取到的八字节版本数据和共享页版本一致。
    let mut capacity = [0; 4];
    call.cpu.read(size, &mut capacity)?;
    call.cpu.write(size, &8_u32.to_le_bytes())?;
    if u32::from_le_bytes(capacity) < 8 {
        return Ok(0xc000_0023);
    }
    let output = call.argument(4)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(stamp, &1_u32.to_le_bytes())?;
    call.cpu.write(output, &[0; 8])?;
    Ok(0)
}
