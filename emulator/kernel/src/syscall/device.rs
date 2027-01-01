//! NT 设备路径与 guest 设备句柄。

use std::collections::{BTreeMap, BTreeSet};

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use super::{
    ACCESS_VIOLATION, Action, Call, INVALID_HANDLE, INVALID_PARAMETER, IoStatusBlock,
    SchedulerServices, dword,
};
use crate::Error;

const INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const KSEC_CNG_CONFIGURATION: u32 = 0x0039_0400;
const CNG_GENERATE_SEED: u32 = 0x0039_0008;
const CNG_SEED_LEN: u64 = 48;
const CM_LIST_DEVICE_IDS: u32 = 0x0047_0803;
const CM_LIST_HEADER_CAPACITY: u32 = 20;
const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
const CNG_SIGNATURE: u32 = 0x1a2b_3c4d;
const CNG_REGISTER_NOTIFICATION: u32 = 0x0001_0500;
const CNG_UNREGISTER_NOTIFICATION: u32 = 0x0001_0501;

/// CNG 配置消息的通用头。
#[derive(FromBytes, IntoBytes)]
#[repr(C)]
struct CngHeader {
    signature: U32,
    operation: U32,
}

/// CNG 配置通知使用通用描述符，末尾携带通知事件句柄。
#[derive(FromBytes, IntoBytes)]
#[repr(C)]
struct CngNotification {
    header: CngHeader,
    descriptors: [U64; 11],
    event: U64,
}

/// Configuration Manager 向 DeviceApi 提交的设备实例 ID 列表请求。
#[derive(FromBytes, IntoBytes)]
#[repr(C)]
struct DeviceIdListRequest {
    size: U32,
    flags: U32,
    filter: U64,
    filter_bytes: U32,
    reply_header: U32,
}

/// 设备列表回复头后跟 UTF-16 MULTI_SZ，空集合只需要一个 NUL。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct EmptyDeviceIdList {
    header_size: U32,
    result: U32,
    list_bytes: U32,
    reserved: U32,
    terminator: U16,
}

/// 当前 guest 持有的内核设备句柄。
#[derive(Default)]
pub struct Devices {
    handles: BTreeMap<u64, Device>,
    next: u64,
}

enum Device {
    Ksec(BTreeSet<u64>),
    Cng,
    ConfigurationManager,
}

impl Devices {
    /// 根据对象路径打开 guest 发布的设备，并登记独立的文件句柄。
    pub(super) fn open(&mut self, path: &str) -> Option<u64> {
        let device = if path.eq_ignore_ascii_case(r"\Device\KsecDD") {
            Device::Ksec(BTreeSet::new())
        } else if path.eq_ignore_ascii_case(r"\Device\CNG") {
            Device::Cng
        } else if path.eq_ignore_ascii_case(r"\Device\DeviceApi\CMApi") {
            Device::ConfigurationManager
        } else {
            return None;
        };
        let handle = 0x6f00_0000 + self.next;
        self.next += 1;
        self.handles.insert(handle, device);
        Some(handle)
    }

    /// 关闭公开的设备句柄。
    pub fn close(&mut self, handle: u64) -> bool {
        self.handles.remove(&handle).is_some()
    }
}

/// 根据已打开的设备分派控制操作，保留业务查询的实际完成状态。
pub(super) fn control(
    call: &mut Call<'_>,
    devices: &mut Devices,
    scheduler: &dyn SchedulerServices,
) -> Result<(u32, Action), Error> {
    let Some(device) = devices.handles.get_mut(&call.argument(0)?) else {
        return Ok((INVALID_HANDLE, Action::Continue));
    };
    let code = dword(call.argument(5)?);
    let action = if matches!(device, Device::ConfigurationManager) && code == CM_LIST_DEVICE_IDS {
        Action::ProviderResult("cmapi!ListDeviceIds")
    } else {
        Action::Continue
    };
    Ok((control_request(call, device, code, scheduler)?, action))
}

/// 校验同步请求的缓冲区并把结果写入调用者的 I/O 状态块。
fn control_request(
    call: &mut Call<'_>,
    device: &mut Device,
    code: u32,
    scheduler: &dyn SchedulerServices,
) -> Result<u32, Error> {
    if call.argument(1)? != 0 || call.argument(2)? != 0 {
        return Ok(NOT_SUPPORTED);
    }
    let iosb = call.argument(4)?;
    if !call
        .cpu
        .allows_access(iosb, size_of::<IoStatusBlock>() as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let input = call.argument(6)?;
    let size = dword(call.argument(7)?);
    let output = call.argument(8)?;
    let output_size = dword(call.argument(9)?);
    if matches!(device, Device::ConfigurationManager) && code == CM_LIST_DEVICE_IDS {
        if size != size_of::<DeviceIdListRequest>() as u32 || output_size < CM_LIST_HEADER_CAPACITY
        {
            return Ok(INVALID_PARAMETER);
        }
        let mut request = DeviceIdListRequest::new_zeroed();
        if !call.cpu.allows_access(input, u64::from(size), Prot::READ)?
            || !call
                .cpu
                .allows_access(output, u64::from(CM_LIST_HEADER_CAPACITY), Prot::WRITE)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        call.cpu.read(input, request.as_mut_bytes())?;
        if request.size.get() != size || request.reply_header.get() != CM_LIST_HEADER_CAPACITY {
            return Ok(INVALID_PARAMETER);
        }
        let filter_bytes = request.filter_bytes.get();
        if filter_bytes % 2 != 0 {
            return Ok(INVALID_PARAMETER);
        }
        if filter_bytes != 0
            && !call
                .cpu
                .allows_access(request.filter.get(), u64::from(filter_bytes), Prot::READ)?
        {
            return Ok(ACCESS_VIOLATION);
        }
        // 通过真实 ConfigMgr 客户端呈现未配置 PnP 实例的 guest 设备树。
        let response = EmptyDeviceIdList {
            header_size: CM_LIST_HEADER_CAPACITY.into(),
            result: U32::ZERO,
            list_bytes: 2.into(),
            reserved: U32::ZERO,
            terminator: U16::ZERO,
        };
        call.cpu.write(output, response.as_bytes())?;
        call.cpu.write(
            iosb,
            IoStatusBlock::new(0, size_of::<EmptyDeviceIdList>() as u64).as_bytes(),
        )?;
        return Ok(0);
    }
    if matches!(device, Device::Cng) && code == CNG_GENERATE_SEED {
        if size != 0 || u64::from(output_size) != CNG_SEED_LEN {
            return Ok(INVALID_PARAMETER);
        }
        if !call.cpu.allows_access(output, CNG_SEED_LEN, Prot::WRITE)? {
            return Ok(ACCESS_VIOLATION);
        }
        // 原版 CNG 使用内核提供的种子。由宿主系统 CSPRNG 提供新鲜随机字节。
        let mut seed = [0; CNG_SEED_LEN as usize];
        if getrandom::getrandom(&mut seed).is_err() {
            return Ok(STATUS_UNSUCCESSFUL);
        }
        call.cpu.write(output, &seed)?;
        call.cpu
            .write(iosb, IoStatusBlock::new(0, CNG_SEED_LEN).as_bytes())?;
        return Ok(0);
    }
    let Device::Ksec(notifications) = device else {
        return Ok(INVALID_DEVICE_REQUEST);
    };
    if code != KSEC_CNG_CONFIGURATION {
        return Ok(INVALID_DEVICE_REQUEST);
    }
    if size < size_of::<CngHeader>() as u32 {
        return Ok(INVALID_PARAMETER);
    }
    if !call.cpu.allows_access(input, u64::from(size), Prot::READ)?
        || (output_size != 0
            && !call
                .cpu
                .allows_access(output, u64::from(output_size), Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let mut header = CngHeader::new_zeroed();
    call.cpu.read(input, header.as_mut_bytes())?;
    if header.signature.get() != CNG_SIGNATURE {
        return Ok(INVALID_PARAMETER);
    }
    let operation = header.operation.get();
    if !matches!(
        operation,
        CNG_REGISTER_NOTIFICATION | CNG_UNREGISTER_NOTIFICATION
    ) {
        return Ok(NOT_SUPPORTED);
    }
    if size != size_of::<CngNotification>() as u32 {
        return Ok(INVALID_PARAMETER);
    }
    let mut request = CngNotification::new_zeroed();
    call.cpu.read(input, request.as_mut_bytes())?;
    let event = match scheduler.event_modify_id(request.event.get()) {
        Ok(event) => event,
        Err(status) => return Ok(status),
    };
    // 当前 guest 的 CNG 配置为只读，注册期间配置未变化时事件保持原状态。
    if operation == CNG_REGISTER_NOTIFICATION {
        notifications.insert(event);
    } else {
        notifications.remove(&event);
    }
    call.cpu.write(iosb, IoStatusBlock::new(0, 0).as_bytes())?;
    Ok(0)
}
