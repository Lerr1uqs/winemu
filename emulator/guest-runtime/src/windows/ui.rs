//! 虚拟机自己的显示设备和输入区域布局。

use std::collections::BTreeSet;

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32},
};

/// 虚拟机预装的 en-US 输入区域标识。
pub const KEYBOARD_LAYOUT: u64 = 0x0409_0409;
const ADAPTER: &str = r"\\.\DISPLAY1";

/// 当前 guest 唯一桌面的借用句柄。
pub const THREAD_DESKTOP: u64 = 0x6000_0000;
// GENERIC_READ、MAXIMUM_ALLOWED、READ_CONTROL、DESKTOP_ENUMERATE 和 DESKTOP_READOBJECTS。
const DESKTOP_READ_ACCESS: u32 = 0x8202_0041;

/// 维护独立虚拟桌面及 `OpenInputDesktop` 打开的句柄生命周期。
pub struct DesktopSession {
    opened: BTreeSet<u64>,
    next: u64,
}

impl Default for DesktopSession {
    /// 建立 guest 隔离桌面的句柄空间。
    fn default() -> Self {
        Self {
            opened: BTreeSet::new(),
            next: THREAD_DESKTOP + 1,
        }
    }
}

impl DesktopSession {
    /// 打开虚拟输入桌面的只读视图，返回一个由调用者管理的句柄。
    ///
    /// # Errors
    /// 拒绝读写范围之外的权限和未实现的继承选项。
    pub fn open(&mut self, flags: u32, inherit: bool, access: u32) -> Result<u64, u32> {
        if flags != 0 || inherit {
            return Err(87);
        }
        if access & !DESKTOP_READ_ACCESS != 0 {
            return Err(5);
        }
        let handle = self.next;
        self.next += 1;
        self.opened.insert(handle);
        Ok(handle)
    }

    /// 关闭应用打开的桌面句柄，线程借用的句柄保持有效。
    pub fn close(&mut self, handle: u64) -> bool {
        self.opened.remove(&handle)
    }

    /// 查询按 `UOI_NAME` 或 `UOI_TYPE` 返回的桌面元数据。
    ///
    /// # Errors
    /// 无效句柄和查询类型返回对应的 Win32 错误码。
    pub fn information(&self, handle: u64, kind: u32) -> Result<&'static str, u32> {
        if handle != THREAD_DESKTOP && !self.opened.contains(&handle) {
            return Err(6);
        }
        match kind {
            2 => Ok("WinEmu Desktop"),
            3 => Ok("Desktop"),
            _ => Err(87),
        }
    }
}

/// `EnumDisplayDevicesW` 的 x64 数据布局。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
pub struct DisplayDevice {
    size: U32,
    name: [U16; 32],
    description: [U16; 128],
    state_flags: U32,
    id: [U16; 128],
    key: [U16; 128],
}

impl DisplayDevice {
    /// 按适配器和序号枚举虚拟显示清单。该清单没有挂接到渲染桌面。
    #[must_use]
    pub fn enumerate(adapter: Option<&str>, index: u32, device_interface: bool) -> Option<Self> {
        let (name, description, id) = match adapter {
            None if index == 0 => (ADAPTER, "WinEmu Virtual Display Adapter", r"WINEMU\DISPLAY"),
            Some(name) if index == 0 && name.eq_ignore_ascii_case(ADAPTER) => (
                r"\\.\DISPLAY1\Monitor0",
                "WinEmu Virtual Monitor",
                if device_interface {
                    r"\\?\WINEMU#VIRTUAL_MONITOR#0#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}"
                } else {
                    r"WINEMU\VIRTUAL_MONITOR\0"
                },
            ),
            _ => return None,
        };
        Some(Self {
            size: 840.into(),
            name: field(name),
            description: field(description),
            state_flags: U32::ZERO,
            id: field(id),
            key: [U16::ZERO; 128],
        })
    }
}

/// 把模型固定字符串写到 Win32 字符数组，末尾保留 NUL。
fn field<const N: usize>(text: &str) -> [U16; N] {
    let mut output = [U16::ZERO; N];
    for (slot, unit) in output[..N - 1].iter_mut().zip(text.encode_utf16()) {
        *slot = unit.into();
    }
    output
}
