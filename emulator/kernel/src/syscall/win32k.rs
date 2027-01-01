//! 从实际 win32u 导出的桌面与 GDI 系统服务。

use std::collections::BTreeMap;

use winemu_backend_unicorn::Prot;
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use super::{CURRENT_PROCESS, Call, Environment, dword};
use crate::{
    Error, PROCESS_ID, Process,
    memory::Memory,
    sections::{Sections, View},
};

/// 主线程借用的虚拟桌面句柄，Win32 与 win32u 共用同一身份。
pub const THREAD_DESKTOP: u64 = 0x6000_0000;
const GDI_ENTRIES: u64 = 65536;

/// 非打包桌面进程的 UI 上下文和标志。
#[derive(Default, Immutable, IntoBytes)]
#[repr(C)]
struct ProcessUiContext {
    context: U32,
    flags: U32,
}

/// D3DKMT_ISFEATUREENABLED 的输入和协商结果。
#[derive(FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct DxgFeature {
    adapter: U32,
    feature: U32,
    version: U16,
    flags: U16,
}

/// D3DKMT_ENUMADAPTERS2 的 x64 输入与输出。
#[derive(FromBytes, Immutable, IntoBytes)]
#[repr(C)]
struct DxgAdapters {
    count: U32,
    padding: U32,
    adapters: U64,
}

/// x64 库存对象共享条目。内核对象指针与用户映射按对象能力分别发布。
#[derive(Clone, Copy, Default, Immutable, IntoBytes)]
#[repr(C)]
struct GdiHandleEntry {
    object: U64,
    owner: U16,
    references: U16,
    upper: U16,
    kind: u8,
    flags: u8,
    user_data: U64,
}

/// GDI 句柄条目之后，客户端用库存编号索引共享句柄。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct GdiStockTable {
    reserved_before_stock: [u8; 0xb0],
    stock: [U64; 22],
    alternate_fonts: [U64; 22],
}

/// 库存编号的公开句柄类型。编号 9 保留，画笔和画刷使用同类内核条目。
const STOCK_KINDS: [u8; 22] = [
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x30, 0x30, 0x30, 0, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x08,
    0x0a, 0x0a, 0x10, 0x30, 0x09, 0x05,
];

/// 会话内的 Win32k 进程状态。
#[derive(Default)]
pub struct Win32k {
    gdi_cookie: Option<u64>,
    registered_messages: BTreeMap<String, u16>,
}

#[derive(Clone, Copy)]
pub(super) enum Service {
    GdiInit,
    ThreadState,
    ThreadDesktop,
    RegisterMessage,
    ProcessUiContext,
    DxgFeature,
    DxgEnumAdapters,
    DisplayConfigSizes,
    DisplayConfigQuery,
    DisplayConfigDeviceInfo,
}

impl Service {
    pub(super) const ALL: &[Self] = &[
        Self::GdiInit,
        Self::ThreadState,
        Self::ThreadDesktop,
        Self::RegisterMessage,
        Self::ProcessUiContext,
        Self::DxgFeature,
        Self::DxgEnumAdapters,
        Self::DisplayConfigSizes,
        Self::DisplayConfigQuery,
        Self::DisplayConfigDeviceInfo,
    ];

    /// 通过实际系统库的导出绑定服务号。
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::GdiInit => "NtGdiInit2",
            Self::ThreadState => "NtUserGetThreadState",
            Self::ThreadDesktop => "NtUserGetThreadDesktop",
            Self::RegisterMessage => "NtUserRegisterWindowMessage",
            Self::ProcessUiContext => "NtUserGetProcessUIContextInformation",
            Self::DxgFeature => "NtDxgkIsFeatureEnabled",
            Self::DxgEnumAdapters => "NtGdiDdDDIEnumAdapters2",
            Self::DisplayConfigSizes => "NtUserGetDisplayConfigBufferSizes",
            Self::DisplayConfigQuery => "NtUserQueryDisplayConfig",
            Self::DisplayConfigDeviceInfo => "NtUserDisplayConfigGetDeviceInfo",
        }
    }

    /// GDI 初始化返回本进程的完整不透明值，后续调用继续使用同一份状态。
    pub(super) fn dispatch(self, call: &mut Call<'_>, env: Environment<'_>) -> Result<u64, Error> {
        match self {
            Self::GdiInit => init_gdi(call, env.win32k, env.memory, env.sections),
            Self::ThreadState => {
                if dword(call.argument(0)?) == 14 {
                    // USER 客户端用此请求建立 GUI 线程身份。Win32ThreadInfo 是不透明标识。
                    let identity = THREAD_DESKTOP | (u64::from(env.thread) << 32);
                    call.cpu
                        .write(Process::win32_thread_info(env.teb), &identity.to_le_bytes())?;
                    return Ok(1);
                }
                call.cpu
                    .write(Process::last_error(env.teb), &87_u32.to_le_bytes())?;
                Ok(0)
            }
            Self::ThreadDesktop => {
                if env.scheduler.has_thread(dword(call.argument(0)?)) {
                    return Ok(THREAD_DESKTOP);
                }
                call.cpu
                    .write(Process::last_error(env.teb), &87_u32.to_le_bytes())?;
                Ok(0)
            }
            Self::RegisterMessage => register_message(call, env.win32k, env.teb),
            Self::ProcessUiContext => {
                let output = call.argument(1)?;
                if call.argument(0)? != CURRENT_PROCESS {
                    call.cpu
                        .write(Process::last_error(env.teb), &6_u32.to_le_bytes())?;
                    return Ok(0);
                }
                if !call.cpu.allows_access(
                    output,
                    size_of::<ProcessUiContext>() as u64,
                    Prot::WRITE,
                )? {
                    call.cpu
                        .write(Process::last_error(env.teb), &998_u32.to_le_bytes())?;
                    return Ok(0);
                }
                call.cpu
                    .write(output, ProcessUiContext::default().as_bytes())?;
                Ok(1)
            }
            Self::DxgFeature => {
                let address = call.argument(0)?;
                if !call.cpu.allows_access(
                    address,
                    size_of::<DxgFeature>() as u64,
                    Prot::READ | Prot::WRITE,
                )? {
                    return Ok(u64::from(super::ACCESS_VIOLATION));
                }
                let mut feature = DxgFeature::new_zeroed();
                call.cpu.read(address, feature.as_mut_bytes())?;
                if feature.adapter.get() != 0 {
                    return Ok(u64::from(super::INVALID_HANDLE));
                }
                // 基础桌面会话没有登记 WDDM 驱动功能，协商版本和标志均为空。
                feature.version = U16::ZERO;
                feature.flags = U16::ZERO;
                call.cpu.write(address, feature.as_bytes())?;
                Ok(0)
            }
            Self::DisplayConfigSizes | Self::DisplayConfigQuery | Self::DisplayConfigDeviceInfo => {
                // 当前会话的显示清单没有 WDDM 驱动。User32 将 NTSTATUS 映射为 ERROR_NOT_SUPPORTED。
                Ok(0xc000_00bb)
            }
            Self::DxgEnumAdapters => {
                let address = call.argument(0)?;
                if !call.cpu.allows_access(
                    address,
                    size_of::<DxgAdapters>() as u64,
                    Prot::READ | Prot::WRITE,
                )? {
                    return Ok(u64::from(super::ACCESS_VIOLATION));
                }
                let mut request = DxgAdapters::new_zeroed();
                call.cpu.read(address, request.as_mut_bytes())?;
                // 会话中没有 WDDM 适配器。大小探测和有缓冲区的枚举都返回零条。
                request.count = U32::ZERO;
                call.cpu.write(address, request.as_bytes())?;
                Ok(0)
            }
        }
    }
}

/// 剪贴板格式与窗口消息共享窗口站的名称表，编号保留到会话结束。
fn register_message(call: &mut Call<'_>, state: &mut Win32k, teb: u64) -> Result<u64, Error> {
    let name = match call.unicode_string(call.argument(0)?)? {
        Ok(name) if (1..=255).contains(&name.encode_utf16().count()) && !name.contains('\0') => {
            name.to_uppercase()
        }
        _ => {
            call.cpu
                .write(Process::last_error(teb), &87_u32.to_le_bytes())?;
            return Ok(0);
        }
    };
    if let Some(&id) = state.registered_messages.get(&name) {
        return Ok(u64::from(id));
    }
    let Ok(id) = u16::try_from(0xc000 + state.registered_messages.len()) else {
        call.cpu
            .write(Process::last_error(teb), &8_u32.to_le_bytes())?;
        return Ok(0);
    };
    state.registered_messages.insert(name, id);
    Ok(u64::from(id))
}

/// 建立只读的 GDI 句柄表并发布当前进程的应用侧标识。
fn init_gdi(
    call: &mut Call<'_>,
    state: &mut Win32k,
    memory: &mut Memory,
    sections: &mut Sections,
) -> Result<u64, Error> {
    if let Some(cookie) = state.gdi_cookie {
        return Ok(cookie);
    }
    let metadata_offset = GDI_ENTRIES * size_of::<GdiHandleEntry>() as u64;
    let handle = match sections.create(None, metadata_offset + winemu_pe::PAGE_SIZE, false) {
        Ok(handle) => handle,
        Err(_) => return Ok(0),
    };
    let mapped = sections.map(
        call.cpu,
        memory,
        View {
            handle,
            writable: false,
            offset: 0,
            length: 0,
            top_down: false,
        },
    );
    sections.close(handle);
    let Ok((base, _)) = mapped? else {
        return Ok(0);
    };
    let mut table = GdiStockTable {
        reserved_before_stock: [0; 0xb0],
        stock: [U64::ZERO; 22],
        alternate_fonts: [U64::ZERO; 22],
    };
    // 0 是无效槽位。库存对象为会话所有，每个索引使用固定类型与代数。
    let mut entries = [GdiHandleEntry::default(); STOCK_KINDS.len() + 1];
    for (index, kind) in STOCK_KINDS.into_iter().enumerate() {
        if kind == 0 {
            continue;
        }
        let slot = index + 1;
        let upper = 0x0180 | u16::from(kind);
        table.stock[index] = ((u64::from(upper) << 16) | slot as u64).into();
        entries[slot] = GdiHandleEntry {
            upper: upper.into(),
            kind: kind & 0x1f,
            flags: u8::from(matches!(kind, 0x10 | 0x30 | 0x09)),
            ..GdiHandleEntry::default()
        };
    }
    call.cpu.write(base, entries.as_bytes())?;
    call.cpu.write(base + metadata_offset, table.as_bytes())?;
    call.cpu
        .write(Process::GDI_SHARED_HANDLES, &base.to_le_bytes())?;
    let cookie = 0x172a_0000_0000_0000 | u64::from(PROCESS_ID);
    state.gdi_cookie = Some(cookie);
    Ok(cookie)
}
