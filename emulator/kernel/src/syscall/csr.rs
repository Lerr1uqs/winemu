//! 单进程 guest 的 CSR 会话、共享视图和客户端连接协议。

use std::collections::BTreeMap;

use winemu_backend_unicorn::{Machine, Prot};
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use super::{
    ACCESS_VIOLATION, Call, INVALID_HANDLE, INVALID_PARAMETER, OBJECT_NAME_NOT_FOUND, dword,
};
use crate::{
    Error, PROCESS_ID,
    memory::Memory,
    sections::{Sections, View},
};

pub(super) const SHARED_SECTION: &str = r"\Windows\SharedSection";
const API_PORT: &str = r"\Windows\ApiPort";
const SHARED_SIZE: u64 = 0x1_0000;
const MAX_MESSAGE: u32 = 952;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const CSR_PROCESS_ID: u64 = 0x04c0;
const LPC_REPLY: u16 = 2;
const ALPC_SYNC_REQUEST: u32 = 0x0002_0000;

/// CSR 使用的 x64 连接区视图，客户端还可从返回值取得服务端地址。
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct PortView {
    length: U32,
    pad1: U32,
    section: U64,
    offset: U32,
    pad2: U32,
    size: U64,
    base: U64,
    remote: U64,
}

/// x64 LPC 的服务端视图描述。
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct RemotePortView {
    length: U32,
    pad: U32,
    size: U64,
    base: U64,
}

/// 与 Windows CSR 连接参数一致的 x64 握手记录。
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct ConnectionInfo {
    shared_section: U64,
    static_server_data: U64,
    server_process_id: U64,
    reserved: U64,
    server_id: U32,
    server_status: U32,
    base_connection: U64,
}

/// x64 PORT_MESSAGE，后接 CSR API 的请求记录。
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct PortMessage {
    data_length: U16,
    total_length: U16,
    kind: U16,
    data_info_offset: U16,
    process: U64,
    thread: U64,
    message_id: U32,
    pad: U32,
    client_view: U64,
}

/// CsrSrvClientConnect 的 API 头与客户端连接缓冲区描述。
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct ClientConnect {
    message: PortMessage,
    capture: U64,
    api: U32,
    status: U32,
    reserved: U64,
    server: U32,
    pad1: U32,
    buffer: U64,
    length: U32,
    pad2: U32,
}

/// CSR 静态服务数据内的 x64 字符串描述。
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct UnicodeString {
    length: U16,
    capacity: U16,
    pad: U32,
    buffer: U64,
}

/// BaseSrv 静态数据按实际顺序公开 Windows、System32 和对象目录。
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct BaseServerData {
    windows: UnicodeString,
    system: UnicodeString,
    objects: UnicodeString,
}

/// USER 的公共表头及客户端处理的窗口消息范围。空表表示消息交给服务端。
#[derive(FromZeros, IntoBytes, Immutable)]
#[repr(C)]
struct MessageFilter {
    upper_bound: U32,
    pad: U32,
    mask: U64,
}

/// 与 `user32` 连接时写回的 x64 用户会话布局。
#[derive(FromZeros, IntoBytes, Immutable)]
#[repr(C)]
struct UserConnection {
    variation: U32,
    pad1: U32,
    server_info: U64,
    handle_entries: U64,
    handle_entry_size: U32,
    pad2: U32,
    display_info: U64,
    shared_delta: U64,
    controls: [MessageFilter; 31],
    default_messages: MessageFilter,
    special_messages: MessageFilter,
    trailing: U64,
}

/// CSR 共享段内的服务目录、基础数据与空桌面共享表。
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct SharedTables {
    servers: [U64; 4],
    base: BaseServerData,
    // 暂无应用窗口对象，预留的零条目由 Win32k 会话模型发布。
    server_info: [U64; 64],
    handle_entries: [U64; 4],
    display_info: [U64; 32],
}

struct Port {
    base: u64,
    length: u64,
}

/// 一个 guest 会话持有的系统共享段和 CSR 客户端端口。
#[derive(Default)]
pub struct CsrSession {
    shared: Option<u64>,
    ports: BTreeMap<u64, Port>,
    next_port: u64,
    next_message: u32,
}

impl CsrSession {
    /// 先发布只读 CSR 系统共享段，再允许客户端打开会话端口。
    pub fn start(
        &mut self,
        cpu: &mut Machine,
        memory: &mut Memory,
        sections: &mut Sections,
        windows: &str,
    ) -> Result<(), Error> {
        if self.shared.is_some() {
            return Ok(());
        }
        let section = sections
            .create(Some(SHARED_SECTION.to_owned()), SHARED_SIZE, false)
            .map_err(|_| Error::MemoryRequest)?;
        let (base, _) = sections
            .map(
                cpu,
                memory,
                View {
                    handle: section,
                    writable: false,
                    offset: 0,
                    length: 0,
                    top_down: false,
                },
            )?
            .map_err(|_| Error::MemoryRequest)?;
        // 服务端固定视图始终引用共享段，客户端各自打开独立的公开句柄。
        sections.close(section);
        let mut text = base + size_of::<SharedTables>() as u64;
        let static_server_data = base + core::mem::offset_of!(SharedTables, base) as u64;
        let data = SharedTables {
            servers: [U64::ZERO, static_server_data.into(), U64::ZERO, U64::ZERO],
            base: BaseServerData {
                windows: publish_string(cpu, &mut text, windows)?,
                system: publish_string(cpu, &mut text, &format!(r"{windows}\System32"))?,
                objects: publish_string(cpu, &mut text, r"\BaseNamedObjects")?,
            },
            server_info: [U64::ZERO; 64],
            handle_entries: [U64::ZERO; 4],
            display_info: [U64::ZERO; 32],
        };
        cpu.write(base, data.as_bytes())?;
        self.shared = Some(base);
        Ok(())
    }

    /// 关闭公开端口及其捕获缓冲区视图。
    pub(super) fn close(
        &mut self,
        handle: u64,
        cpu: &mut Machine,
        memory: &mut Memory,
        sections: &mut Sections,
    ) -> Result<bool, Error> {
        let Some(port) = self.ports.remove(&handle) else {
            return Ok(false);
        };
        sections.unmap(cpu, memory, port.base)?;
        Ok(true)
    }
}

/// 写入会话共享段内的 UTF-16 文本，并返回指向其实际地址的字符串头。
fn publish_string(
    cpu: &mut Machine,
    cursor: &mut u64,
    value: &str,
) -> Result<UnicodeString, Error> {
    let bytes: Vec<_> = value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let capacity = u16::try_from(bytes.len()).map_err(|_| Error::MemoryRequest)?;
    let buffer = *cursor;
    cpu.write(buffer, &bytes)?;
    *cursor += u64::from(capacity);
    Ok(UnicodeString {
        length: (capacity - 2).into(),
        capacity: capacity.into(),
        pad: U32::ZERO,
        buffer: buffer.into(),
    })
}

/// 把客户端 section 作为 CSR 捕获区映射到当前单进程会话。
pub(super) fn connect(
    call: &mut Call<'_>,
    memory: &mut Memory,
    sections: &mut Sections,
    csr: &mut CsrSession,
) -> Result<u32, Error> {
    let path = match call.unicode_string(call.argument(1)?)? {
        Ok(path) => path,
        Err(status) => return Ok(status),
    };
    let Some(shared) = csr.shared.filter(|_| path.eq_ignore_ascii_case(API_PORT)) else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    let handle = call.argument(0)?;
    let client = call.argument(3)?;
    let server = call.argument(4)?;
    let maximum = call.argument(5)?;
    let info = call.argument(6)?;
    let length = call.argument(7)?;
    for (address, size) in [
        (handle, 8),
        (client, size_of::<PortView>() as u64),
        (server, size_of::<RemotePortView>() as u64),
        (maximum, 4),
        (info, size_of::<ConnectionInfo>() as u64),
        (length, 4),
    ] {
        if !call
            .cpu
            .allows_access(address, size, Prot::READ | Prot::WRITE)?
        {
            return Ok(ACCESS_VIOLATION);
        }
    }
    let mut view = PortView::new_zeroed();
    let mut remote = RemotePortView::new_zeroed();
    let mut response = ConnectionInfo::new_zeroed();
    let mut size = U32::ZERO;
    call.cpu.read(client, view.as_mut_bytes())?;
    call.cpu.read(server, remote.as_mut_bytes())?;
    call.cpu.read(length, size.as_mut_bytes())?;
    if size.get() != size_of::<ConnectionInfo>() as u32
        || view.length.get() != size_of::<PortView>() as u32
        || remote.length.get() != size_of::<RemotePortView>() as u32
        || view.size.get() == 0
    {
        return Ok(INVALID_PARAMETER);
    }
    call.cpu.read(info, response.as_mut_bytes())?;
    let (base, length_bytes) = match sections.map(
        call.cpu,
        memory,
        View {
            handle: view.section.get(),
            writable: true,
            offset: u64::from(view.offset.get()),
            length: view.size.get(),
            top_down: false,
        },
    )? {
        Ok(result) => result,
        Err(error) => return Ok(super::section::status(error)),
    };
    let port = 0x7300_0000 + csr.next_port;
    csr.next_port += 1;
    csr.ports.insert(
        port,
        Port {
            base,
            length: length_bytes,
        },
    );

    // 两端同属一个 guest 地址空间，捕获区指针无需跨进程重定位。
    view.base = base.into();
    view.remote = base.into();
    view.size = length_bytes.into();
    remote.base = U64::ZERO;
    remote.size = U64::ZERO;
    response.shared_section = shared.into();
    response.static_server_data = shared.into();
    response.server_process_id = CSR_PROCESS_ID.into();
    if response.server_id.get() == 1 {
        response.server_status = U32::ZERO;
    }
    call.cpu.write(client, view.as_bytes())?;
    call.cpu.write(server, remote.as_bytes())?;
    call.cpu.write(info, response.as_bytes())?;
    call.cpu.write(maximum, &MAX_MESSAGE.to_le_bytes())?;
    call.cpu.write(handle, &port.to_le_bytes())?;
    Ok(0)
}

/// 接收 CSR 的同步 ALPC 用户服务连接请求，并返回同一会话的共享信息。
pub(super) fn request(
    call: &mut Call<'_>,
    csr: &mut CsrSession,
    thread: u32,
) -> Result<u32, Error> {
    let Some(port) = csr.ports.get(&call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    if dword(call.argument(1)?) != ALPC_SYNC_REQUEST
        || call.argument(3)? != 0
        || call.argument(6)? != 0
        || call.argument(7)? != 0
    {
        return Ok(NOT_SUPPORTED);
    }
    let send = call.argument(2)?;
    let receive = call.argument(4)?;
    let capacity = call.argument(5)?;
    let mut request = ClientConnect::new_zeroed();
    let mut available = U64::ZERO;
    let total = size_of::<ClientConnect>() as u64;
    if !call.cpu.allows_access(send, total, Prot::READ)?
        || !call
            .cpu
            .allows_access(capacity, 8, Prot::READ | Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.read(capacity, available.as_mut_bytes())?;
    if available.get() < total {
        call.cpu.write(capacity, &total.to_le_bytes())?;
        return Ok(BUFFER_TOO_SMALL);
    }
    if !call.cpu.allows_access(receive, total, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.read(send, request.as_mut_bytes())?;
    if u64::from(request.message.total_length.get()) != total
        || usize::from(request.message.data_length.get())
            != size_of::<ClientConnect>() - size_of::<PortMessage>()
    {
        return Ok(INVALID_PARAMETER);
    }
    let buffer = request.buffer.get();
    let length = u64::from(request.length.get());
    let fits = buffer
        .checked_sub(port.base)
        .is_some_and(|offset| offset <= port.length && length <= port.length - offset);
    if !fits || !call.cpu.allows_access(buffer, length, Prot::WRITE)? {
        return Ok(ACCESS_VIOLATION);
    }
    request.status = if request.api.get() == 0
        && request.server.get() == 3
        && length == size_of::<UserConnection>() as u64
    {
        let shared = csr.shared.expect("已连接的 CSR 端口拥有共享表");
        let mut output = UserConnection::new_zeroed();
        output.server_info =
            (shared + core::mem::offset_of!(SharedTables, server_info) as u64).into();
        output.handle_entries =
            (shared + core::mem::offset_of!(SharedTables, handle_entries) as u64).into();
        output.handle_entry_size = 32.into();
        output.display_info =
            (shared + core::mem::offset_of!(SharedTables, display_info) as u64).into();
        call.cpu.write(buffer, output.as_bytes())?;
        U32::ZERO
    } else {
        NOT_SUPPORTED.into()
    };
    csr.next_message = csr.next_message.wrapping_add(1);
    request.message.kind = LPC_REPLY.into();
    request.message.process = u64::from(PROCESS_ID).into();
    request.message.thread = u64::from(thread).into();
    request.message.message_id = csr.next_message.into();
    call.cpu.write(receive, request.as_bytes())?;
    call.cpu.write(capacity, &total.to_le_bytes())?;
    Ok(0)
}
