//! NT 同步文件服务共用 guest 文件节点、句柄和读取游标。

use winemu_backend_unicorn::Prot;
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

use super::{
    ACCESS_VIOLATION, Call, Devices, INFO_LENGTH_MISMATCH, INVALID_HANDLE, INVALID_INFO_CLASS,
    INVALID_PARAMETER, IoStatusBlock, OBJECT_NAME_NOT_FOUND, OBJECT_PATH_NOT_FOUND, dword,
};
use crate::{
    Error,
    files::Files,
    processes::{Processes, STDERR, STDOUT},
};

const IO_STATUS_SIZE: u64 = size_of::<IoStatusBlock>() as u64;
const FILE_OPEN: u32 = 1;
const GENERIC_WRITE: u32 = 1 << 30;
const GENERIC_ALL: u32 = 1 << 28;
const DELETE: u32 = 1 << 16;
const FILE_WRITE_DATA: u32 = 1 << 1;
const FILE_APPEND_DATA: u32 = 1 << 2;
const FILE_WRITE_EA: u32 = 1 << 4;
const FILE_WRITE_ATTRIBUTES: u32 = 1 << 8;
const WRITE_ACCESS: u32 = GENERIC_WRITE
    | GENERIC_ALL
    | DELETE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES;
const ACCESS_DENIED: u32 = 0xc000_0022;
const END_OF_FILE: u32 = 0xc000_0011;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_FS_DEVICE_INFORMATION: u32 = 4;
const FILE_DEVICE_DISK: u32 = 7;
const FILE_DEVICE_NAMED_PIPE: u32 = 17;
const FILE_DEVICE_CONSOLE: u32 = 0x50;
const USE_FILE_POINTER: u64 = u64::MAX - 1;

/// NT 文件属性查询共用的四个时间字段。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct FileTimes {
    creation: U64,
    last_access: U64,
    last_write: U64,
    change: U64,
}

/// NtQueryAttributesFile 返回的 x64 FILE_BASIC_INFORMATION。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct FileBasicInformation {
    times: FileTimes,
    attributes: U32,
    reserved: U32,
}

/// NtQueryFullAttributesFile 返回的 x64 FILE_NETWORK_OPEN_INFORMATION。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct FileNetworkOpenInformation {
    times: FileTimes,
    allocation_size: U64,
    end_of_file: U64,
    attributes: U32,
    reserved: U32,
}

/// 文件大小、链接数及对象类型的 x64 FILE_STANDARD_INFORMATION。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct FileStandardInformation {
    allocation_size: U64,
    end_of_file: U64,
    number_of_links: U32,
    delete_pending: u8,
    directory: u8,
    reserved: [u8; 2],
}

/// NtQueryVolumeInformationFile 的 FILE_FS_DEVICE_INFORMATION。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct FileFsDeviceInformation {
    device_type: U32,
    characteristics: U32,
}

/// 接受打开已有文件的请求，并发布实际 guest 句柄及 I/O 状态。
pub(super) fn open(
    call: &mut Call<'_>,
    files: &mut Files,
    devices: &mut Devices,
    create: bool,
) -> Result<u32, Error> {
    let output = call.argument(0)?;
    let access = dword(call.argument(1)?);
    let iosb = call.argument(3)?;
    if !call.cpu.allows_access(output, 8, Prot::WRITE)?
        || !call.cpu.allows_access(iosb, IO_STATUS_SIZE, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    if create && dword(call.argument(7)?) != FILE_OPEN {
        return Ok(ACCESS_DENIED);
    }
    let (root, path) = match call.object_name(call.argument(2)?)? {
        Ok(name) => name,
        Err(status) => return Ok(status),
    };
    if root == 0
        && let Some(handle) = devices.open(&path)
    {
        call.cpu.write(output, &handle.to_le_bytes())?;
        return io_status(call, iosb, 0, u64::from(FILE_OPEN));
    }
    if access & WRITE_ACCESS != 0 {
        return Ok(ACCESS_DENIED);
    }
    let Some(path) = windows_dos_path(root, &path) else {
        return Ok(OBJECT_PATH_NOT_FOUND);
    };
    let Some(handle) = files.open(path) else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    call.cpu.write(output, &handle.to_le_bytes())?;
    io_status(call, iosb, 0, u64::from(FILE_OPEN))
}

/// 在打开句柄前查询虚拟文件的基本属性，或加上实际文件长度。
pub(super) fn attributes(call: &mut Call<'_>, files: &Files, full: bool) -> Result<u32, Error> {
    let path = match dos_path(call, call.argument(0)?)? {
        Ok(path) => path,
        Err(status) => return Ok(status),
    };
    let address = call.argument(1)?;
    let length = if full {
        size_of::<FileNetworkOpenInformation>()
    } else {
        size_of::<FileBasicInformation>()
    };
    if !call
        .cpu
        .allows_access(address, length as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    let Some(attributes) = files.attributes(&path) else {
        return Ok(OBJECT_NAME_NOT_FOUND);
    };
    let [creation, last_access, last_write] = attributes.timestamps();
    // 只读快照默认把最后一次内容写入时间作为更改时间。
    let times = FileTimes {
        creation,
        last_access,
        last_write,
        change: last_write,
    };
    let flags = attributes.flags().into();
    if full {
        let size = attributes.size();
        let data = FileNetworkOpenInformation {
            times,
            allocation_size: winemu_pe::page_align(size).into(),
            end_of_file: size.into(),
            attributes: flags,
            reserved: U32::ZERO,
        };
        call.cpu.write(address, data.as_bytes())?;
    } else {
        let data = FileBasicInformation {
            times,
            attributes: flags,
            reserved: U32::ZERO,
        };
        call.cpu.write(address, data.as_bytes())?;
    }
    Ok(0)
}

/// 将 NT 对象名中的 DOS 驱动器路径交给 guest 虚拟文件系统。
fn dos_path(call: &Call<'_>, attributes: u64) -> Result<Result<String, u32>, Error> {
    let (root, path) = match call.object_name(attributes)? {
        Ok(name) => name,
        Err(status) => return Ok(Err(status)),
    };
    Ok(windows_dos_path(root, &path)
        .map(str::to_owned)
        .ok_or(OBJECT_PATH_NOT_FOUND))
}

/// 剥离 NT 的 DOS 设备前缀，保持普通文件与设备对象分离。
fn windows_dos_path(root: u64, path: &str) -> Option<&str> {
    path.strip_prefix(r"\??\")
        .or_else(|| path.strip_prefix(r"\DosDevices\"))
        .filter(|path| root == 0 && path.as_bytes().get(1) == Some(&b':'))
}
/// 将同步读取结果写到 guest 缓冲区与 IO_STATUS_BLOCK。
pub(super) fn read(call: &mut Call<'_>, files: &mut Files) -> Result<u32, Error> {
    let handle = call.argument(0)?;
    if call.argument(1)? != 0 || call.argument(2)? != 0 || call.argument(8)? != 0 {
        return Ok(INVALID_PARAMETER);
    }
    let iosb = call.argument(4)?;
    let buffer = call.argument(5)?;
    let size = dword(call.argument(6)?);
    if !call.cpu.allows_access(iosb, IO_STATUS_SIZE, Prot::WRITE)?
        || (size != 0
            && !call
                .cpu
                .allows_access(buffer, u64::from(size), Prot::WRITE)?)
    {
        return Ok(ACCESS_VIOLATION);
    }
    let offset = call.argument(7)?;
    let position = if offset == 0 {
        None
    } else {
        if !call.cpu.allows_access(offset, 8, Prot::READ)? {
            return Ok(ACCESS_VIOLATION);
        }
        let mut raw = [0; 8];
        call.cpu.read(offset, &mut raw)?;
        match u64::from_le_bytes(raw) {
            USE_FILE_POINTER => None,
            value if i64::try_from(value).is_ok() => Some(value),
            _ => return Ok(INVALID_PARAMETER),
        }
    };
    let Some(data) = files.read_at(handle, size, position) else {
        return Ok(INVALID_HANDLE);
    };
    if data.is_empty() && size != 0 {
        return io_status(call, iosb, END_OF_FILE, 0);
    }
    if !data.is_empty() {
        call.cpu.write(buffer, data)?;
    }
    io_status(call, iosb, 0, data.len() as u64)
}

/// 查询只读 guest 文件的 FILE_STANDARD_INFORMATION。
pub(super) fn query(call: &mut Call<'_>, files: &Files) -> Result<u32, Error> {
    if dword(call.argument(4)?) != FILE_STANDARD_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let Some(size) = files.size(call.argument(0)?) else {
        return Ok(INVALID_HANDLE);
    };
    let length = dword(call.argument(3)?);
    let iosb = call.argument(1)?;
    let output = call.argument(2)?;
    let data = FileStandardInformation {
        allocation_size: winemu_pe::page_align(size).into(),
        end_of_file: size.into(),
        number_of_links: 1.into(),
        delete_pending: 0,
        directory: 0,
        reserved: [0; 2],
    };
    let bytes = data.as_bytes();
    if (length as usize) < bytes.len() {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    if !call.cpu.allows_access(iosb, IO_STATUS_SIZE, Prot::WRITE)?
        || !call
            .cpu
            .allows_access(output, bytes.len() as u64, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(output, bytes)?;
    io_status(call, iosb, 0, bytes.len() as u64)
}

/// 返回文件、管道和标准输出句柄所对应的设备类型。
pub(super) fn query_volume(
    call: &mut Call<'_>,
    files: &Files,
    processes: &Processes,
) -> Result<u32, Error> {
    if dword(call.argument(4)?) != FILE_FS_DEVICE_INFORMATION {
        return Ok(INVALID_INFO_CLASS);
    }
    let handle = call.argument(0)?;
    let kind = if files.size(handle).is_some() {
        FILE_DEVICE_DISK
    } else if matches!(handle, STDOUT | STDERR) {
        FILE_DEVICE_CONSOLE
    } else if processes.is_pipe(handle) {
        FILE_DEVICE_NAMED_PIPE
    } else {
        return Ok(INVALID_HANDLE);
    };
    let data = FileFsDeviceInformation {
        device_type: kind.into(),
        characteristics: U32::ZERO,
    };
    let length = size_of::<FileFsDeviceInformation>() as u64;
    if u64::from(dword(call.argument(3)?)) < length {
        return Ok(INFO_LENGTH_MISMATCH);
    }
    let iosb = call.argument(1)?;
    let output = call.argument(2)?;
    if !call.cpu.allows_access(iosb, IO_STATUS_SIZE, Prot::WRITE)?
        || !call.cpu.allows_access(output, length, Prot::WRITE)?
    {
        return Ok(ACCESS_VIOLATION);
    }
    call.cpu.write(output, data.as_bytes())?;
    io_status(call, iosb, 0, length)
}

/// 填写 x64 IO_STATUS_BLOCK 的状态和信息字段。
fn io_status(call: &mut Call<'_>, address: u64, status: u32, info: u64) -> Result<u32, Error> {
    let record = IoStatusBlock::new(status, info);
    call.cpu.write(address, record.as_bytes())?;
    Ok(status)
}
