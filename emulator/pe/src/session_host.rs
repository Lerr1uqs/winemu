//! 为单 DLL 会话生成可由正常加载器识别的最小 x64 主映像。

use object::{LittleEndian as LE, pe, pod::from_bytes_mut};

use crate::Error;

const PAGE: u32 = 0x1000;
const FILE_ALIGNMENT: u32 = 0x200;
// 入口仅返回 0，DLL 装载和调用由 WinEmu 的公共执行入口负责。
const ENTRY: [u8; 3] = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret

/// 序列化一个只有 DOS 头、PE32+ 头和代码节的主映像。
pub fn session_host_image() -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; (FILE_ALIGNMENT * 2) as usize];
    let invalid_layout = |_| Error::Invalid("内置会话主映像头超出文件范围");
    let (dos, rest) = from_bytes_mut::<pe::ImageDosHeader>(&mut bytes).map_err(invalid_layout)?;
    dos.e_magic.set(LE, pe::IMAGE_DOS_SIGNATURE);
    dos.e_lfanew.set(LE, size_of::<pe::ImageDosHeader>() as u32);

    let (nt, rest) = from_bytes_mut::<pe::ImageNtHeaders64>(rest).map_err(invalid_layout)?;
    nt.signature.set(LE, pe::IMAGE_NT_SIGNATURE);
    nt.file_header.machine.set(LE, pe::IMAGE_FILE_MACHINE_AMD64);
    nt.file_header.number_of_sections.set(LE, 1);
    nt.file_header
        .size_of_optional_header
        .set(LE, size_of::<pe::ImageOptionalHeader64>() as u16);
    nt.file_header.characteristics.set(
        LE,
        pe::IMAGE_FILE_EXECUTABLE_IMAGE | pe::IMAGE_FILE_LARGE_ADDRESS_AWARE,
    );
    let optional = &mut nt.optional_header;
    optional.magic.set(LE, pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    optional.image_base.set(LE, 0x1_4000_0000);
    optional.size_of_code.set(LE, FILE_ALIGNMENT);
    optional.address_of_entry_point.set(LE, PAGE);
    optional.base_of_code.set(LE, PAGE);
    optional.section_alignment.set(LE, PAGE);
    optional.file_alignment.set(LE, FILE_ALIGNMENT);
    optional.major_operating_system_version.set(LE, 6);
    optional.major_subsystem_version.set(LE, 6);
    optional.size_of_image.set(LE, PAGE * 2);
    optional.size_of_headers.set(LE, FILE_ALIGNMENT);
    optional.subsystem.set(LE, pe::IMAGE_SUBSYSTEM_WINDOWS_CUI);
    optional
        .dll_characteristics
        .set(LE, pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT);
    optional.size_of_stack_reserve.set(LE, 0x10_0000);
    optional.size_of_stack_commit.set(LE, u64::from(PAGE));
    optional.size_of_heap_reserve.set(LE, 0x10_0000);
    optional.size_of_heap_commit.set(LE, u64::from(PAGE));

    let (section, _) = from_bytes_mut::<pe::ImageSectionHeader>(rest).map_err(invalid_layout)?;
    section.name = *b".text\0\0\0";
    section.virtual_address.set(LE, PAGE);
    section.virtual_size.set(LE, ENTRY.len() as u32);
    section.pointer_to_raw_data.set(LE, FILE_ALIGNMENT);
    section.size_of_raw_data.set(LE, FILE_ALIGNMENT);
    section.characteristics.set(
        LE,
        pe::IMAGE_SCN_CNT_CODE | pe::IMAGE_SCN_MEM_READ | pe::IMAGE_SCN_MEM_EXECUTE,
    );
    // 节目录给出的文件位置和实际写入使用同一个对齐值。
    bytes[FILE_ALIGNMENT as usize..][..ENTRY.len()].copy_from_slice(&ENTRY);
    Ok(bytes)
}
