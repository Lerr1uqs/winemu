//! 解析并校验 Windows x64 PE 的装载信息。

mod session_host;

use std::{collections::BTreeMap, ffi::CStr, fmt};

use object::{
    LittleEndian as LE, Object, pe,
    read::pe::{ExportTarget, ImageOptionalHeader, Import as PeImport, PeFile64, ResourceNameOrId},
};
use thiserror::Error;

pub use session_host::session_host_image;

/// Windows x64 的 guest 页大小。
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
const PAGE_SHIFT: u32 = 12;
const PE_PAGE_SIZE: u32 = 1 << PAGE_SHIFT;
const MAX_IMAGE_SIZE: u32 = 512 * 1024 * 1024;

/// 读取 PE `CodeView` 记录中的 PDB 身份，用于选择和映像匹配的引导入口。
pub fn pdb_identity(bytes: &[u8]) -> Result<Option<([u8; 16], u32)>, Error> {
    Ok(PeFile64::parse(bytes)?
        .pdb_info()?
        .map(|info| (info.guid(), info.age())))
}

/// 从 PE32+ 的资源树取第一个 RT_VERSION，按资源表中的顺序选择语言。
pub fn version_resource(bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
    let file = PeFile64::parse(bytes)?;
    let sections = file.section_table();
    let Some(resources) = file
        .data_directories()
        .resource_directory(bytes, &sections)?
    else {
        return Ok(None);
    };
    let root = resources.root()?;
    let Some(version) = root
        .entries
        .iter()
        .find(|entry| matches!(entry.name_or_id(), ResourceNameOrId::Id(pe::RT_VERSION)))
    else {
        return Ok(None);
    };
    let names = version
        .data(resources)?
        .table()
        .ok_or(Error::Invalid("版本资源缺少名称目录"))?;
    for entry in names.entries {
        let languages = entry
            .data(resources)?
            .table()
            .ok_or(Error::Invalid("版本资源缺少语言目录"))?;
        if let Some(language) = languages.entries.first() {
            let data = language
                .data(resources)?
                .data()
                .ok_or(Error::Invalid("版本资源缺少数据"))?;
            return sections
                .pe_data_at(bytes, data.offset_to_data.get(LE))
                .and_then(|content| content.get(..data.size.get(LE) as usize))
                .map(Some)
                .ok_or(Error::Invalid("版本资源数据超出节范围"));
        }
    }
    Ok(None)
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("无法解析 PE32+：{0}")]
    Parse(#[from] object::Error),
    #[error("不支持的 PE 特性：{0}")]
    Unsupported(&'static str),
    #[error("无效的 PE 映像：{0}")]
    Invalid(&'static str),
    #[error("PE 名称不是有效的 UTF-8：{0}")]
    Name(#[from] std::str::Utf8Error),
}

/// DLL 导出的符号名区分大小写，序号对应 PE 导出表。
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Symbol {
    Name(String),
    Ordinal(u16),
}

impl fmt::Display for Symbol {
    /// 以 Windows 导入表习惯的形式显示符号。
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => out.write_str(name),
            Self::Ordinal(ordinal) => write!(out, "#{ordinal}"),
        }
    }
}

/// 解析后的 IAT 槽及其提供者。
#[derive(Clone, Debug)]
pub struct Import {
    pub library: String,
    pub symbol: Symbol,
    pub slot: u32,
}

/// 已校验的延迟导入描述符，函数序号对应连续的 IAT 槽。
#[derive(Clone, Debug)]
pub struct DelayImport {
    pub library: String,
    pub module_handle: u32,
    pub iat: u32,
    pub symbols: Vec<Symbol>,
}

/// 导出可以指向本映像，或者转发到另一个 DLL。
#[derive(Clone, Debug)]
pub enum Export {
    Address(u32),
    Forward { library: String, symbol: Symbol },
}

impl Export {
    /// 将 PE 导出表的目标转成 runtime 使用的类型。
    fn parse(target: ExportTarget<'_>) -> Result<Self, Error> {
        Ok(match target {
            ExportTarget::Address(rva) => Self::Address(rva),
            ExportTarget::ForwardByName(dll, name) => Self::Forward {
                library: std::str::from_utf8(dll)?.into(),
                symbol: Symbol::Name(std::str::from_utf8(name)?.into()),
            },
            ExportTarget::ForwardByOrdinal(dll, ordinal) => Self::Forward {
                library: std::str::from_utf8(dll)?.into(),
                symbol: Symbol::Ordinal(
                    u16::try_from(ordinal).map_err(|_| Error::Invalid("转发目标序号超出范围"))?,
                ),
            },
        })
    }
}

/// 每个节的文件内容、内存范围及最终页权限。
#[derive(Clone, Debug)]
pub struct Section {
    pub rva: u32,
    pub size: u32,
    pub bytes: Vec<u8>,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// PE 静态 TLS 模板及其初始化回调，所有偏移均已转换为 RVA。
#[derive(Clone, Debug)]
pub struct Tls {
    pub index: u32,
    pub template: Vec<u8>,
    pub zero_fill: u32,
    pub callbacks: Vec<u32>,
}

/// 经过装载边界校验的 PE 映像，RVA 均相对于映像基址。
#[derive(Clone, Debug)]
pub struct Image {
    pub preferred_base: u64,
    pub size: u32,
    pub headers: Vec<u8>,
    pub sections: Vec<Section>,
    pub entry: Option<u32>,
    pub is_dll: bool,
    pub imports: Vec<Import>,
    pub delay_imports: BTreeMap<u32, DelayImport>,
    pub tls: Option<Tls>,
    pub exports: BTreeMap<Symbol, Export>,
    pub functions: Vec<RuntimeFunction>,
    /// 有重定位目录时记录所有 DIR64 槽，空目录与目录缺失有不同含义。
    pub relocations: Option<Vec<u32>>,
}

/// PE 异常目录中的 Windows x64 运行时函数范围。
#[derive(Clone, Copy, Debug)]
pub struct RuntimeFunction {
    pub start: u32,
    pub end: u32,
    pub unwind: u32,
}

impl RuntimeFunction {
    /// 解析异常目录条目和链式 unwind 条目使用的相同格式。
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            start: u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?),
            end: u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?),
            unwind: u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?),
        })
    }
}

impl Image {
    /// 解析可执行映像并检查节、重定位和 IAT 所引用的地址。
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let file = PeFile64::parse(bytes)?;
        let nt = file.nt_headers();
        let flags = nt.file_header.characteristics.get(LE);
        if nt.file_header.machine.get(LE) != pe::IMAGE_FILE_MACHINE_AMD64
            || flags & pe::IMAGE_FILE_EXECUTABLE_IMAGE == 0
        {
            return Err(Error::Unsupported("仅支持 Windows x64 的可执行映像"));
        }
        if file
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .is_some()
        {
            return Err(Error::Unsupported("托管 PE"));
        }

        let optional = &nt.optional_header;
        let alignment = optional.section_alignment();
        if alignment < PE_PAGE_SIZE || !alignment.is_power_of_two() {
            return Err(Error::Unsupported("节对齐必须至少为 4 KiB 的二次幂"));
        }
        let size = optional.size_of_image();
        let header_size = optional.size_of_headers();
        if size == 0
            || size > MAX_IMAGE_SIZE
            || size % alignment != 0
            || header_size == 0
            || header_size > size
        {
            return Err(Error::Invalid("SizeOfImage 或 SizeOfHeaders"));
        }
        let headers = bytes
            .get(..header_size as usize)
            .ok_or(Error::Invalid("映像头超出文件"))?;

        let mut sections = Vec::new();
        for section in file.section_table().iter() {
            let rva = section.virtual_address.get(LE);
            let (offset, raw_size) = section.pe_file_range();
            let size = section.virtual_size.get(LE).max(raw_size);
            if size == 0 {
                continue;
            }
            if rva % alignment != 0 {
                return Err(Error::Invalid("节 RVA 未对齐"));
            }
            // 纯 BSS 没有文件数据，Unicorn 新映射的页提供零值。
            let data = if raw_size == 0 {
                &[][..]
            } else {
                let bytes = bytes
                    .get(offset as usize..)
                    .ok_or(Error::Invalid("节偏移超出文件"))?;
                bytes
                    .get(..raw_size as usize)
                    .ok_or(Error::Invalid("节数据超出文件"))?
            };
            let flags = section.characteristics.get(LE);
            sections.push(Section {
                rva,
                size,
                bytes: data.to_vec(),
                read: flags & pe::IMAGE_SCN_MEM_READ != 0,
                write: flags & pe::IMAGE_SCN_MEM_WRITE != 0,
                execute: flags & pe::IMAGE_SCN_MEM_EXECUTE != 0,
            });
        }
        sections.sort_unstable_by_key(|section| section.rva);
        let mut previous_end = u64::from(header_size);
        for section in &sections {
            let end = u64::from(section.rva) + u64::from(section.size);
            if u64::from(section.rva) < previous_end || end > u64::from(size) {
                return Err(Error::Invalid("节重叠或超出映像"));
            }
            previous_end = end;
        }

        let entry = match optional.address_of_entry_point() {
            0 => None,
            rva if sections
                .iter()
                .any(|s| s.execute && (s.rva..s.rva + s.size).contains(&rva)) =>
            {
                Some(rva)
            }
            _ => return Err(Error::Invalid("入口不在可执行节中")),
        };
        let mut image = Self {
            preferred_base: optional.image_base(),
            size,
            headers: headers.to_vec(),
            sections,
            entry,
            is_dll: flags & pe::IMAGE_FILE_DLL != 0,
            imports: Vec::new(),
            delay_imports: BTreeMap::new(),
            tls: None,
            exports: BTreeMap::new(),
            functions: Vec::new(),
            relocations: None,
        };
        image.read_tables(&file, bytes)?;
        image.read_delay_imports(&file, bytes)?;
        image.read_tls(&file, bytes)?;
        if let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            let rva = directory.virtual_address.get(LE);
            let length = directory.size.get(LE) as usize;
            if let Some(data) = image
                .file_bytes(rva)
                .ok()
                .and_then(|data| data.get(..length))
            {
                image.functions = data
                    .chunks_exact(12)
                    .filter_map(RuntimeFunction::from_bytes)
                    .filter(|entry| {
                        entry.start < entry.end && entry.end <= size && entry.unwind < size
                    })
                    .collect();
                image.functions.sort_unstable_by_key(|entry| entry.start);
            }
        }
        Ok(image)
    }

    /// 校验槽位位于同一个已装载区域，避免修改未映射的节间空洞。
    fn contains(&self, rva: u32, width: u32) -> bool {
        let end = u64::from(rva) + u64::from(width);
        end <= self.headers.len() as u64
            || self.sections.iter().any(|section| {
                rva >= section.rva && end <= u64::from(section.rva) + u64::from(section.size)
            })
    }

    /// 将 TLS 目录中的首选基址 VA 投影成映像内 RVA。
    fn tls_rva(&self, address: u64) -> Result<u32, Error> {
        address
            .checked_sub(self.preferred_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .filter(|rva| *rva <= self.size)
            .ok_or(Error::Invalid("TLS VA 超出映像"))
    }

    /// 查找指定 RVA 起始的文件初始化字节，数据范围止于所在节末尾。
    fn file_bytes(&self, rva: u32) -> Result<&[u8], Error> {
        if let Some(bytes) = self
            .headers
            .get(rva as usize..)
            .filter(|bytes| !bytes.is_empty())
        {
            return Ok(bytes);
        }
        self.sections
            .iter()
            .find_map(|section| {
                let offset = rva.checked_sub(section.rva)? as usize;
                section
                    .bytes
                    .get(offset..)
                    .filter(|bytes| !bytes.is_empty())
            })
            .ok_or(Error::Invalid("RVA 对应的数据未由文件初始化"))
    }

    /// 保存延迟导入元数据，普通链接时保留映像内原始的延迟 IAT。
    fn read_delay_imports(&mut self, file: &PeFile64<'_>, bytes: &[u8]) -> Result<(), Error> {
        let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) else {
            return Ok(());
        };
        let data = directory.data(bytes, &file.section_table())?;
        let descriptors = object::pod::slice_from_all_bytes::<pe::ImageDelayloadDescriptor>(data)
            .map_err(|()| Error::Invalid("延迟导入目录长度"))?;
        let mut rva = directory.virtual_address.get(LE);
        for descriptor in descriptors {
            if descriptor.is_null() {
                return Ok(());
            }
            // PE32+ 使用 dlattrRva，所有地址字段相对于当前映像基址。
            if descriptor.attributes.get(LE) != 1 {
                return Err(Error::Unsupported("非 RVA 格式的延迟导入描述符"));
            }
            let name = self.file_bytes(descriptor.dll_name_rva.get(LE))?;
            let library = CStr::from_bytes_until_nul(name)
                .map_err(|_| Error::Invalid("延迟导入 DLL 名缺少终止符"))?
                .to_str()?;
            let module_handle = descriptor.module_handle_rva.get(LE);
            let iat = descriptor.import_address_table_rva.get(LE);
            let lookup = descriptor.import_name_table_rva.get(LE);
            if library.is_empty()
                || module_handle == 0
                || !self.contains(module_handle, 8)
                || iat == 0
                || lookup == 0
            {
                return Err(Error::Invalid("延迟导入描述符缺少有效的名称或槽位"));
            }

            let mut symbols = Vec::new();
            let lookup = self.file_bytes(lookup)?;
            for entry in lookup.chunks_exact(8) {
                let value = u64::from_le_bytes(entry.try_into().expect("PE32+ 地址宽度"));
                if value == 0 {
                    break;
                }
                let symbol = if value & pe::IMAGE_ORDINAL_FLAG64 != 0 {
                    Symbol::Ordinal(value as u16)
                } else {
                    let name_rva = u32::try_from(value)
                        .map_err(|_| Error::Invalid("延迟导入函数名 RVA 超出范围"))?;
                    let name = self
                        .file_bytes(name_rva)?
                        .get(2..)
                        .ok_or(Error::Invalid("延迟导入函数名缺少 hint"))?;
                    Symbol::Name(
                        CStr::from_bytes_until_nul(name)
                            .map_err(|_| Error::Invalid("延迟导入函数名缺少终止符"))?
                            .to_str()?
                            .into(),
                    )
                };
                symbols.push(symbol);
            }
            let width = ((symbols.len() + 1) * 8) as u32;
            if width as usize > lookup.len() || !self.contains(iat, width) {
                return Err(Error::Invalid("延迟导入表未终止或 IAT 槽超出已装载区域"));
            }
            self.delay_imports.insert(
                rva,
                DelayImport {
                    library: library.into(),
                    module_handle,
                    iat,
                    symbols,
                },
            );
            rva += size_of::<pe::ImageDelayloadDescriptor>() as u32;
        }
        Err(Error::Invalid("延迟导入目录缺少终止项"))
    }

    /// 读取 TLS 模板、_`tls_index` 地址和回调数组。
    fn read_tls(&mut self, file: &PeFile64<'_>, bytes: &[u8]) -> Result<(), Error> {
        let Some(directory) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_TLS) else {
            return Ok(());
        };
        let directory = directory.data(bytes, &file.section_table())?;
        let (tls, _) = object::pod::from_bytes::<pe::ImageTlsDirectory64>(directory)
            .map_err(|()| Error::Invalid("TLS 目录长度"))?;
        let index = self.tls_rva(tls.address_of_index.get(LE))?;
        if !self.contains(index, 4) {
            return Err(Error::Invalid("TLS 索引槽超出映像"));
        }
        let start = tls.start_address_of_raw_data.get(LE);
        let end = tls.end_address_of_raw_data.get(LE);
        let template = if start == end {
            Vec::new()
        } else {
            let start = self.tls_rva(start)?;
            let size = self
                .tls_rva(end)?
                .checked_sub(start)
                .ok_or(Error::Invalid("TLS 模板范围倒转"))?;
            self.file_bytes(start)?
                .get(..size as usize)
                .ok_or(Error::Invalid("TLS 模板超出文件节"))?
                .to_vec()
        };
        let zero_fill = tls.size_of_zero_fill.get(LE);
        if template.len() as u64 + u64::from(zero_fill) > 16 * 1024 * 1024 {
            return Err(Error::Unsupported("单模块 TLS 超过 16 MiB"));
        }

        let mut callbacks = Vec::new();
        let pointer = tls.address_of_call_backs.get(LE);
        if pointer != 0 {
            let data = self.file_bytes(self.tls_rva(pointer)?)?;
            let mut terminated = false;
            for address in data.chunks_exact(8) {
                let address = u64::from_le_bytes(address.try_into().expect("TLS 指针宽度"));
                if address == 0 {
                    terminated = true;
                    break;
                }
                let rva = self.tls_rva(address)?;
                if !self
                    .sections
                    .iter()
                    .any(|s| s.execute && (s.rva..s.rva + s.size).contains(&rva))
                {
                    return Err(Error::Invalid("TLS 回调不在可执行节"));
                }
                callbacks.push(rva);
            }
            if !terminated {
                return Err(Error::Invalid("TLS 回调表缺少空指针终止项"));
            }
        }
        self.tls = Some(Tls {
            index,
            template,
            zero_fill,
            callbacks,
        });
        Ok(())
    }

    /// 解析 IAT、具名和序号导出以及 DIR64 基址重定位。
    fn read_tables(&mut self, file: &PeFile64<'_>, bytes: &[u8]) -> Result<(), Error> {
        if let Some(table) = file.import_table()? {
            let mut descriptors = table.descriptors()?;
            while let Some(descriptor) = descriptors.next()? {
                let library = std::str::from_utf8(table.name(descriptor.name.get(LE))?)?;
                let iat = descriptor.first_thunk.get(LE);
                // OriginalFirstThunk 缺失时，未绑定的 IAT 本身就是查找表。
                let lookup = match descriptor.original_first_thunk.get(LE) {
                    0 => iat,
                    rva => rva,
                };
                if iat == 0 {
                    return Err(Error::Invalid("导入描述符缺少 IAT"));
                }
                let mut thunks = table.thunks(lookup)?;
                let mut slot = iat;
                while let Some(thunk) = thunks.next::<pe::ImageNtHeaders64>()? {
                    if !self.contains(slot, 8) {
                        return Err(Error::Invalid("IAT 槽超出已装载区域"));
                    }
                    let symbol = match table.import::<pe::ImageNtHeaders64>(thunk)? {
                        PeImport::Name(_, name) => Symbol::Name(std::str::from_utf8(name)?.into()),
                        PeImport::Ordinal(ordinal) => Symbol::Ordinal(ordinal),
                    };
                    self.imports.push(Import {
                        library: library.into(),
                        symbol,
                        slot,
                    });
                    slot += 8;
                }
            }
        }

        if let Some(table) = file.export_table()? {
            for (index, address) in table.addresses().iter().enumerate() {
                let rva = address.get(LE);
                // EAT 中的 0 是序号空洞。
                if rva == 0 {
                    continue;
                }
                let ordinal = u32::try_from(index)
                    .ok()
                    .and_then(|index| table.ordinal_base().checked_add(index))
                    .and_then(|ordinal| u16::try_from(ordinal).ok())
                    .ok_or(Error::Invalid("导出序号超出范围"))?;
                let target = Export::parse(table.target_from_address(rva)?)?;
                if let Export::Address(rva) = target {
                    if !self.contains(rva, 1) {
                        return Err(Error::Invalid("导出 RVA 超出已装载区域"));
                    }
                }
                self.exports.insert(Symbol::Ordinal(ordinal), target);
            }
            // 单独遍历名字表，保留同一 EAT 项的全部别名。
            for (pointer, index) in table.name_iter() {
                if table.address_by_index(u32::from(index))? == 0 {
                    return Err(Error::Invalid("具名导出指向 EAT 空洞"));
                }
                let symbol =
                    Symbol::Name(std::str::from_utf8(table.name_from_pointer(pointer)?)?.into());
                let target = Export::parse(table.target_by_index(u32::from(index))?)?;
                self.exports.insert(symbol, target);
            }
        }

        if let Some(blocks) = file
            .data_directories()
            .relocation_blocks(bytes, &file.section_table())?
        {
            let mut slots = Vec::new();
            for block in blocks {
                let block = block?;
                if block.virtual_address() % PE_PAGE_SIZE != 0
                    || block.virtual_address() >= self.size
                {
                    return Err(Error::Invalid("基址重定位页超出映像或未对齐"));
                }
                for relocation in block {
                    match relocation.typ {
                        pe::IMAGE_REL_BASED_ABSOLUTE => {}
                        pe::IMAGE_REL_BASED_DIR64
                            if self.contains(relocation.virtual_address, 8) =>
                        {
                            slots.push(relocation.virtual_address);
                        }
                        pe::IMAGE_REL_BASED_DIR64 => {
                            return Err(Error::Invalid("DIR64 槽超出映像"));
                        }
                        _ => return Err(Error::Unsupported("未知的 x64 基址重定位类型")),
                    }
                }
            }
            self.relocations = Some(slots);
        }
        Ok(())
    }
}

/// 将非负尺寸向上取整到 guest 页边界。
#[must_use]
pub fn page_align(size: u64) -> u64 {
    size.next_multiple_of(PAGE_SIZE)
}

/// 读取 Windows 系统 DLL 提供的 API-set 命名空间节。
pub fn api_set_section(bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
    use object::{Object, ObjectSection};
    let file = PeFile64::parse(bytes)?;
    file.section_by_name(".apiset")
        .map(|section| section.data())
        .transpose()
        .map_err(Error::from)
}
