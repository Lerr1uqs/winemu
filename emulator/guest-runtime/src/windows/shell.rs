//! Windows Known Folder 和 CSIDL 的名称映射。

/// Windows 虚拟目录由 guest 配置决定。
#[derive(Clone, Copy)]
pub enum Folder {
    Public,
    ProgramData,
    ProgramFiles,
    Profile,
    Roaming,
    Local,
    System,
    Windows,
    Documents,
    Desktop,
}

impl Folder {
    /// 通过 Windows GUID 的 little-endian 内存值查找标准目录。
    #[must_use]
    pub fn from_guid(guid: [u8; 16]) -> Option<Self> {
        match u128::from_le_bytes(guid) {
            0x8573_45ac_4456_6a90_4d63_c82a_dfdf_76a2 => Some(Self::Public),
            0x975d_491d_0d07_dda9_4dc3_fdc1_62ab_5d82 => Some(Self::ProgramData),
            0x1ad2_d332_b765_9cb2_494e_c1bf_905e_63b6 => Some(Self::ProgramFiles),
            0x7371_b617_33ea_fe9a_4760_0e22_5e6c_858f => Some(Self::Profile),
            0x3d9f_7265_efe3_3aa0_4cf6_65f9_3eb6_85db => Some(Self::Roaming),
            0x9170_157f_8e7b_559d_4fcf_6fba_f1b3_2785 => Some(Self::Local),
            0xb798_51ae_b12e_44b7_4e5d_02e7_1ac1_4e77 => Some(Self::System),
            0x23fc_280b_de67_0593_42f2_1d43_f38b_f404 => Some(Self::Windows),
            0xc769_0348_856c_b4ad_46af_238f_fdd3_9ad0 => Some(Self::Documents),
            0x41c6_879a_e97f_29b0_424c_db2c_b4bf_cc3a => Some(Self::Desktop),
            _ => None,
        }
    }

    /// 将旧版 `SHGetFolderPath` 的 CSIDL 投影到同一目录表。
    #[must_use]
    pub fn from_csidl(id: u32) -> Option<Self> {
        match id {
            0x00 | 0x10 => Some(Self::Desktop),
            0x05 => Some(Self::Documents),
            0x1a => Some(Self::Roaming),
            0x1c => Some(Self::Local),
            0x23 => Some(Self::ProgramData),
            0x24 => Some(Self::Windows),
            0x25 => Some(Self::System),
            0x26 => Some(Self::ProgramFiles),
            0x28 => Some(Self::Profile),
            _ => None,
        }
    }
}

/// 将虚拟 Windows 路径和相对名称组合，消解点目录及多余分隔符。
#[must_use]
pub fn combine_path(directory: Option<&str>, filename: Option<&str>) -> Option<String> {
    let directory = directory.unwrap_or("").replace('/', "\\");
    let filename = filename.unwrap_or("").replace('/', "\\");
    let qualified = filename.as_bytes().get(1) == Some(&b':');
    let raw = if qualified || filename.starts_with(r"\\") || directory.is_empty() {
        filename
    } else if filename.starts_with('\\') {
        let drive = directory
            .get(..2)
            .filter(|prefix| prefix.ends_with(':'))
            .unwrap_or("");
        format!("{drive}{filename}")
    } else if filename.is_empty() {
        directory
    } else {
        format!("{}\\{filename}", directory.trim_end_matches('\\'))
    };
    if raw.is_empty() || raw.starts_with(r"\\") {
        return None;
    }
    let (drive, rest) = if raw.as_bytes().get(1) == Some(&b':') {
        raw.split_at(2)
    } else {
        ("", raw.as_str())
    };
    let rooted = rest.starts_with('\\');
    let mut components = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." if components.last().is_some_and(|&part| part != "..") => {
                components.pop();
            }
            ".." if rooted => {}
            part => components.push(part),
        }
    }
    Some(format!(
        "{drive}{}{}",
        if rooted { "\\" } else { "" },
        components.join("\\")
    ))
}

/// 返回移除最后一段后的 Windows 路径，保留盘符和 UNC 根。
#[must_use]
pub fn remove_file_spec(path: &str) -> Option<&str> {
    let drive_root = |value: &str| {
        let bytes = value.as_bytes();
        if bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':') {
            2 + usize::from(bytes.get(2) == Some(&b'\\'))
        } else {
            0
        }
    };
    let unc_root = |rest: &str, prefix: usize| {
        rest.match_indices('\\')
            .nth(1)
            .map_or(path.len(), |(offset, _)| offset + prefix)
    };
    let root = if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        unc_root(rest, 8)
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        4 + drive_root(rest)
    } else if let Some(rest) = path.strip_prefix(r"\\") {
        unc_root(rest, 2)
    } else {
        drive_root(path).max(usize::from(path.starts_with('\\')))
    };
    let end = path[root..]
        .rfind('\\')
        .map_or(root, |offset| offset + root);
    (end < path.len()).then_some(&path[..end])
}
