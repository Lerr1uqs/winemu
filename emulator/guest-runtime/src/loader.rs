//! PE 依赖图、确定性的映像装载和符号解析。

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use winemu_backend_unicorn::{Machine, Prot};
use winemu_kernel::{memory::MIN_USER_ADDRESS, syscall::ImageMapping};
use winemu_pe::{DelayImport, Export, Image, Symbol, page_align};

use crate::{Error, TRAP_BASE, windows::ApiRegistry};

const RELOCATION_START: u64 = 0x2_0000_0000;
const IMAGE_ALIGNMENT: u64 = 0x1_0000;

/// 已装载模块的 guest 地址、入口和来源。
#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub entry: Option<u64>,
    pub is_dll: bool,
    pub path: Option<PathBuf>,
}

struct LoadedImage {
    module: Module,
    exports: BTreeMap<Symbol, Export>,
    delay_imports: BTreeMap<u32, DelayImport>,
    tls: Option<winemu_pe::Tls>,
    functions: Vec<winemu_pe::RuntimeFunction>,
}

struct PlannedImage {
    module: Module,
    image: Image,
    dependencies: BTreeSet<String>,
    fixups: Vec<(u64, u64)>,
}

#[derive(Default)]
pub(crate) struct Modules {
    images: BTreeMap<String, LoadedImage>,
    load_order: Vec<String>,
    pub(crate) main: Option<u64>,
}

/// 装载调用方指定的根模块，依赖仍按默认地址布局处理。
pub(crate) struct LoadImage<'a> {
    pub(crate) name: &'a str,
    pub(crate) path: Option<PathBuf>,
    pub(crate) image: Image,
    pub(crate) base: Option<u64>,
}

/// 完成初始化后发布一个延迟导入的模块句柄和 IAT 入口。
pub(crate) struct DelayBinding {
    pub(crate) iat_slot: u64,
    pub(crate) handle_slot: u64,
    pub(crate) address: u64,
    pub(crate) handle: u64,
}

impl DelayBinding {
    /// 把加载结果写回原映像经过校验的地址。
    pub(crate) fn apply(self, cpu: &mut Machine) -> Result<(), Error> {
        cpu.write(self.handle_slot, &self.handle.to_le_bytes())?;
        cpu.write(self.iat_slot, &self.address.to_le_bytes())?;
        Ok(())
    }
}

/// 规范化 Windows 模块名，保持符号名原始大小写。
pub(crate) fn module_name(name: &str) -> String {
    let mut base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !base.is_empty() && !base.contains('.') {
        base.push_str(".dll");
    }
    base
}

/// 确定是否为 API-set 合约名。
pub(crate) fn is_contract(name: &str) -> bool {
    name.starts_with("api-ms-win-") || name.starts_with("ext-ms-win-")
}

impl Modules {
    /// 查询地址所属的 PE 预留映像。
    fn image_at(&self, address: u64) -> Option<&LoadedImage> {
        self.images.values().find(|image| {
            let module = &image.module;
            (module.base..module.base + u64::from(module.size)).contains(&address)
        })
    }

    /// 返回映射页所属 PE 的装载基址。
    pub(crate) fn image_base(&self, address: u64) -> Option<u64> {
        self.image_at(address).map(|image| image.module.base)
    }

    /// 返回地址所属模块所保留的完整 PE 映像范围。
    pub(crate) fn image_mapping(&self, address: u64) -> Option<ImageMapping> {
        self.image_at(address).map(|image| ImageMapping {
            base: image.module.base,
            size: image.module.size,
        })
    }

    /// 定位指令所属模块、已知导出和当前 Windows x64 函数范围。
    pub(crate) fn locate_instruction(
        &self,
        address: u64,
    ) -> Option<(
        &Module,
        u32,
        Option<&str>,
        Option<winemu_pe::RuntimeFunction>,
    )> {
        let image = self.image_at(address)?;
        let rva = u32::try_from(address - image.module.base).ok()?;
        let index = image
            .functions
            .partition_point(|function| function.start <= rva);
        let function = index
            .checked_sub(1)
            .map(|index| image.functions[index])
            .filter(|function| rva < function.end);
        let symbol = image
            .exports
            .iter()
            .find_map(|(symbol, export)| match (symbol, export) {
                (Symbol::Name(name), Export::Address(entry))
                    if *entry == function.map_or(rva, |f| f.start) =>
                {
                    Some(name.as_str())
                }
                _ => None,
            });
        Some((&image.module, rva, symbol, function))
    }

    /// 按 HMODULE 读取真实映像的信息。
    pub(crate) fn by_base(&self, base: u64) -> Option<&Module> {
        self.images
            .values()
            .find(|image| image.module.base == base)
            .map(|image| &image.module)
    }

    /// 按规范化模块名查询真实映像的 HMODULE。
    pub(crate) fn handle(&self, name: &str) -> Option<u64> {
        self.images.get(name).map(|image| image.module.base)
    }

    /// 从映像账本读取实际导出入口，供直接读取原版指令的功能使用。
    pub(crate) fn direct_export(&self, library: &str, symbol: &Symbol) -> Option<u64> {
        let image = self.images.get(library)?;
        let Export::Address(rva) = image.exports.get(symbol)? else {
            return None;
        };
        Some(image.module.base + u64::from(*rva))
    }

    /// 判断页范围是否完整落在同一个已装载映像的预留范围内。
    pub(crate) fn contains_range(&self, start: u64, end: u64) -> bool {
        self.images.values().any(|image| {
            let module = &image.module;
            start >= module.base && end <= module.base + u64::from(module.size)
        })
    }

    /// 枚举已装载的实际 PE 映像。
    pub(crate) fn list(&self) -> Vec<Module> {
        self.images
            .values()
            .map(|image| image.module.clone())
            .collect()
    }

    /// 返回发现顺序，供 PEB 的加载顺序链使用。
    pub(crate) fn in_load_order(&self) -> Vec<Module> {
        self.load_order
            .iter()
            .map(|name| self.images[name].module.clone())
            .collect()
    }

    /// 查询模块的 PE TLS 模板和回调表。
    pub(crate) fn tls(&self, name: &str) -> Option<&winemu_pe::Tls> {
        self.images.get(name)?.tls.as_ref()
    }

    /// 从装载时已校验的描述符和 IAT 槽找到唯一的延迟导入。
    pub(crate) fn delay_import(
        &self,
        base: u64,
        descriptor: u64,
        slot: u64,
    ) -> Option<(&Module, &DelayImport, &Symbol)> {
        let image = self
            .image_at(base)
            .filter(|image| image.module.base == base)?;
        let descriptor = u32::try_from(descriptor.checked_sub(base)?).ok()?;
        let import = image.delay_imports.get(&descriptor)?;
        let offset = slot.checked_sub(base + u64::from(import.iat))?;
        if offset % 8 != 0 {
            return None;
        }
        let symbol = import.symbols.get((offset / 8) as usize)?;
        Some((&image.module, import, symbol))
    }

    /// 解析已装载导出、模块间转发以及 Rust/Python API 跳板。
    pub(crate) fn resolve(
        &self,
        apis: &ApiRegistry,
        library: &str,
        symbol: &Symbol,
    ) -> Result<u64, Error> {
        let mut plan = LoadPlan::new(self, apis, &[]);
        plan.resolve(library, symbol, &mut BTreeSet::new(), false, None)
    }

    /// 在显式搜索目录中构建依赖图并解析 IAT，之后统一映射并发布模块。
    pub(crate) fn load(
        &mut self,
        cpu: &mut Machine,
        apis: &ApiRegistry,
        paths: &[PathBuf],
        input: LoadImage<'_>,
    ) -> Result<(Module, Vec<Module>), Error> {
        let mut plan = LoadPlan::new(self, apis, paths);
        let root = module_name(input.name);
        log::debug!(target: "winemu.native.loader", "resolve PE import graph for {root}");
        let module = plan.stage(root.clone(), input.path, input.image, input.base)?;
        plan.link()?;
        let mut order = Vec::new();
        plan.visit(&root, &mut BTreeSet::new(), &mut order);
        self.publish(cpu, plan.images, plan.discovery_order)?;
        Ok((module, order))
    }

    /// 为运行时解析的入口发现目标 DLL、其转发目标及静态依赖。
    pub(crate) fn load_export(
        &mut self,
        cpu: &mut Machine,
        apis: &ApiRegistry,
        paths: &[PathBuf],
        importer: Option<&str>,
        library: &str,
        symbol: &Symbol,
    ) -> Result<(u64, Vec<Module>), Error> {
        let mut plan = LoadPlan::new(self, apis, paths);
        let mut dependencies = BTreeSet::new();
        let address = plan.resolve(library, symbol, &mut dependencies, true, importer)?;
        plan.link()?;
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        for dependency in dependencies {
            plan.visit(&dependency, &mut seen, &mut order);
        }
        self.publish(cpu, plan.images, plan.discovery_order)?;
        Ok((address, order))
    }

    /// 先写入并保护全部映像，再发布其模块与导出记录。
    fn publish(
        &mut self,
        cpu: &mut Machine,
        images: BTreeMap<String, PlannedImage>,
        discovery_order: Vec<String>,
    ) -> Result<(), Error> {
        // 发布前已完成 IAT 预检查。依赖图和映射顺序固定，循环依赖也可以互相绑定。
        for planned in images.values() {
            planned.map(cpu)?;
        }
        for (name, planned) in images {
            log::info!(target: "winemu.native.loader", "mapped {name} at {:#x}", planned.module.base);
            if !planned.module.is_dll {
                self.main = Some(planned.module.base);
            }
            self.images.insert(
                name,
                LoadedImage {
                    module: planned.module,
                    exports: planned.image.exports,
                    delay_imports: planned.image.delay_imports,
                    tls: planned.image.tls,
                    functions: planned.image.functions,
                },
            );
        }
        self.load_order.extend(discovery_order);
        Ok(())
    }
}

struct LoadPlan<'a> {
    loaded: &'a Modules,
    apis: &'a ApiRegistry,
    dirs: &'a [PathBuf],
    images: BTreeMap<String, PlannedImage>,
    discovery_order: Vec<String>,
}

impl<'a> LoadPlan<'a> {
    /// 以现有模块和 API 表建立一次有序的链接计划。
    fn new(loaded: &'a Modules, apis: &'a ApiRegistry, dirs: &'a [PathBuf]) -> Self {
        Self {
            loaded,
            apis,
            dirs,
            images: BTreeMap::new(),
            discovery_order: Vec::new(),
        }
    }

    /// 登记已解析映像并冻结其基址。由依赖图发现的 DLL 必须带 DLL 标志。
    fn stage(
        &mut self,
        name: String,
        path: Option<PathBuf>,
        image: Image,
        requested_base: Option<u64>,
    ) -> Result<Module, Error> {
        if name.is_empty() {
            return Err(Error::Input("模块名不能为空"));
        }
        if self.loaded.images.contains_key(&name)
            || (!image.is_dll && (self.loaded.main.is_some() || !self.images.is_empty()))
        {
            return Err(Error::DuplicateModule(name));
        }
        let base = self.place(&image, requested_base)?;
        let module = Module {
            name: name.clone(),
            base,
            size: image.size,
            entry: image.entry.map(|rva| base + u64::from(rva)),
            is_dll: image.is_dll,
            path,
        };
        self.discovery_order.push(name.clone());
        self.images.insert(
            name,
            PlannedImage {
                module: module.clone(),
                image,
                dependencies: BTreeSet::new(),
                fixups: Vec::new(),
            },
        );
        Ok(module)
    }

    /// 优先选 ImageBase，冲突时在固定区间按 Windows 64 KiB 粒度分配。
    fn place(&self, image: &Image, requested_base: Option<u64>) -> Result<u64, Error> {
        let size = u64::from(image.size);
        let preferred = image.preferred_base;
        let modules = self
            .loaded
            .images
            .values()
            .map(|image| &image.module)
            .chain(self.images.values().map(|image| &image.module));
        let overlaps = |base| {
            modules
                .clone()
                .find(|other| base < other.base + u64::from(other.size) && other.base < base + size)
        };
        if let Some(base) = requested_base {
            if !(MIN_USER_ADDRESS..=TRAP_BASE - size).contains(&base) || base % IMAGE_ALIGNMENT != 0
            {
                return Err(Error::Input(
                    "显式 PE 基址必须在用户态映像区内并按 64 KiB 对齐",
                ));
            }
            if overlaps(base).is_some() {
                return Err(Error::AddressSpace);
            }
            if base != preferred && image.relocations.is_none() {
                return Err(Error::CannotRelocate(preferred));
            }
            return Ok(base);
        }
        if (MIN_USER_ADDRESS..=TRAP_BASE - size).contains(&preferred)
            && preferred % IMAGE_ALIGNMENT == 0
            && overlaps(preferred).is_none()
        {
            return Ok(preferred);
        }
        if image.relocations.is_none() {
            return Err(Error::CannotRelocate(preferred));
        }
        let mut base = RELOCATION_START;
        while base <= TRAP_BASE - size {
            match overlaps(base) {
                None => return Ok(base),
                Some(other) => {
                    base = (other.base + u64::from(other.size)).next_multiple_of(IMAGE_ALIGNMENT);
                }
            }
        }
        Err(Error::AddressSpace)
    }

    /// 补全 DLL 图并解析每个导入槽。转发目标也参与依赖装载。
    fn link(&mut self) -> Result<(), Error> {
        let mut index = 0;
        while let Some(name) = self.discovery_order.get(index).cloned() {
            let planned = &self.images[&name];
            let base = planned.module.base;
            let imports = planned.image.imports.clone();
            let mut dependencies = BTreeSet::new();
            let mut fixups = Vec::with_capacity(imports.len());
            for import in imports {
                let address = self.resolve(
                    &import.library,
                    &import.symbol,
                    &mut dependencies,
                    true,
                    Some(&name),
                )?;
                fixups.push((base + u64::from(import.slot), address));
            }
            let planned = self.images.get_mut(&name).expect("已登记的装载条目");
            planned.dependencies = dependencies;
            planned.fixups = fixups;
            index += 1;
        }
        Ok(())
    }

    /// 将导出解析为地址，按需增加实际 DLL 并拒绝循环转发。
    fn resolve(
        &mut self,
        library: &str,
        symbol: &Symbol,
        dependencies: &mut BTreeSet<String>,
        discover: bool,
        importer: Option<&str>,
    ) -> Result<u64, Error> {
        let mut name = module_name(library);
        let mut symbol = symbol.clone();
        let mut visited = BTreeSet::new();
        let mut forwarder = None;
        loop {
            if let Some(address) = self.apis.address(&name, &symbol) {
                return Ok(address);
            }
            if is_contract(&name) {
                if let Some(host) = self
                    .apis
                    .contract_for(&name, forwarder.as_deref().or(importer))
                {
                    host.clone_into(&mut name);
                } else {
                    // 无系统 API-set 数据时，只为已经实现的核心 Win32 入口提供映射。
                    if name.starts_with("api-ms-win-core-") {
                        if let Some(address) = self.apis.address("kernelbase.dll", &symbol) {
                            return Ok(address);
                        }
                    }
                }
                if let Some(address) = self.apis.address(&name, &symbol) {
                    return Ok(address);
                }
            }
            if !visited.insert((name.clone(), symbol.clone())) {
                return Err(Error::ForwardCycle {
                    library: name,
                    symbol,
                });
            }
            if discover
                && !self.images.contains_key(&name)
                && !self.loaded.images.contains_key(&name)
            {
                let native_dir = self.apis.native_directory(&name).map(Path::to_path_buf);
                let dirs = native_dir.as_ref().map_or(self.dirs, std::slice::from_ref);
                if let Some(path) = find_dll(dirs, &name)? {
                    let bytes = read_pe(&path)?;
                    let image = Image::parse(&bytes).map_err(|source| Error::DependencyImage {
                        path: path.clone(),
                        source,
                    })?;
                    if !image.is_dll {
                        return Err(Error::Input("依赖文件没有 PE DLL 标志"));
                    }
                    self.stage(name.clone(), Some(path), image, None)?;
                }
            }
            let image = self
                .images
                .get(&name)
                .map(|image| (image.module.base, &image.image.exports))
                .or_else(|| {
                    self.loaded
                        .images
                        .get(&name)
                        .map(|image| (image.module.base, &image.exports))
                });
            let target =
                image.and_then(|(base, exports)| exports.get(&symbol).map(|target| (base, target)));
            match target {
                Some((base, Export::Address(rva))) => {
                    dependencies.insert(name);
                    return Ok(base + u64::from(*rva));
                }
                Some((
                    _,
                    Export::Forward {
                        library,
                        symbol: target,
                    },
                )) => {
                    dependencies.insert(name.clone());
                    forwarder = Some(name);
                    name = module_name(library);
                    symbol = target.clone();
                }
                None => {
                    return Err(Error::MissingSymbol {
                        library: name,
                        symbol,
                    });
                }
            }
        }
    }

    /// 生成依赖优先的初始化顺序，环内顺序由规范化模块名决定。
    fn visit(&self, name: &str, seen: &mut BTreeSet<String>, order: &mut Vec<Module>) {
        let Some(planned) = self.images.get(name) else {
            return;
        };
        if seen.insert(name.to_owned()) {
            for dependency in &planned.dependencies {
                self.visit(dependency, seen, order);
            }
            if planned.module.is_dll {
                order.push(planned.module.clone());
            }
        }
    }
}

impl PlannedImage {
    /// 写入映像、DIR64 修正和 IAT，再按 COFF 节标志设置 guest 页权限。
    fn map(&self, cpu: &mut Machine) -> Result<(), Error> {
        let base = self.module.base;
        let size = u64::from(self.image.size);
        cpu.map(base, size, Prot::READ | Prot::WRITE)?;
        cpu.write(base, &self.image.headers)?;
        for section in &self.image.sections {
            if !section.bytes.is_empty() {
                cpu.write(base + u64::from(section.rva), &section.bytes)?;
            }
        }
        if let Some(relocations) = &self.image.relocations {
            let delta = base.wrapping_sub(self.image.preferred_base);
            if delta != 0 {
                for rva in relocations {
                    let slot = base + u64::from(*rva);
                    let mut bytes = [0; 8];
                    cpu.read(slot, &mut bytes)?;
                    cpu.write(
                        slot,
                        &u64::from_le_bytes(bytes).wrapping_add(delta).to_le_bytes(),
                    )?;
                }
            }
        }
        for &(slot, address) in &self.fixups {
            cpu.write(slot, &address.to_le_bytes())?;
        }
        // 先关闭映像权限，再打开头和各节，节间空洞保持不可执行。
        cpu.protect(base, size, Prot::NONE)?;
        cpu.protect(
            base,
            page_align(self.image.headers.len() as u64),
            Prot::READ,
        )?;
        for section in &self.image.sections {
            let mut prot = Prot::NONE;
            if section.read {
                prot |= Prot::READ;
            }
            if section.write {
                prot |= Prot::WRITE;
            }
            if section.execute {
                prot |= Prot::EXEC;
            }
            cpu.protect(
                base + u64::from(section.rva),
                page_align(u64::from(section.size)),
                prot,
            )?;
        }
        Ok(())
    }
}

/// 按显式目录顺序查找 DLL，兼容区分大小写的宿主文件系统。
pub(crate) fn find_dll(dirs: &[PathBuf], name: &str) -> Result<Option<PathBuf>, Error> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\\', ':', '\0']) {
        return Ok(None);
    }
    for dir in dirs {
        let exact = dir.join(name);
        if exact.is_file() {
            return Ok(Some(exact));
        }
        let mut matches = Vec::new();
        for entry in fs::read_dir(dir).map_err(|source| Error::File {
            path: dir.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| Error::File {
                path: dir.clone(),
                source,
            })?;
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(name)
                && entry.path().is_file()
            {
                matches.push(entry.path());
            }
        }
        if let Some(path) = matches.into_iter().min() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// 在宿主文件边界保留错误路径。
pub(crate) fn read_pe(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|source| Error::File {
        path: path.to_owned(),
        source,
    })
}
