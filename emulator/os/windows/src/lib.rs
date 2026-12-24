//! Windows x64 单进程、单线程的 guest 环境及内置 API 声明。

pub mod apiset;
pub mod com;
pub mod files;
pub mod firmware;
pub mod network;
pub mod processes;
pub mod registry;
pub mod shell;
pub mod snapshot;
pub mod system;
pub mod ui;

use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

pub const PROCESS_ID: u32 = 4242;
pub const THREAD_ID: u32 = 4243;
pub const PEB_ADDRESS: u64 = 0x7000_0000_0000;
pub const TEB_ADDRESS: u64 = PEB_ADDRESS + 0x1000;

/// TEB 的当前线程前缀，保留真实 Windows x64 字段偏移。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct Teb {
    exception_list: U64,
    stack_base: U64,
    stack_limit: U64,
    reserved: [u8; 0x18],
    self_pointer: U64,
    environment_pointer: U64,
    process_id: U64,
    thread_id: U64,
    active_rpc_handle: U64,
    tls_pointer: U64,
    peb: U64,
    last_error: U32,
}

/// PEB 前缀，供典型的 `GS:[0x60]` 和 `ImageBaseAddress` 读取。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct Peb {
    process_flags: [u8; 8],
    mutant: U64,
    image_base: U64,
}

/// 构造 Windows x64 TEB 的线程地址和身份。
#[derive(Clone, Copy)]
pub struct ThreadArgs {
    pub teb: u64,
    pub id: u32,
    pub stack_base: u64,
    pub stack_limit: u64,
}

/// 装配层实现此窄接口，将进程结构写到 guest 页。
pub trait ProcessMemory {
    type Error;

    /// 写入 Windows 进程结构或字段。
    fn write_process(&mut self, address: u64, bytes: &[u8]) -> Result<(), Self::Error>;
}

/// Windows guest 进程的初始内存布局。
pub struct Process;

impl Process {
    pub const TLS_POINTER_OFFSET: u64 = core::mem::offset_of!(Teb, tls_pointer) as u64;
    pub const IMAGE_BASE: u64 = PEB_ADDRESS + core::mem::offset_of!(Peb, image_base) as u64;
    /// 读取任意 guest 线程的 `LastErrorValue` 槽地址。
    #[must_use]
    pub fn last_error(teb: u64) -> u64 {
        teb + core::mem::offset_of!(Teb, last_error) as u64
    }

    /// 初始化 PEB、TEB 的前缀及当前线程的堆栈边界。
    pub fn install<M: ProcessMemory>(memory: &mut M) -> Result<(), M::Error> {
        let peb = Peb {
            process_flags: [0; 8],
            mutant: U64::ZERO,
            image_base: U64::ZERO,
        };
        memory.write_process(PEB_ADDRESS, peb.as_bytes())
    }

    /// 初始化指定线程的 TEB。
    pub fn install_thread<M: ProcessMemory>(
        memory: &mut M,
        args: ThreadArgs,
    ) -> Result<(), M::Error> {
        let teb = Teb {
            exception_list: u64::MAX.into(),
            stack_base: args.stack_base.into(),
            stack_limit: args.stack_limit.into(),
            reserved: [0; 0x18],
            self_pointer: args.teb.into(),
            environment_pointer: U64::ZERO,
            process_id: u64::from(PROCESS_ID).into(),
            thread_id: u64::from(args.id).into(),
            active_rpc_handle: U64::ZERO,
            tls_pointer: U64::ZERO,
            peb: PEB_ADDRESS.into(),
            last_error: U32::ZERO,
        };
        memory.write_process(args.teb, teb.as_bytes())
    }
}

/// Win32 内置 API 的路由及语义标识。
#[derive(Clone, Copy, Debug)]
pub enum Builtin {
    ProcessId,
    ProcessHandleId,
    ProcessList,
    CurrentProcess,
    ProcessCreate(bool),
    WinExec,
    ProcessExitCode,
    PipeCreate,
    HandleInformation,
    ComInitialize,
    ComUninitialize,
    TaskMemoryAlloc,
    TaskMemoryFree,
    KnownFolder,
    LegacyFolder(bool),
    SystemInfo,
    ProcessorFeature,
    MemoryStatus,
    FirmwareTable,
    DisplayDevices,
    KeyboardLayouts,
    AdapterAddresses,
    ThreadDesktop,
    OpenInputDesktop,
    CloseDesktop,
    UserObjectInfo,
    ComputerName(bool),
    TimeZoneInformation,
    WindowsDirectory(bool),
    SystemDirectory(bool),
    ModuleList,
    ProcessOpen,
    ProcessToken,
    TokenInformation,
    SidString,
    LocalAlloc,
    LocalFree,
    InitOnceInitialize,
    InitOnceBegin,
    InitOnceComplete,
    ProcessRead,
    ProcessImage(bool),
    ProcessFullImage(bool),
    ToolhelpSnapshot,
    SnapshotProcess(bool),
    SnapshotThread(bool),
    FileAttributes(bool),
    FileAttributesEx(bool),
    DirectoryCreate(bool),
    DiskSpace(bool),
    ShellCombine(bool),
    ShellRemoveFileSpec(bool),
    ShellExists(bool),
    ThreadId,
    LastError,
    SetLastError,
    ModuleHandleAnsi,
    ModuleHandleWide,
    ProcAddress,
    ExitProcess,
    ExitThread,
    CreateThread,
    ResumeThread,
    WaitForSingleObject,
    GetExitCodeThread,
    CloseHandle,
    Sleep,
    TickCount,
    LoadLibraryAnsi,
    LoadLibraryWide,
    EnvironmentVariableAnsi,
    EnvironmentVariableWide,
    SetEnvironmentVariableAnsi,
    SetEnvironmentVariableWide,
    CommandLineAnsi,
    CommandLineWide,
    VirtualAlloc,
    VirtualFree,
    VirtualProtect,
    RegistryOpen(bool),
    RegistryCreate(bool),
    RegistryQuery(bool),
    RegistrySet(bool),
    RegistryClose,
    FileOpen(bool),
    FileRead,
    FileSize,
    FileFind(bool),
    FileFindNext,
    FileFindClose,
    FileSeek,
    StdHandle,
    FileWrite,
    ProcessHeap,
    HeapAlloc,
    HeapFree,
    Malloc,
    Calloc,
    Free,
}

impl Builtin {
    pub const CRT_EXPORTS: &'static [(&'static str, Self)] = &[
        ("malloc", Self::Malloc),
        ("calloc", Self::Calloc),
        ("free", Self::Free),
    ];
    pub const COM_EXPORTS: &'static [(&'static str, Self)] = &[
        ("CoInitializeEx", Self::ComInitialize),
        ("CoUninitialize", Self::ComUninitialize),
        ("CoTaskMemAlloc", Self::TaskMemoryAlloc),
        ("CoTaskMemFree", Self::TaskMemoryFree),
    ];
    pub const SHLWAPI_EXPORTS: &'static [(&'static str, Self)] = &[
        ("PathCombineA", Self::ShellCombine(false)),
        ("PathCombineW", Self::ShellCombine(true)),
        ("PathRemoveFileSpecA", Self::ShellRemoveFileSpec(false)),
        ("PathRemoveFileSpecW", Self::ShellRemoveFileSpec(true)),
        ("PathFileExistsA", Self::ShellExists(false)),
        ("PathFileExistsW", Self::ShellExists(true)),
    ];
    pub const SHELL_EXPORTS: &'static [(&'static str, Self)] = &[
        ("SHGetKnownFolderPath", Self::KnownFolder),
        ("SHGetFolderPathA", Self::LegacyFolder(false)),
        ("SHGetFolderPathW", Self::LegacyFolder(true)),
    ];
    pub const REGISTRY_EXPORTS: &'static [(&'static str, Self)] = &[
        ("RegOpenKeyExA", Self::RegistryOpen(false)),
        ("RegOpenKeyExW", Self::RegistryOpen(true)),
        ("RegCreateKeyExA", Self::RegistryCreate(false)),
        ("RegCreateKeyExW", Self::RegistryCreate(true)),
        ("RegQueryValueExA", Self::RegistryQuery(false)),
        ("RegQueryValueExW", Self::RegistryQuery(true)),
        ("RegSetValueExA", Self::RegistrySet(false)),
        ("RegSetValueExW", Self::RegistrySet(true)),
        ("RegCloseKey", Self::RegistryClose),
    ];
    pub const TOKEN_EXPORTS: &'static [(&'static str, Self)] = &[
        ("OpenProcessToken", Self::ProcessToken),
        ("GetTokenInformation", Self::TokenInformation),
        ("ConvertSidToStringSidW", Self::SidString),
    ];
    pub const USER32_EXPORTS: &'static [(&'static str, Self)] = &[
        ("EnumDisplayDevicesW", Self::DisplayDevices),
        ("GetKeyboardLayoutList", Self::KeyboardLayouts),
        ("GetThreadDesktop", Self::ThreadDesktop),
        ("OpenInputDesktop", Self::OpenInputDesktop),
        ("CloseDesktop", Self::CloseDesktop),
        ("GetUserObjectInformationW", Self::UserObjectInfo),
    ];
    pub const IPHELPER_EXPORTS: &'static [(&'static str, Self)] =
        &[("GetAdaptersAddresses", Self::AdapterAddresses)];
    pub const EXPORTS: &'static [(&'static str, Self)] = &[
        ("GetCurrentProcessId", Self::ProcessId),
        ("GetCurrentProcess", Self::CurrentProcess),
        ("GetProcessId", Self::ProcessHandleId),
        ("K32EnumProcesses", Self::ProcessList),
        ("GetSystemInfo", Self::SystemInfo),
        ("GetNativeSystemInfo", Self::SystemInfo),
        ("IsProcessorFeaturePresent", Self::ProcessorFeature),
        ("GlobalMemoryStatusEx", Self::MemoryStatus),
        ("GetSystemFirmwareTable", Self::FirmwareTable),
        ("GetComputerNameExA", Self::ComputerName(false)),
        ("GetComputerNameExW", Self::ComputerName(true)),
        ("GetTimeZoneInformation", Self::TimeZoneInformation),
        ("GetWindowsDirectoryA", Self::WindowsDirectory(false)),
        ("GetWindowsDirectoryW", Self::WindowsDirectory(true)),
        ("GetSystemWindowsDirectoryA", Self::WindowsDirectory(false)),
        ("GetSystemWindowsDirectoryW", Self::WindowsDirectory(true)),
        ("GetSystemDirectoryA", Self::SystemDirectory(false)),
        ("GetSystemDirectoryW", Self::SystemDirectory(true)),
        ("K32EnumProcessModules", Self::ModuleList),
        ("OpenProcess", Self::ProcessOpen),
        ("ReadProcessMemory", Self::ProcessRead),
        ("K32GetModuleFileNameExW", Self::ProcessImage(true)),
        ("K32GetModuleFileNameExA", Self::ProcessImage(false)),
        ("QueryFullProcessImageNameW", Self::ProcessFullImage(true)),
        ("QueryFullProcessImageNameA", Self::ProcessFullImage(false)),
        ("CreateToolhelp32Snapshot", Self::ToolhelpSnapshot),
        ("Process32FirstW", Self::SnapshotProcess(true)),
        ("Process32NextW", Self::SnapshotProcess(false)),
        ("Thread32First", Self::SnapshotThread(true)),
        ("Thread32Next", Self::SnapshotThread(false)),
        ("GetFileAttributesA", Self::FileAttributes(false)),
        ("GetFileAttributesW", Self::FileAttributes(true)),
        ("GetFileAttributesExA", Self::FileAttributesEx(false)),
        ("GetFileAttributesExW", Self::FileAttributesEx(true)),
        ("CreateDirectoryA", Self::DirectoryCreate(false)),
        ("CreateDirectoryW", Self::DirectoryCreate(true)),
        ("GetDiskFreeSpaceExA", Self::DiskSpace(false)),
        ("GetDiskFreeSpaceExW", Self::DiskSpace(true)),
        ("CreateProcessA", Self::ProcessCreate(false)),
        ("CreateProcessW", Self::ProcessCreate(true)),
        ("WinExec", Self::WinExec),
        ("GetExitCodeProcess", Self::ProcessExitCode),
        ("CreatePipe", Self::PipeCreate),
        ("SetHandleInformation", Self::HandleInformation),
        ("GetCurrentThreadId", Self::ThreadId),
        ("GetLastError", Self::LastError),
        ("SetLastError", Self::SetLastError),
        ("GetModuleHandleA", Self::ModuleHandleAnsi),
        ("GetModuleHandleW", Self::ModuleHandleWide),
        ("GetProcAddress", Self::ProcAddress),
        ("ExitProcess", Self::ExitProcess),
        ("ExitThread", Self::ExitThread),
        ("CreateThread", Self::CreateThread),
        ("ResumeThread", Self::ResumeThread),
        ("WaitForSingleObject", Self::WaitForSingleObject),
        ("GetExitCodeThread", Self::GetExitCodeThread),
        ("CloseHandle", Self::CloseHandle),
        ("LocalAlloc", Self::LocalAlloc),
        ("LocalFree", Self::LocalFree),
        ("InitOnceInitialize", Self::InitOnceInitialize),
        ("InitOnceBeginInitialize", Self::InitOnceBegin),
        ("InitOnceComplete", Self::InitOnceComplete),
        ("Sleep", Self::Sleep),
        ("GetTickCount64", Self::TickCount),
        ("LoadLibraryA", Self::LoadLibraryAnsi),
        ("LoadLibraryW", Self::LoadLibraryWide),
        ("GetEnvironmentVariableA", Self::EnvironmentVariableAnsi),
        ("GetEnvironmentVariableW", Self::EnvironmentVariableWide),
        ("SetEnvironmentVariableA", Self::SetEnvironmentVariableAnsi),
        ("SetEnvironmentVariableW", Self::SetEnvironmentVariableWide),
        ("GetCommandLineA", Self::CommandLineAnsi),
        ("GetCommandLineW", Self::CommandLineWide),
        ("VirtualAlloc", Self::VirtualAlloc),
        ("VirtualFree", Self::VirtualFree),
        ("VirtualProtect", Self::VirtualProtect),
        ("CreateFileA", Self::FileOpen(false)),
        ("CreateFileW", Self::FileOpen(true)),
        ("ReadFile", Self::FileRead),
        ("GetFileSizeEx", Self::FileSize),
        ("FindFirstFileW", Self::FileFind(false)),
        ("FindFirstFileExW", Self::FileFind(true)),
        ("FindNextFileW", Self::FileFindNext),
        ("FindClose", Self::FileFindClose),
        ("SetFilePointerEx", Self::FileSeek),
        ("GetStdHandle", Self::StdHandle),
        ("WriteFile", Self::FileWrite),
        ("GetProcessHeap", Self::ProcessHeap),
        ("HeapAlloc", Self::HeapAlloc),
        ("HeapFree", Self::HeapFree),
    ];
}
