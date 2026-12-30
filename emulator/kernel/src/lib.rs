//! Windows x64 guest 内核的虚拟内存、系统服务和进程状态。

pub mod files;
pub mod memory;
pub mod processes;
pub mod registry;
pub mod shared_data;
pub mod snapshot;
pub mod syscall;
pub mod system;

use thiserror::Error;
use winemu_pe::PAGE_SIZE;
use zerocopy::{
    Immutable, IntoBytes,
    byteorder::little_endian::{U32, U64},
};

/// 页操作和系统服务处理可以返回的 guest 错误。
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Backend(#[from] winemu_backend_unicorn::Error),
    #[error("无效的 guest 分配、提交或释放请求")]
    MemoryRequest,
    #[error("系统调用参数索引超出范围")]
    SyscallArgument,
    #[error("选定 ntdll.dll 使用未支持的 x64 系统调用入口")]
    UnsupportedSyscallEntry,
}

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
    reserved_before_activation_stack: [u8; 0x224],
    activation_stack: ActivationContextStack,
    reserved_after_activation_stack: [u8; 0x10],
    activation_stack_pointer: U64,
}

/// 每个线程内嵌的 x64 ACTIVATION_CONTEXT_STACK。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct ActivationContextStack {
    active_frame: U64,
    frame_list_cache: ListEntry,
    flags: U32,
    next_cookie_sequence_number: U32,
    stack_id: U32,
    reserved: U32,
}

/// PEB 前缀，供典型的 `GS:[0x60]` 和 `ImageBaseAddress` 读取。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct Peb {
    process_flags: [u8; 8],
    mutant: U64,
    image_base: U64,
    loader: U64,
    process_parameters: U64,
    subsystem_data: U64,
    process_heap: U64,
}

/// Windows x64 LIST_ENTRY。空链表的两个方向都指向表头本身。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct ListEntry {
    forward: U64,
    backward: U64,
}

impl ListEntry {
    /// 用 guest 表头地址构造已初始化的空链表。
    fn empty(head: u64) -> Self {
        Self {
            forward: head.into(),
            backward: head.into(),
        }
    }
}

/// 原生用户态代码由 PEB.Ldr 读取的 x64 PEB_LDR_DATA。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct PebLdrData {
    length: U32,
    initialized: u8,
    reserved: [u8; 3],
    subsystem_handle: U64,
    load_order: ListEntry,
    memory_order: ListEntry,
    initialization_order: ListEntry,
    entry_in_progress: U64,
    shutdown_in_progress: u8,
    shutdown_padding: [u8; 7],
    shutdown_thread_id: U64,
}

/// `RTL_USER_PROCESS_PARAMETERS` 的固定前缀，由堆引导写入新分配的零页。
#[derive(Immutable, IntoBytes)]
#[repr(C)]
struct ProcessParametersHeader {
    maximum_length: U32,
    length: U32,
    flags: U32,
    debug_flags: U32,
}

// 设置后，进程参数里的指针字段使用 guest 虚拟地址。
const RTL_USER_PROC_PARAMS_NORMALIZED: u32 = 0x0000_0001;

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
    pub const PROCESS_HEAP: u64 = PEB_ADDRESS + core::mem::offset_of!(Peb, process_heap) as u64;
    /// guest 的临界区超时，一小时的相对时间使用 NT 的 100 ns 单位。
    pub const CRITICAL_SECTION_TIMEOUT: i64 = -36_000_000_000;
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
            loader: U64::ZERO,
            process_parameters: U64::ZERO,
            subsystem_data: U64::ZERO,
            process_heap: U64::ZERO,
        };
        memory.write_process(PEB_ADDRESS, peb.as_bytes())?;
        // PEB 的后续字段中，原生 ntdll 从偏移 0xc0 读取临界区超时。
        memory.write_process(
            PEB_ADDRESS + 0xc0,
            &Self::CRITICAL_SECTION_TIMEOUT.to_le_bytes(),
        )
    }

    /// 在开始执行 DLL 之前发布用户态加载器的初始状态。
    pub fn install_loader_data<M: ProcessMemory>(
        memory: &mut M,
        address: u64,
    ) -> Result<(), M::Error> {
        let loader = PebLdrData {
            length: u32::try_from(size_of::<PebLdrData>())
                .expect("PEB_LDR_DATA 长度能放入 ULONG")
                .into(),
            initialized: 1,
            reserved: [0; 3],
            subsystem_handle: U64::ZERO,
            load_order: ListEntry::empty(
                address + core::mem::offset_of!(PebLdrData, load_order) as u64,
            ),
            memory_order: ListEntry::empty(
                address + core::mem::offset_of!(PebLdrData, memory_order) as u64,
            ),
            initialization_order: ListEntry::empty(
                address + core::mem::offset_of!(PebLdrData, initialization_order) as u64,
            ),
            entry_in_progress: U64::ZERO,
            shutdown_in_progress: 0,
            shutdown_padding: [0; 7],
            shutdown_thread_id: U64::ZERO,
        };
        memory.write_process(address, loader.as_bytes())?;
        let field = PEB_ADDRESS + core::mem::offset_of!(Peb, loader) as u64;
        memory.write_process(field, &address.to_le_bytes())
    }

    /// 在已清零的 guest 缓冲区填入进程参数头，再发布 `PEB.ProcessParameters`。
    pub fn install_parameters<M: ProcessMemory>(
        memory: &mut M,
        address: u64,
    ) -> Result<(), M::Error> {
        // Windows x64 RTL_USER_PROCESS_PARAMETERS 的长度，固定头之后沿用清零的页。
        const PROCESS_PARAMETERS_LENGTH: u32 = 0x448;
        let capacity = u32::try_from(PAGE_SIZE).expect("guest 页大小能放入 ULONG");
        let parameters = ProcessParametersHeader {
            maximum_length: capacity.into(),
            length: PROCESS_PARAMETERS_LENGTH.into(),
            flags: RTL_USER_PROC_PARAMS_NORMALIZED.into(),
            debug_flags: U32::ZERO,
        };
        memory.write_process(address, parameters.as_bytes())?;
        let field = PEB_ADDRESS + core::mem::offset_of!(Peb, process_parameters) as u64;
        memory.write_process(field, &address.to_le_bytes())
    }

    /// 初始化指定线程的 TEB。
    pub fn install_thread<M: ProcessMemory>(
        memory: &mut M,
        args: ThreadArgs,
    ) -> Result<(), M::Error> {
        // 原生激活上下文查询会先解引用 TEB 中的栈指针，再检查是否存在活动帧。
        let activation_stack = args.teb + core::mem::offset_of!(Teb, activation_stack) as u64;
        let frame_cache = activation_stack
            + core::mem::offset_of!(ActivationContextStack, frame_list_cache) as u64;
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
            reserved_before_activation_stack: [0; 0x224],
            activation_stack: ActivationContextStack {
                active_frame: U64::ZERO,
                frame_list_cache: ListEntry::empty(frame_cache),
                flags: U32::ZERO,
                next_cookie_sequence_number: U32::ZERO,
                stack_id: U32::ZERO,
                reserved: U32::ZERO,
            },
            reserved_after_activation_stack: [0; 0x10],
            activation_stack_pointer: activation_stack.into(),
        };
        memory.write_process(args.teb, teb.as_bytes())
    }
}
