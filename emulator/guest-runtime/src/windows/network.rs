//! IP Helper 对 guest 独立的 IPv4 回环设备提供清单。

use std::mem::offset_of;

use zerocopy::{
    FromZeros, Immutable, IntoBytes,
    byteorder::little_endian::{U16, U32, U64},
};

use crate::{Error, GuestRuntime};

impl GuestRuntime {
    /// 处理同步 NCBENUM。虚拟回环设备没有绑定 NetBIOS LANA。
    pub(super) fn netbios(&mut self) -> Result<u64, Error> {
        const NCBENUM: u8 = 0x37;
        const NRC_BUFLEN: u8 = 1;
        const NRC_ILLCMD: u8 = 3;
        const NRC_BADNCB: u64 = 0x23;
        const LANA_ENUM_SIZE: usize = 256;
        let address = self.win_arg(0)?;
        if address == 0 {
            return Ok(NRC_BADNCB);
        }
        // x64 NCB 的 buffer、length 与 cmd_cplt 位于偏移 8、16 和 65。
        let mut header = [0; 18];
        self.read(address, &mut header)?;
        let length = u16::from_le_bytes([header[16], header[17]]);
        let output = u64::from_le_bytes(header[8..16].try_into().expect("固定 NCB 字段"));
        let result = if header[0] != NCBENUM {
            NRC_ILLCMD
        } else if output == 0 || usize::from(length) < LANA_ENUM_SIZE {
            NRC_BUFLEN
        } else {
            self.write(output, &[0; LANA_ENUM_SIZE])?;
            0
        };
        self.write(address + 1, &[result])?;
        self.write(address + 65, &[result])?;
        Ok(u64::from(result))
    }
}

const LOOPBACK_INDEX: u32 = 1;
const SOFTWARE_LOOPBACK: u32 = 24;
const SKIP_UNICAST: u32 = 1;
const INCLUDE_PREFIX: u32 = 0x10;
const SKIP_FRIENDLY_NAME: u32 = 0x20;
const NAME: &[u8; 7] = b"WINEMU\0";
const LABEL: &str = "WinEmu Loopback";

/// IP Helper 查询参数在 Win32 入口验证后转换成可序列化的清单视图。
pub struct AdapterInventory {
    unicast: bool,
    prefix: bool,
    friendly_name: bool,
}

impl AdapterInventory {
    /// 支持 `AF_UNSPEC` 和 `AF_INET` 的回环设备，`AF_INET6` 目前没有已配置地址。
    ///
    /// # Errors
    /// 无效地址族或标志返回 87，缺少对应地址族时返回 232。
    pub fn query(family: u32, flags: u32) -> Result<Self, u32> {
        if flags & !0x5ff != 0 {
            return Err(87);
        }
        match family {
            0 | 2 => Ok(Self {
                unicast: flags & SKIP_UNICAST == 0,
                prefix: flags & INCLUDE_PREFIX != 0,
                friendly_name: flags & SKIP_FRIENDLY_NAME == 0,
            }),
            23 => Err(232),
            _ => Err(87),
        }
    }

    /// 返回固定大小的适配器、地址链和名称缓冲区长度。
    #[must_use]
    pub fn required_size(&self) -> u32 {
        PAYLOAD_SIZE
    }

    /// 从调用者缓冲区基址计算清单内指针，然后写出连续 ABI 字节。
    #[must_use]
    pub fn bytes(&self, base: u64) -> Vec<u8> {
        let pointer = |offset: usize| U64::new(base + offset as u64);
        let description = pointer(offset_of!(Payload, description));
        let mut payload = Payload::new_zeroed();
        // AF_INET 软件回环不声明 MAC、DNS、网关或发送/接收链路速度。
        payload.adapter.length = 448.into();
        payload.adapter.interface_index = LOOPBACK_INDEX.into();
        payload.adapter.name = pointer(offset_of!(Payload, name));
        payload.adapter.description = description;
        payload.adapter.friendly_name = if self.friendly_name {
            description
        } else {
            U64::ZERO
        };
        payload.adapter.dns_suffix = pointer(offset_of!(Payload, empty_suffix));
        payload.adapter.flags = 0x90.into(); // IP_ADAPTER_IPV4_ENABLED | IP_ADAPTER_NO_MULTICAST
        payload.adapter.mtu = 65535.into();
        payload.adapter.interface_type = SOFTWARE_LOOPBACK.into();
        payload.adapter.oper_status = 1.into(); // IfOperStatusUp
        payload.adapter.luid =
            ((u64::from(SOFTWARE_LOOPBACK) << 48) | (u64::from(LOOPBACK_INDEX) << 24)).into();
        payload.adapter.connection_type = 1.into(); // NET_IF_CONNECTION_DEDICATED
        payload.name = *NAME;
        for (slot, unit) in payload.description.iter_mut().zip(LABEL.encode_utf16()) {
            *slot = unit.into();
        }

        if self.unicast {
            payload.adapter.first_unicast = pointer(offset_of!(Payload, unicast));
            payload.unicast.length = 64.into();
            payload.unicast.address =
                SocketPointer::ipv4(pointer(offset_of!(Payload, host_address)));
            payload.unicast.dad_state = 4.into(); // IpDadStatePreferred
            payload.unicast.valid_lifetime = u32::MAX.into();
            payload.unicast.preferred_lifetime = u32::MAX.into();
            payload.unicast.prefix_length = 8;
            payload.host_address = Ipv4Socket::new([127, 0, 0, 1]);
        }
        if self.prefix {
            payload.adapter.first_prefix = pointer(offset_of!(Payload, prefix));
            payload.prefix.length = 40.into();
            payload.prefix.address =
                SocketPointer::ipv4(pointer(offset_of!(Payload, network_address)));
            payload.prefix.bit_length = 8.into();
            payload.network_address = Ipv4Socket::new([127, 0, 0, 0]);
        }
        payload.as_bytes().to_vec()
    }
}

/// x64 `IP_ADAPTER_ADDRESSES_LH`。显式保留 ABI 对齐及当前回环设备空字段。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct Adapter {
    length: U32,
    interface_index: U32,
    next: U64,
    name: U64,
    first_unicast: U64,
    first_anycast: U64,
    first_multicast: U64,
    first_dns_server: U64,
    dns_suffix: U64,
    description: U64,
    friendly_name: U64,
    physical_address: [u8; 8],
    physical_address_length: U32,
    flags: U32,
    mtu: U32,
    interface_type: U32,
    oper_status: U32,
    ipv6_index: U32,
    zone_indices: [U32; 16],
    first_prefix: U64,
    transmit_speed: U64,
    receive_speed: U64,
    first_wins_server: U64,
    first_gateway: U64,
    ipv4_metric: U32,
    ipv6_metric: U32,
    luid: U64,
    dhcpv4_server: SocketPointer,
    compartment_id: U32,
    network_guid: [u8; 16],
    connection_type: U32,
    tunnel_type: U32,
    pad_before_dhcpv6: U32,
    dhcpv6_server: SocketPointer,
    dhcpv6_client_duid: [u8; 130],
    pad_after_duid: U16,
    dhcpv6_client_duid_length: U32,
    dhcpv6_iaid: U32,
    pad_before_suffix: U32,
    first_dns_suffix: U64,
}

/// x64 `SOCKET_ADDRESS` 与其显式尾部对齐。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct SocketPointer {
    pointer: U64,
    size: U32,
    padding: U32,
}

impl SocketPointer {
    /// 引用固定长度的 IPv4 sockaddr。
    fn ipv4(pointer: U64) -> Self {
        Self {
            pointer,
            size: 16.into(),
            padding: U32::ZERO,
        }
    }
}

/// 地址长度和端口为 Windows `sockaddr_in` 的实际字节顺序。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct Ipv4Socket {
    family: U16,
    port: [u8; 2],
    address: [u8; 4],
    padding: [u8; 8],
}

impl Ipv4Socket {
    /// 生成端口为零的 IPv4 查询记录。
    fn new(address: [u8; 4]) -> Self {
        Self {
            family: 2.into(),
            port: [0; 2],
            address,
            padding: [0; 8],
        }
    }
}

/// x64 `IP_ADAPTER_UNICAST_ADDRESS_LH`。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct Unicast {
    length: U32,
    flags: U32,
    next: U64,
    address: SocketPointer,
    prefix_origin: U32,
    suffix_origin: U32,
    dad_state: U32,
    valid_lifetime: U32,
    preferred_lifetime: U32,
    lease_lifetime: U32,
    prefix_length: u8,
    padding: [u8; 7],
}

/// x64 `IP_ADAPTER_PREFIX_XP`。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct Prefix {
    length: U32,
    flags: U32,
    next: U64,
    address: SocketPointer,
    bit_length: U32,
    padding: U32,
}

/// 所有链接及字符串共享同一份 Win32 返回缓冲区。
#[derive(FromZeros, Immutable, IntoBytes)]
#[repr(C)]
struct Payload {
    adapter: Adapter,
    unicast: Unicast,
    prefix: Prefix,
    host_address: Ipv4Socket,
    network_address: Ipv4Socket,
    description: [U16; 16],
    empty_suffix: U16,
    name: [u8; 7],
}

const PAYLOAD_SIZE: u32 = 625;
const _: () = {
    assert!(size_of::<Adapter>() == 448);
    assert!(size_of::<Unicast>() == 64);
    assert!(size_of::<Prefix>() == 40);
    assert!(size_of::<Payload>() == PAYLOAD_SIZE as usize);
};
