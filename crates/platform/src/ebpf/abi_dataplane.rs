#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size C ABI byte arrays verified against ABI constants"
)]

use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aya::Pod;
use concord_common::addr::unmap;

use super::abi::{AF_INET_VAL, AF_INET6_VAL};

// Cgroup control flags (`sing-ebpf/native/abi.h`).
pub const CGROUP_FLAG_TCP: u32 = 1 << 0;
pub const CGROUP_FLAG_UDP: u32 = 1 << 1;
pub const CGROUP_FLAG_IPV4: u32 = 1 << 2;
pub const CGROUP_FLAG_IPV6: u32 = 1 << 3;
pub const CGROUP_FLAG_UID_POLICY: u32 = 1 << 5;
pub const CGROUP_FLAG_UID_DEFAULT_BYPASS: u32 = 1 << 6;
pub const CGROUP_FLAG_BYPASS_IPV4: u32 = 1 << 7;
pub const CGROUP_FLAG_BYPASS_IPV6: u32 = 1 << 8;
pub const CGROUP_FLAG_HOST_IPV4: u32 = 1 << 13;
pub const CGROUP_FLAG_HOST_IPV6: u32 = 1 << 14;
pub const CGROUP_FLAG_FORCE_INTERCEPT_IPV4: u32 = 1 << 15;
pub const CGROUP_FLAG_FORCE_INTERCEPT_IPV6: u32 = 1 << 16;
pub const CGROUP_FLAG_BYPASS_PORT: u32 = 1 << 17;
pub const CGROUP_FLAG_UDP_RELEASE_NOTIFY: u32 = 1 << 18;

// Shared packet-rewrite flags (`sing-ebpf/native/shared_network.h`).
pub const SHARED_FLAG_IPV4: u32 = 1 << 0;
pub const SHARED_FLAG_IPV6: u32 = 1 << 1;
pub const SHARED_FLAG_TCP: u32 = 1 << 2;
pub const SHARED_FLAG_UDP: u32 = 1 << 3;
pub const SHARED_FLAG_HOST_IPV4: u32 = 1 << 5;
pub const SHARED_FLAG_HOST_IPV6: u32 = 1 << 6;
pub const SHARED_FLAG_BYPASS_IPV4: u32 = 1 << 7;
pub const SHARED_FLAG_BYPASS_IPV6: u32 = 1 << 8;
pub const SHARED_FLAG_INCLUDE_SOURCE: u32 = 1 << 9;
pub const SHARED_FLAG_EXCLUDE_SOURCE: u32 = 1 << 10;
pub const SHARED_FLAG_INCLUDE_SOURCE_MAC: u32 = 1 << 11;
pub const SHARED_FLAG_EXCLUDE_SOURCE_MAC: u32 = 1 << 12;
pub const SHARED_FLAG_DEFAULT_BYPASS: u32 = 1 << 13;
pub const SHARED_FLAG_BYPASS_FLOW_CACHE: u32 = 1 << 14;
pub const SHARED_FLAG_FORCE_INTERCEPT_IPV4: u32 = 1 << 16;
pub const SHARED_FLAG_FORCE_INTERCEPT_IPV6: u32 = 1 << 17;
pub const SHARED_FLAG_BYPASS_PORT: u32 = 1 << 18;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CgroupControl {
    pub flags: u32,
    pub network_generation: u32,
    pub udp_timeout_seconds: u32,
    pub redirect_ipv4_prefix: u32,
    pub redirect_ipv4_host_mask: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub redirect_ipv6_prefix: [u8; 8],
    pub self_bypass_tgid: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct CgroupListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CgroupOriginalDst {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub flags: u8,
    pub reserved: [u8; 3],
    pub socket_cookie: u64,
    pub created_at_ns: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SharedControl {
    pub enabled: u32,
    pub flags: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub token_ipv4_prefix: [u8; 4],
    pub token_ipv4_prefix_bits: u8,
    pub token_ipv6_prefix_bits: u8,
    pub reserved2: [u8; 2],
    pub token_ipv6_prefix: [u8; 16],
    pub udp_timeout_seconds: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct SharedOriginalKey {
    pub ifindex: u32,
    pub family: u8,
    pub protocol: u8,
    pub client_port: u16,
    pub original_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
    pub original_addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SharedTokenValue {
    pub token_addr: [u8; 16],
    pub generation: u64,
    pub last_seen_ns: u64,
    pub reserved: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct SharedListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
    pub client_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SharedOriginalValue {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub ifindex: u32,
    pub generation: u64,
    pub source_mac: [u8; 6],
    pub reserved2: [u8; 2],
}

const _: () = assert!(size_of::<CgroupControl>() == 36);
const _: () = assert!(offset_of!(CgroupControl, redirect_ipv6_prefix) == 24);
const _: () = assert!(offset_of!(CgroupControl, self_bypass_tgid) == 32);
const _: () = assert!(size_of::<CgroupListenerKey>() == 20);
const _: () = assert!(size_of::<CgroupOriginalDst>() == 40);
const _: () = assert!(offset_of!(CgroupOriginalDst, socket_cookie) == 24);

const _: () = assert!(size_of::<SharedControl>() == 40);
const _: () = assert!(offset_of!(SharedControl, token_ipv6_prefix) == 20);
const _: () = assert!(offset_of!(SharedControl, udp_timeout_seconds) == 36);
const _: () = assert!(size_of::<SharedOriginalKey>() == 44);
const _: () = assert!(size_of::<SharedTokenValue>() == 40);
const _: () = assert!(size_of::<SharedListenerKey>() == 40);
const _: () = assert!(size_of::<SharedOriginalValue>() == 40);
const _: () = assert!(offset_of!(SharedOriginalValue, source_mac) == 32);

// SAFETY: Every C ABI struct above is `#[repr(C)]` with compile-time verified size and padding.
unsafe impl Pod for CgroupControl {}
// SAFETY: verified #[repr(C)] layout with explicit alignment.
unsafe impl Pod for CgroupListenerKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for CgroupOriginalDst {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for SharedControl {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for SharedOriginalKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for SharedTokenValue {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for SharedListenerKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for SharedOriginalValue {}

impl CgroupListenerKey {
    pub fn from_token(protocol: u8, token: SocketAddr) -> Option<Self> {
        let mut key = CgroupListenerKey {
            protocol,
            listener_port: token.port(),
            ..Default::default()
        };
        match unmap(token.ip()) {
            IpAddr::V4(v4) => {
                key.family = AF_INET_VAL;
                key.token_addr[..4].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                key.family = AF_INET6_VAL;
                key.token_addr = v6.octets();
            }
        }
        Some(key)
    }
}

pub(crate) fn decode_addr(family: u8, bytes: &[u8; 16], port: u16) -> Option<SocketAddr> {
    match family {
        AF_INET_VAL => {
            let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            Some(SocketAddr::new(IpAddr::V4(v4), port))
        }
        AF_INET6_VAL => {
            let v6 = Ipv6Addr::from(*bytes);
            Some(SocketAddr::new(IpAddr::V6(v6), port))
        }
        _ => None,
    }
}

impl SharedListenerKey {
    pub fn from_addrs(protocol: u8, client: SocketAddr, token: SocketAddr) -> Option<Self> {
        let mut key = SharedListenerKey {
            protocol,
            listener_port: token.port(),
            client_port: client.port(),
            ..Default::default()
        };
        match (unmap(client.ip()), unmap(token.ip())) {
            (IpAddr::V4(c), IpAddr::V4(t)) => {
                key.family = AF_INET_VAL;
                key.client_addr[..4].copy_from_slice(&c.octets());
                key.token_addr[..4].copy_from_slice(&t.octets());
            }
            (IpAddr::V6(c), IpAddr::V6(t)) => {
                key.family = AF_INET6_VAL;
                key.client_addr = c.octets();
                key.token_addr = t.octets();
            }
            _ => return None,
        }
        Some(key)
    }
}
