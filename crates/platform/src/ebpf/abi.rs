#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size C ABI byte arrays require verified fixed indexing"
)]

use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aya::Pod;
use concord_common::addr::unmap;
use ipnetwork::IpNetwork;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const AF_INET_VAL: u8 = 2;
pub const AF_INET6_VAL: u8 = 10;

pub const SOCKET_METADATA_SELF_BYPASS: u32 = 1 << 0;

pub const TC_FLAG_IPV4: u32 = 1 << 0;
pub const TC_FLAG_LOCAL_IPV6: u32 = 1 << 1;
pub const TC_FLAG_TCP: u32 = 1 << 2;
pub const TC_FLAG_UDP: u32 = 1 << 3;
pub const TC_FLAG_UID_POLICY: u32 = 1 << 4;
pub const TC_FLAG_UID_DEFAULT_BYPASS: u32 = 1 << 5;
pub const TC_FLAG_SHARED_DEFAULT_BYPASS: u32 = 1 << 7;
pub const TC_FLAG_LOCAL_BYPASS_IPV4: u32 = 1 << 8;
pub const TC_FLAG_LOCAL_BYPASS_IPV6: u32 = 1 << 9;
pub const TC_FLAG_FORCE_INTERCEPT_IPV4: u32 = 1 << 10;
pub const TC_FLAG_FORCE_INTERCEPT_IPV6: u32 = 1 << 11;
pub const TC_FLAG_INCLUDE_SOURCE: u32 = 1 << 12;
pub const TC_FLAG_EXCLUDE_SOURCE: u32 = 1 << 13;
pub const TC_FLAG_INCLUDE_SOURCE_MAC: u32 = 1 << 14;
pub const TC_FLAG_EXCLUDE_SOURCE_MAC: u32 = 1 << 15;
pub const TC_FLAG_HOST_IPV4: u32 = 1 << 16;
pub const TC_FLAG_HOST_IPV6: u32 = 1 << 17;
pub const TC_FLAG_SHARED_IPV6: u32 = 1 << 18;
pub const TC_FLAG_LOCAL_BYPASS_PORT: u32 = 1 << 20;
pub const TC_FLAG_SHARED_BYPASS_PORT: u32 = 1 << 21;
pub const TC_FLAG_SHARED_BYPASS_IPV4: u32 = 1 << 22;
pub const TC_FLAG_SHARED_BYPASS_IPV6: u32 = 1 << 23;

pub const PORT_ACTION_PASS: u8 = 1;
pub const PORT_ACTION_INTERCEPT: u8 = 2;
pub const PORT_ACTION_AFTER_SELECTORS: u8 = 4;

pub const ICMP_FLAG_ENABLED: u32 = 1 << 0;
pub const ICMP_FLAG_IPV4: u32 = 1 << 1;
pub const ICMP_FLAG_LOCAL_IPV6: u32 = 1 << 2;
pub const ICMP_FLAG_SHARED_IPV6: u32 = 1 << 3;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct IcmpEchoReplyControl {
    pub flags: u32,
}

const _: () = assert!(size_of::<IcmpEchoReplyControl>() == 4);
// SAFETY: 4-byte plain integer C ABI struct.
unsafe impl Pod for IcmpEchoReplyControl {}
pub const TC_PATH_SHARED: u8 = 1;
pub const TC_PATH_DELIVERY: u8 = 2;
pub const TC_RETURN_RETIRING: u32 = 0x8000_0000;
pub const TC_NETWORK_GEN_MASK: u32 = 0x7fff_ffff;

pub const DEFAULT_TC_ROUTING_MARK: u32 = 1 << 29;
pub const TC_ASSIGNMENT_CAP_LINUX: u32 = 32768;
pub const TC_ASSIGNMENT_CAP_ANDROID: u32 = 8192;
pub const TC_POLICY_PORT_CAP: u32 = 4096;
pub const SELF_BYPASS_CAP: u32 = 16384;
pub const SO_COOKIE_OPT: libc::c_int = 57;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcControl {
    pub enabled: u32,
    pub flags: u32,
    pub delivery_ifindex: u32,
    pub routing_mark: u32,
    pub listener_port: u16,
    pub reserved_policy: u16,
    pub network_generation: u32,
    pub delivery_mac: [u8; 6],
    pub reserved: u16,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcUidKey {
    pub prefixlen: u32,
    pub uid: [u8; 4],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcIpv4LpmKey {
    pub prefixlen: u32,
    pub addr: [u8; 4],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcIpv6LpmKey {
    pub prefixlen: u32,
    pub addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcIpv4Key {
    pub addr: [u8; 4],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcIpv6Key {
    pub addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcMacKey {
    pub addr: [u8; 6],
    pub reserved: [u8; 2],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcPortKey {
    pub protocol: u8,
    pub reserved: u8,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcAssignKey {
    pub family: u8,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub reserved: u16,
    pub interface_index: u32,
    pub source_addr: [u8; 16],
    pub destination_addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcAssignValue {
    pub socket_cookie: u64,
    pub last_seen_ns: u64,
    pub interface_index: u32,
    pub source_mac: [u8; 6],
    pub path: u8,
    pub source_mac_valid: u8,
    pub generation: u32,
    pub network_generation: u32,
    pub reserved: [u8; 4],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct TcReturnValue {
    pub last_seen_ns: u64,
    pub generation: u64,
    pub interface_index: u32,
    pub flags: u32,
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],
    pub network_generation: u32,
}

const _: () = assert!(size_of::<TcControl>() == 32);
const _: () = assert!(offset_of!(TcControl, delivery_ifindex) == 8);
const _: () = assert!(offset_of!(TcControl, routing_mark) == 12);
const _: () = assert!(offset_of!(TcControl, listener_port) == 16);
const _: () = assert!(offset_of!(TcControl, network_generation) == 20);
const _: () = assert!(size_of::<TcUidKey>() == 8);
const _: () = assert!(size_of::<TcIpv4LpmKey>() == 8);
const _: () = assert!(size_of::<TcIpv6LpmKey>() == 20);
const _: () = assert!(size_of::<TcPortKey>() == 4);
const _: () = assert!(size_of::<TcMacKey>() == 8);
const _: () = assert!(size_of::<TcAssignKey>() == 44);
const _: () = assert!(size_of::<TcAssignValue>() == 40);
const _: () = assert!(offset_of!(TcAssignValue, generation) == 28);
const _: () = assert!(offset_of!(TcAssignValue, network_generation) == 32);
const _: () = assert!(size_of::<TcReturnValue>() == 40);
const _: () = assert!(offset_of!(TcReturnValue, interface_index) == 16);

// SAFETY: Every struct below is `#[repr(C)]` composed solely of zero-padded Pod integers/arrays
// verified at compile time against the C ABI sizes and offsets above.
unsafe impl Pod for TcControl {}
// SAFETY: verified #[repr(C)] layout with explicit alignment padding bytes.
unsafe impl Pod for TcUidKey {}
// SAFETY: verified #[repr(C)] layout with no uninitialized padding.
unsafe impl Pod for TcIpv4LpmKey {}
// SAFETY: verified #[repr(C)] layout with no uninitialized padding.
unsafe impl Pod for TcIpv6LpmKey {}
// SAFETY: verified #[repr(C)] layout with no uninitialized padding.
unsafe impl Pod for TcIpv4Key {}
// SAFETY: verified #[repr(C)] layout with no uninitialized padding.
unsafe impl Pod for TcIpv6Key {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for TcMacKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved byte.
unsafe impl Pod for TcPortKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for TcAssignKey {}
// SAFETY: verified #[repr(C)] layout with explicit reserved bytes.
unsafe impl Pod for TcAssignValue {}
// SAFETY: verified #[repr(C)] layout with no uninitialized padding.
unsafe impl Pod for TcReturnValue {}

impl TcAssignKey {
    pub fn from_addrs(
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        interface_index: u32,
    ) -> Option<Self> {
        let (src_ip, dst_ip) = (unmap(source.ip()), unmap(destination.ip()));
        let mut key = TcAssignKey {
            protocol,
            source_port: source.port(),
            destination_port: destination.port(),
            interface_index,
            ..Default::default()
        };
        match (src_ip, dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                key.family = AF_INET_VAL;
                key.source_addr[..4].copy_from_slice(&s.octets());
                key.destination_addr[..4].copy_from_slice(&d.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                key.family = AF_INET6_VAL;
                key.source_addr = s.octets();
                key.destination_addr = d.octets();
            }
            _ => return None,
        }
        Some(key)
    }

    pub fn reverse(self) -> Self {
        TcAssignKey {
            source_port: self.destination_port,
            destination_port: self.source_port,
            source_addr: self.destination_addr,
            destination_addr: self.source_addr,
            ..self
        }
    }
}

impl TcIpv4LpmKey {
    pub fn from_net(ip: Ipv4Addr, prefix: u8) -> Self {
        TcIpv4LpmKey {
            prefixlen: u32::from(prefix.min(32)),
            addr: ip.octets(),
        }
    }
}

impl TcIpv6LpmKey {
    pub fn from_net(ip: Ipv6Addr, prefix: u8) -> Self {
        TcIpv6LpmKey {
            prefixlen: u32::from(prefix.min(128)),
            addr: ip.octets(),
        }
    }
}

/// Decomposes an inclusive `[start, end]` UID range into exact power-of-two LPM trie prefixes.
pub fn uid_range_prefixes(start: u32, end: u32) -> Vec<TcUidKey> {
    let mut out = Vec::new();
    let mut cur = start;
    while cur <= end {
        let max_align = if cur == 0 {
            32
        } else {
            cur.trailing_zeros().min(32)
        };
        let remaining = u64::from(end) - u64::from(cur) + 1;
        let max_span = 63 - remaining.leading_zeros();
        let block_bits = max_align.min(max_span);
        let prefixlen = 32 - block_bits;
        out.push(TcUidKey {
            prefixlen,
            uid: cur.to_be_bytes(),
        });
        let step = 1u64 << block_bits;
        let Some(next) = u64::from(cur)
            .checked_add(step)
            .and_then(|v| u32::try_from(v).ok())
        else {
            break;
        };
        cur = next;
    }
    out
}

pub type SplitCidrs = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);

pub fn split_cidrs(cidrs: &[IpNetwork]) -> SplitCidrs {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for net in cidrs {
        match net {
            IpNetwork::V4(n) => v4.push((n.network(), n.prefix())),
            IpNetwork::V6(n) => v6.push((n.network(), n.prefix())),
        }
    }
    (v4, v6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_range_splits_into_exact_lpm_blocks() {
        let keys = uid_range_prefixes(10000, 10003);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].prefixlen, 30);
        assert_eq!(u32::from_be_bytes(keys[0].uid), 10000);

        let full_user = uid_range_prefixes(10000, 99999);
        let covered: u64 = full_user.iter().map(|k| 1u64 << (32 - k.prefixlen)).sum();
        assert_eq!(covered, 90000);
    }

    #[test]
    fn assign_key_maps_v4_and_v6_tuples() {
        let key = TcAssignKey::from_addrs(
            PROTO_TCP,
            "127.0.0.1:12345".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            3,
        )
        .unwrap();
        assert_eq!(key.family, AF_INET_VAL);
        assert_eq!(key.source_port, 12345);
        assert_eq!(key.destination_port, 443);
        assert_eq!(key.reverse().destination_port, 12345);
    }
}
