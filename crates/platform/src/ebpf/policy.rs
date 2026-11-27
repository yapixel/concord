use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya::Ebpf;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, Map};

use super::abi::{
    PORT_ACTION_PASS, PROTO_TCP, PROTO_UDP, TC_FLAG_EXCLUDE_SOURCE, TC_FLAG_EXCLUDE_SOURCE_MAC,
    TC_FLAG_FORCE_INTERCEPT_IPV4, TC_FLAG_FORCE_INTERCEPT_IPV6, TC_FLAG_HOST_IPV4,
    TC_FLAG_HOST_IPV6, TC_FLAG_INCLUDE_SOURCE, TC_FLAG_INCLUDE_SOURCE_MAC,
    TC_FLAG_LOCAL_BYPASS_IPV4, TC_FLAG_LOCAL_BYPASS_IPV6, TC_FLAG_LOCAL_BYPASS_PORT,
    TC_FLAG_SHARED_BYPASS_IPV4, TC_FLAG_SHARED_BYPASS_IPV6, TC_FLAG_SHARED_BYPASS_PORT,
    TC_FLAG_SHARED_DEFAULT_BYPASS, TC_FLAG_UID_DEFAULT_BYPASS, TC_FLAG_UID_POLICY, TcIpv4Key,
    TcIpv6Key, TcMacKey, TcPortKey, split_cidrs, uid_range_prefixes,
};
use super::guard::{IPV4_UNROUTED, IPV6_UNROUTED};
use super::{EbpfConfig, EbpfPortRange};
use crate::Platform;
use ipnetwork::IpNetwork;

pub(crate) fn populate_static_policies(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    platform: &dyn Platform,
    enable_tcp: bool,
    enable_udp: bool,
) -> io::Result<u32> {
    let mut flags = populate_uid_policy(bpf, config)?;
    flags |= populate_host_ips(bpf, platform)?;
    if config.shared.enable {
        flags |= populate_shared_policy(bpf, config, enable_tcp, enable_udp)?;
    }
    flags |= populate_local_policy(bpf, config, enable_tcp, enable_udp)?;
    Ok(flags)
}

fn populate_uid_policy(bpf: &mut Ebpf, config: &EbpfConfig) -> io::Result<u32> {
    let (ranges, flag) = if !config.local.include_uid.is_empty() {
        (
            &config.local.include_uid,
            TC_FLAG_UID_POLICY | TC_FLAG_UID_DEFAULT_BYPASS,
        )
    } else if !config.local.exclude_uid.is_empty() {
        (&config.local.exclude_uid, TC_FLAG_UID_POLICY)
    } else {
        return Ok(0);
    };
    let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(
        bpf.map_mut("tc_uid_policy")
            .ok_or_else(|| io::Error::other("missing tc_uid_policy"))?,
    )
    .map_err(map_err)?;
    for range in ranges {
        for key in uid_range_prefixes(range.start, range.end) {
            let _ = trie.insert(&LpmKey::new(key.prefixlen, key.uid), &1, 0);
        }
    }
    Ok(flag)
}

fn populate_host_ips(bpf: &mut Ebpf, platform: &dyn Platform) -> io::Result<u32> {
    let Some(def) = platform.default_interface() else {
        return Ok(0);
    };
    let mut flags = 0u32;
    {
        let mut host4 = HashMap::<_, TcIpv4Key, u8>::try_from(
            bpf.map_mut("tc_host_ipv4")
                .ok_or_else(|| io::Error::other("missing tc_host_ipv4"))?,
        )
        .map_err(map_err)?;
        for addr in &def.addrs {
            if let IpAddr::V4(v4) = addr {
                let _ = host4.insert(&TcIpv4Key { addr: v4.octets() }, &1, 0);
                flags |= TC_FLAG_HOST_IPV4;
            }
        }
    }
    {
        let mut host6 = HashMap::<_, TcIpv6Key, u8>::try_from(
            bpf.map_mut("tc_host_ipv6")
                .ok_or_else(|| io::Error::other("missing tc_host_ipv6"))?,
        )
        .map_err(map_err)?;
        for addr in &def.addrs {
            if let IpAddr::V6(v6) = addr {
                let _ = host6.insert(&TcIpv6Key { addr: v6.octets() }, &1, 0);
                flags |= TC_FLAG_HOST_IPV6;
            }
        }
    }
    Ok(flags)
}

fn populate_shared_policy(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    enable_tcp: bool,
    enable_udp: bool,
) -> io::Result<u32> {
    let mut flags = 0u32;
    let (in4, in6) = split_cidrs(&config.shared.include_source_cidr);
    if !in4.is_empty() || !in6.is_empty() {
        flags |= TC_FLAG_INCLUDE_SOURCE | TC_FLAG_SHARED_DEFAULT_BYPASS;
        insert_lpm4(bpf.map_mut("tc_include_source_ipv4"), &in4)?;
        insert_lpm6(bpf.map_mut("tc_include_source_ipv6"), &in6)?;
    }
    let (ex4, ex6) = split_cidrs(&config.shared.exclude_source_cidr);
    if !ex4.is_empty() || !ex6.is_empty() {
        flags |= TC_FLAG_EXCLUDE_SOURCE;
        insert_lpm4(bpf.map_mut("tc_exclude_source_ipv4"), &ex4)?;
        insert_lpm6(bpf.map_mut("tc_exclude_source_ipv6"), &ex6)?;
    }
    if !config.shared.include_mac_address.is_empty() {
        flags |= TC_FLAG_INCLUDE_SOURCE_MAC | TC_FLAG_SHARED_DEFAULT_BYPASS;
        insert_macs(
            bpf.map_mut("tc_include_source_mac"),
            &config.shared.include_mac_address,
        )?;
    }
    if !config.shared.exclude_mac_address.is_empty() {
        flags |= TC_FLAG_EXCLUDE_SOURCE_MAC;
        insert_macs(
            bpf.map_mut("tc_exclude_source_mac"),
            &config.shared.exclude_mac_address,
        )?;
    }
    let (mut sb4, mut sb6) = split_cidrs(&config.shared.bypass_cidrs);
    if config.shared.bypass_private_address {
        let (priv4, priv6) = private_bypass_cidrs();
        sb4.extend(priv4);
        sb6.extend(priv6);
    }
    if !sb4.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("tc_shared_bypass_ipv4"), &sb4)?;
    }
    if !sb6.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("tc_shared_bypass_ipv6"), &sb6)?;
    }
    let (sf4, sf6) = split_cidrs(&config.shared.bypass_exclude_cidrs);
    if !sf4.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("tc_shared_force4"), &sf4)?;
    }
    if !sf6.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("tc_shared_force6"), &sf6)?;
    }
    if !config.shared.bypass_ports.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_PORT;
        insert_ports(
            bpf.map_mut("tc_shared_bypass_port"),
            &config.shared.bypass_ports,
            enable_tcp,
            enable_udp,
        )?;
    }
    Ok(flags)
}

fn populate_local_policy(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    enable_tcp: bool,
    enable_udp: bool,
) -> io::Result<u32> {
    let mut flags = 0u32;
    let (lb4, lb6) = split_cidrs(&config.local.bypass_cidrs);
    if !lb4.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("tc_local_bypass_ipv4"), &lb4)?;
    }
    if !lb6.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("tc_local_bypass_ipv6"), &lb6)?;
    }
    let (lf4, lf6) = split_cidrs(&config.local.bypass_exclude_cidrs);
    if !lf4.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("tc_local_force4"), &lf4)?;
    }
    if !lf6.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("tc_local_force6"), &lf6)?;
    }
    if !config.local.bypass_ports.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_PORT;
        insert_ports(
            bpf.map_mut("tc_local_bypass_port"),
            &config.local.bypass_ports,
            enable_tcp,
            enable_udp,
        )?;
    }
    Ok(flags)
}

type SplitCidrList = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);

fn private_bypass_cidrs() -> SplitCidrList {
    let networks: Vec<IpNetwork> = IPV4_UNROUTED
        .iter()
        .chain(IPV6_UNROUTED.iter())
        .filter_map(|cidr| cidr.parse::<IpNetwork>().ok())
        .collect();
    split_cidrs(&networks)
}

fn insert_lpm4(map: Option<&mut Map>, cidrs: &[(Ipv4Addr, u8)]) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(map).map_err(map_err)?;
    for (ip, prefix) in cidrs {
        trie.insert(&LpmKey::new(u32::from(*prefix), ip.octets()), &1, 0)
            .map_err(map_err)?;
    }
    Ok(())
}

fn insert_lpm6(map: Option<&mut Map>, cidrs: &[(Ipv6Addr, u8)]) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 16], u8>::try_from(map).map_err(map_err)?;
    for (ip, prefix) in cidrs {
        trie.insert(&LpmKey::new(u32::from(*prefix), ip.octets()), &1, 0)
            .map_err(map_err)?;
    }
    Ok(())
}

pub(crate) fn sync_lpm4_gate(
    map: Option<&mut Map>,
    vpn: &[(Ipv4Addr, u8)],
    keep: &[(Ipv4Addr, u8)],
    ready: bool,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(map).map_err(map_err)?;
    for entry in vpn {
        if ready || keep.contains(entry) {
            let _ = trie.insert(&LpmKey::new(u32::from(entry.1), entry.0.octets()), &1, 0);
        } else {
            let _ = trie.remove(&LpmKey::new(u32::from(entry.1), entry.0.octets()));
        }
    }
    Ok(())
}

pub(crate) fn sync_lpm6_gate(
    map: Option<&mut Map>,
    vpn: &[(Ipv6Addr, u8)],
    keep: &[(Ipv6Addr, u8)],
    ready: bool,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 16], u8>::try_from(map).map_err(map_err)?;
    for entry in vpn {
        if ready || keep.contains(entry) {
            let _ = trie.insert(&LpmKey::new(u32::from(entry.1), entry.0.octets()), &1, 0);
        } else {
            let _ = trie.remove(&LpmKey::new(u32::from(entry.1), entry.0.octets()));
        }
    }
    Ok(())
}

fn insert_macs(map: Option<&mut Map>, macs: &[[u8; 6]]) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut hash = HashMap::<_, TcMacKey, u8>::try_from(map).map_err(map_err)?;
    for mac in macs {
        hash.insert(
            &TcMacKey {
                addr: *mac,
                reserved: [0; 2],
            },
            &1,
            0,
        )
        .map_err(map_err)?;
    }
    Ok(())
}

fn insert_ports(
    map: Option<&mut Map>,
    ranges: &[EbpfPortRange],
    tcp: bool,
    udp: bool,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut hash = HashMap::<_, TcPortKey, u8>::try_from(map).map_err(map_err)?;
    for r in ranges {
        for port in r.start..=r.end {
            if tcp {
                hash.insert(
                    &TcPortKey {
                        protocol: PROTO_TCP,
                        reserved: 0,
                        port,
                    },
                    &PORT_ACTION_PASS,
                    0,
                )
                .map_err(map_err)?;
            }
            if udp {
                hash.insert(
                    &TcPortKey {
                        protocol: PROTO_UDP,
                        reserved: 0,
                        port,
                    },
                    &PORT_ACTION_PASS,
                    0,
                )
                .map_err(map_err)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn replace_ports(
    map: Option<&mut Map>,
    vpn: &[EbpfPortRange],
    base: &[EbpfPortRange],
    ready: bool,
    tcp: bool,
    udp: bool,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut hash = HashMap::<_, TcPortKey, u8>::try_from(map).map_err(map_err)?;
    let mut base_ports: HashSet<(u8, u16)> = HashSet::new();
    for r in base {
        for p in r.start..=r.end {
            if tcp {
                base_ports.insert((PROTO_TCP, p));
            }
            if udp {
                base_ports.insert((PROTO_UDP, p));
            }
        }
    }
    for r in vpn {
        for port in r.start..=r.end {
            for proto in [tcp.then_some(PROTO_TCP), udp.then_some(PROTO_UDP)]
                .into_iter()
                .flatten()
            {
                let key = TcPortKey {
                    protocol: proto,
                    reserved: 0,
                    port,
                };
                if ready || base_ports.contains(&(proto, port)) {
                    let _ = hash.insert(&key, &PORT_ACTION_PASS, 0);
                } else {
                    let _ = hash.remove(&key);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn map_err<E: std::fmt::Display>(err: E) -> io::Error {
    io::Error::other(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_bypass_cidrs_parses_all_unrouted_ranges() {
        let (v4, v6) = private_bypass_cidrs();
        assert_eq!(v4.len(), IPV4_UNROUTED.len());
        assert_eq!(v6.len(), IPV6_UNROUTED.len());
        assert!(v4.contains(&(Ipv4Addr::new(192, 168, 0, 0), 16)));
        assert!(v6.contains(&(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)));
    }
}
