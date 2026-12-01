use std::collections::HashMap as StdHashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya::Ebpf;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, Map};

use super::abi::{
    PORT_ACTION_AFTER_SELECTORS, PORT_ACTION_INTERCEPT, PORT_ACTION_PASS, PROTO_TCP, PROTO_UDP,
    TC_FLAG_EXCLUDE_SOURCE, TC_FLAG_EXCLUDE_SOURCE_MAC, TC_FLAG_FORCE_INTERCEPT_IPV4,
    TC_FLAG_FORCE_INTERCEPT_IPV6, TC_FLAG_HOST_IPV4, TC_FLAG_HOST_IPV6, TC_FLAG_INCLUDE_SOURCE,
    TC_FLAG_INCLUDE_SOURCE_MAC, TC_FLAG_LOCAL_BYPASS_IPV4, TC_FLAG_LOCAL_BYPASS_IPV6,
    TC_FLAG_LOCAL_BYPASS_PORT, TC_FLAG_SHARED_BYPASS_IPV4, TC_FLAG_SHARED_BYPASS_IPV6,
    TC_FLAG_SHARED_BYPASS_PORT, TC_FLAG_SHARED_DEFAULT_BYPASS, TC_FLAG_UID_DEFAULT_BYPASS,
    TC_FLAG_UID_POLICY, TcIpv4Key, TcIpv4LpmKey, TcIpv6Key, TcIpv6LpmKey, TcMacKey, TcPortKey,
    split_cidrs, uid_range_prefixes,
};
use super::android_uid::ResolvedUidPolicy;
use super::guard::{IPV4_UNROUTED, IPV6_UNROUTED};
use super::{EbpfConfig, EbpfDnsMode, EbpfPortRange};
use crate::Platform;
use ipnetwork::IpNetwork;

pub(crate) fn populate_static_policies(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    uid_policy: &ResolvedUidPolicy,
    platform: &dyn Platform,
    enable_tcp: bool,
    enable_udp: bool,
) -> io::Result<u32> {
    let mut flags = populate_uid_policy_map(
        bpf.map_mut("tc_uid_policy"),
        uid_policy,
        TC_FLAG_UID_POLICY,
        TC_FLAG_UID_DEFAULT_BYPASS,
    )?;
    flags |= populate_host_ips(bpf, platform)?;
    if config.shared.enable {
        flags |= populate_shared_policy(bpf, config)?;
    }
    flags |= populate_local_policy(bpf, config, enable_tcp, enable_udp)?;
    Ok(flags)
}

pub(crate) fn populate_uid_policy_map(
    map: Option<&mut Map>,
    policy: &ResolvedUidPolicy,
    flag_enabled: u32,
    flag_default_bypass: u32,
) -> io::Result<u32> {
    let (ranges, flag) = if policy.include_configured {
        (&policy.include_uid, flag_enabled | flag_default_bypass)
    } else if !policy.exclude_uid.is_empty() {
        (&policy.exclude_uid, flag_enabled)
    } else {
        return Ok(0);
    };
    let map = map.ok_or_else(|| io::Error::other("missing uid_policy map"))?;
    let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(map).map_err(map_err)?;
    for range in ranges {
        for key in uid_range_prefixes(range.start, range.end) {
            let _ = trie.insert(&LpmKey::new(key.prefixlen, key.uid), &1, 0);
        }
    }
    Ok(flag)
}

pub(crate) fn populate_host_lpm_ips(
    bpf: &mut Ebpf,
    v4_map: &str,
    v6_map: &str,
    platform: &dyn Platform,
    flag_v4: u32,
    flag_v6: u32,
) -> io::Result<u32> {
    let Some(def) = platform.default_interface() else {
        return Ok(0);
    };
    let mut flags = 0u32;
    {
        let mut h4 = HashMap::<_, TcIpv4LpmKey, u8>::try_from(
            bpf.map_mut(v4_map)
                .ok_or_else(|| io::Error::other(format!("missing {v4_map}")))?,
        )
        .map_err(map_err)?;
        for addr in &def.addrs {
            if let IpAddr::V4(v4) = addr {
                let _ = h4.insert(&TcIpv4LpmKey::from_net(*v4, 32), &1, 0);
                flags |= flag_v4;
            }
        }
    }
    {
        let mut h6 = HashMap::<_, TcIpv6LpmKey, u8>::try_from(
            bpf.map_mut(v6_map)
                .ok_or_else(|| io::Error::other(format!("missing {v6_map}")))?,
        )
        .map_err(map_err)?;
        for addr in &def.addrs {
            if let IpAddr::V6(v6) = addr {
                let _ = h6.insert(&TcIpv6LpmKey::from_net(*v6, 128), &1, 0);
                flags |= flag_v6;
            }
        }
    }
    Ok(flags)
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

fn populate_shared_policy(bpf: &mut Ebpf, config: &EbpfConfig) -> io::Result<u32> {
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
    let (rs4, rs6) = split_cidrs(&config.shared_bypass_rule_set_cidrs);
    sb4.extend(rs4);
    sb6.extend(rs6);
    if !sb4.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("tc_shared_bypass_ipv4"), &sb4)?;
    }
    if !sb6.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("tc_shared_bypass_ipv6"), &sb6)?;
    }
    let (mut sf4, mut sf6) = split_cidrs(&config.shared.bypass_exclude_cidrs);
    append_fakeip_splits(config, &mut sf4, &mut sf6);
    if !sf4.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("tc_shared_force4"), &sf4)?;
    }
    if !sf6.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("tc_shared_force6"), &sf6)?;
    }
    let port_actions = compile_port_actions(
        &config.shared.bypass_ports,
        config.shared.dns_mode,
        true,
        true,
    );
    if !port_actions.is_empty() {
        flags |= TC_FLAG_SHARED_BYPASS_PORT;
        insert_port_actions(bpf.map_mut("tc_shared_bypass_port"), &port_actions)?;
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
    let (mut lb4, mut lb6) = split_cidrs(&config.local.bypass_cidrs);
    if config.local.bypass_private_address {
        let (priv4, priv6) = private_bypass_cidrs();
        lb4.extend(priv4);
        lb6.extend(priv6);
    }
    let (rs4, rs6) = split_cidrs(&config.local_bypass_rule_set_cidrs);
    lb4.extend(rs4);
    lb6.extend(rs6);
    if !lb4.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("tc_local_bypass_ipv4"), &lb4)?;
    }
    if !lb6.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("tc_local_bypass_ipv6"), &lb6)?;
    }
    let (mut lf4, mut lf6) = split_cidrs(&config.local.bypass_exclude_cidrs);
    append_fakeip_splits(config, &mut lf4, &mut lf6);
    if !lf4.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("tc_local_force4"), &lf4)?;
    }
    if !lf6.is_empty() {
        flags |= TC_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("tc_local_force6"), &lf6)?;
    }
    let port_actions = compile_port_actions(
        &config.local.bypass_ports,
        config.local.dns_mode,
        enable_tcp,
        enable_udp,
    );
    if !port_actions.is_empty() {
        flags |= TC_FLAG_LOCAL_BYPASS_PORT;
        insert_port_actions(bpf.map_mut("tc_local_bypass_port"), &port_actions)?;
    }
    Ok(flags)
}

pub(crate) fn append_fakeip_splits(
    config: &EbpfConfig,
    v4: &mut Vec<(Ipv4Addr, u8)>,
    v6: &mut Vec<(Ipv6Addr, u8)>,
) {
    let mut extra = Vec::new();
    if let Some(net) = config.fake_ip_v4 {
        extra.push(net);
    }
    if let Some(net) = config.fake_ip_v6 {
        extra.push(net);
    }
    let (fv4, fv6) = split_cidrs(&extra);
    v4.extend(fv4);
    v6.extend(fv6);
}

pub(crate) fn compile_port_actions(
    ranges: &[EbpfPortRange],
    dns_mode: EbpfDnsMode,
    tcp: bool,
    udp: bool,
) -> StdHashMap<(u8, u16), u8> {
    let mut actions = StdHashMap::new();
    for r in ranges {
        for port in r.start..=r.end {
            if port == 53 && dns_mode != EbpfDnsMode::Off {
                continue;
            }
            if tcp {
                actions.insert((PROTO_TCP, port), PORT_ACTION_PASS);
            }
            if udp {
                actions.insert((PROTO_UDP, port), PORT_ACTION_PASS);
            }
        }
    }
    let dns_action = match dns_mode {
        EbpfDnsMode::Hijack => PORT_ACTION_INTERCEPT,
        EbpfDnsMode::RespectPolicy => PORT_ACTION_INTERCEPT | PORT_ACTION_AFTER_SELECTORS,
        EbpfDnsMode::Off => PORT_ACTION_PASS,
    };
    if tcp {
        actions.insert((PROTO_TCP, 53), dns_action);
    }
    if udp {
        actions.insert((PROTO_UDP, 53), dns_action);
    }
    actions
}

pub(crate) fn insert_port_actions(
    map: Option<&mut Map>,
    actions: &StdHashMap<(u8, u16), u8>,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut hash = HashMap::<_, TcPortKey, u8>::try_from(map).map_err(map_err)?;
    for (&(protocol, port), &action) in actions {
        hash.insert(
            &TcPortKey {
                protocol,
                reserved: 0,
                port,
            },
            &action,
            0,
        )
        .map_err(map_err)?;
    }
    Ok(())
}

type SplitCidrList = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>);

pub(crate) fn private_bypass_networks() -> Vec<IpNetwork> {
    IPV4_UNROUTED
        .iter()
        .chain(IPV6_UNROUTED.iter())
        .filter_map(|cidr| cidr.parse::<IpNetwork>().ok())
        .collect()
}

fn private_bypass_cidrs() -> SplitCidrList {
    split_cidrs(&private_bypass_networks())
}

pub(crate) fn insert_lpm4(map: Option<&mut Map>, cidrs: &[(Ipv4Addr, u8)]) -> io::Result<()> {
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

pub(crate) fn insert_lpm6(map: Option<&mut Map>, cidrs: &[(Ipv6Addr, u8)]) -> io::Result<()> {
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

pub(crate) fn insert_macs(map: Option<&mut Map>, macs: &[[u8; 6]]) -> io::Result<()> {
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

pub(crate) fn replace_ports(
    map: Option<&mut Map>,
    vpn: &[EbpfPortRange],
    base_actions: &StdHashMap<(u8, u16), u8>,
    dns_mode: EbpfDnsMode,
    ready: bool,
    vpn_tcp: bool,
    vpn_udp: bool,
) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut hash = HashMap::<_, TcPortKey, u8>::try_from(map).map_err(map_err)?;
    for r in vpn {
        for port in r.start..=r.end {
            if port == 53 && dns_mode != EbpfDnsMode::RespectPolicy {
                continue;
            }
            for proto in [vpn_tcp.then_some(PROTO_TCP), vpn_udp.then_some(PROTO_UDP)]
                .into_iter()
                .flatten()
            {
                let key = TcPortKey {
                    protocol: proto,
                    reserved: 0,
                    port,
                };
                if ready {
                    let _ = hash.insert(&key, &PORT_ACTION_PASS, 0);
                } else if let Some(&action) = base_actions.get(&(proto, port)) {
                    let _ = hash.insert(&key, &action, 0);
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

    #[test]
    fn dns_mode_maps_to_expected_port_53_actions() {
        let bypass = vec![
            EbpfPortRange { start: 53, end: 53 },
            EbpfPortRange {
                start: 443,
                end: 443,
            },
        ];
        let hijack = compile_port_actions(&bypass, EbpfDnsMode::Hijack, true, true);
        assert_eq!(hijack.get(&(PROTO_UDP, 53)), Some(&PORT_ACTION_INTERCEPT));
        assert_eq!(hijack.get(&(PROTO_TCP, 443)), Some(&PORT_ACTION_PASS));

        let respect = compile_port_actions(&bypass, EbpfDnsMode::RespectPolicy, false, true);
        assert_eq!(
            respect.get(&(PROTO_UDP, 53)),
            Some(&(PORT_ACTION_INTERCEPT | PORT_ACTION_AFTER_SELECTORS))
        );
        assert!(!respect.contains_key(&(PROTO_TCP, 53)));

        let off = compile_port_actions(&bypass, EbpfDnsMode::Off, true, true);
        assert_eq!(off.get(&(PROTO_TCP, 53)), Some(&PORT_ACTION_PASS));
    }
}
