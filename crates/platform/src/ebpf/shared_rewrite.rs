#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size ABI IP and MAC arrays verified at compile time"
)]

use std::collections::HashMap as StdHashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use aya::Ebpf;
use aya::maps::{Array, HashMap};
use aya::programs::SchedClassifier;
use concord_common::sync::lock;
use ipnetwork::IpNetwork;

use super::abi::split_cidrs;
use super::abi_dataplane::{
    SHARED_FLAG_BYPASS_IPV4, SHARED_FLAG_BYPASS_IPV6, SHARED_FLAG_BYPASS_PORT,
    SHARED_FLAG_DEFAULT_BYPASS, SHARED_FLAG_EXCLUDE_SOURCE, SHARED_FLAG_EXCLUDE_SOURCE_MAC,
    SHARED_FLAG_FORCE_INTERCEPT_IPV4, SHARED_FLAG_FORCE_INTERCEPT_IPV6, SHARED_FLAG_HOST_IPV4,
    SHARED_FLAG_HOST_IPV6, SHARED_FLAG_INCLUDE_SOURCE, SHARED_FLAG_INCLUDE_SOURCE_MAC,
    SHARED_FLAG_IPV4, SHARED_FLAG_IPV6, SHARED_FLAG_TCP, SHARED_FLAG_UDP, SharedControl,
    SharedListenerKey, SharedOriginalKey, SharedOriginalValue, SharedTokenValue, decode_addr,
};
use super::assets::{BpfObject, load_bpf_bytes};
use super::backend::{
    TcAttachSpec, TcAttachment, interface_has_ethernet, read_iface_index, reconcile_tc_with_bpf,
};
use super::policy::{
    append_fakeip_splits, compile_port_actions, insert_lpm4, insert_lpm6, insert_macs,
    insert_port_actions, map_err, populate_host_lpm_ips, private_bypass_networks,
};
use super::rule_set_sync::ScopeBypassSync;
use super::{EbpfConfig, EbpfFlowMeta, validate_iface_name};
use crate::Platform;

const SHARED_TOKEN_V4_PREFIX: [u8; 4] = [127, 17, 0, 0];
const SHARED_TOKEN_V4_BITS: u8 = 16;
const SHARED_TOKEN_V6_PREFIX: [u8; 16] = [
    0xfc, 0x00, 0x5e, 0xb6, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const SHARED_TOKEN_V6_BITS: u8 = 64;
const SHARED_INGRESS_HANDLE: u32 = 0x5342;
const SHARED_EGRESS_HANDLE: u32 = 0x5343;
const DEFAULT_UDP_TIMEOUT_SECS: u32 = 120;

pub(crate) struct SharedPacketRewriteBackend {
    bpf: Mutex<Ebpf>,
    control: Mutex<SharedControl>,
    bypass_sync: Mutex<ScopeBypassSync>,
    udp_reply_tokens: Mutex<StdHashMap<(SocketAddr, SocketAddr), SocketAddr>>,
}

impl SharedPacketRewriteBackend {
    pub(crate) fn load(
        config: &EbpfConfig,
        platform: &dyn Platform,
        listener_port: u16,
    ) -> io::Result<Self> {
        let elf = load_bpf_bytes(BpfObject::SharedNetwork)?;
        let mut bpf = Ebpf::load(&elf)
            .map_err(|err| io::Error::other(format!("load shared_network eBPF object: {err}")))?;

        let mut flags = SHARED_FLAG_IPV4 | SHARED_FLAG_TCP | SHARED_FLAG_UDP;
        if config.shared.ipv6 {
            flags |= SHARED_FLAG_IPV6;
        }
        flags |= populate_shared_rewrite_policies(&mut bpf, config, platform)?;

        for prog_name in ["sing_ebpf_shared_ingress", "sing_ebpf_shared_egress"] {
            let prog: &mut SchedClassifier = bpf
                .program_mut(prog_name)
                .ok_or_else(|| io::Error::other(format!("missing program {prog_name}")))?
                .try_into()
                .map_err(map_err)?;
            prog.load()
                .map_err(|err| io::Error::other(format!("verify {prog_name}: {err}")))?;
        }

        let udp_timeout = u32::try_from(config.udp_timeout_secs)
            .ok()
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_UDP_TIMEOUT_SECS);
        let control = SharedControl {
            enabled: 1,
            flags,
            listener_port,
            reserved_policy: 0,
            token_ipv4_prefix: SHARED_TOKEN_V4_PREFIX,
            token_ipv4_prefix_bits: SHARED_TOKEN_V4_BITS,
            token_ipv6_prefix_bits: SHARED_TOKEN_V6_BITS,
            reserved2: [0; 2],
            token_ipv6_prefix: SHARED_TOKEN_V6_PREFIX,
            udp_timeout_seconds: udp_timeout,
        };
        write_shared_control(&mut bpf, &control)?;

        let mut static_shared = config.shared.bypass_cidrs.clone();
        if config.shared.bypass_private_address {
            static_shared.extend(private_bypass_networks());
        }
        let bypass_sync =
            ScopeBypassSync::new(&static_shared, &[], &config.shared_bypass_rule_set_cidrs);

        Ok(SharedPacketRewriteBackend {
            bpf: Mutex::new(bpf),
            control: Mutex::new(control),
            bypass_sync: Mutex::new(bypass_sync),
            udp_reply_tokens: Mutex::new(StdHashMap::new()),
        })
    }

    pub(crate) fn build_attach_specs(
        shared_ifs: &[String],
        priority: u16,
    ) -> io::Result<Vec<TcAttachSpec>> {
        let mut specs = Vec::new();
        for iface in shared_ifs {
            if iface.is_empty() {
                continue;
            }
            validate_iface_name(iface)?;
            if !interface_has_ethernet(iface) {
                tracing::warn!(
                    "shared.data-plane=packet_rewrite skipping non-Ethernet interface {iface}"
                );
                continue;
            }
            enable_route_localnet(iface)?;
            let ifindex = read_iface_index(iface);
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex,
                egress: false,
                handle: SHARED_INGRESS_HANDLE,
                prog_name: "sing_ebpf_shared_ingress".to_string(),
                priority,
            });
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex,
                egress: true,
                handle: SHARED_EGRESS_HANDLE,
                prog_name: "sing_ebpf_shared_egress".to_string(),
                priority,
            });
        }
        Ok(specs)
    }

    pub(crate) fn reconcile_attachments(
        &self,
        current: &mut Vec<TcAttachment>,
        desired: &[TcAttachSpec],
    ) -> io::Result<()> {
        let mut bpf = lock(&self.bpf);
        reconcile_tc_with_bpf(&mut bpf, current, desired)
    }

    pub(crate) fn lookup_flow(
        &self,
        protocol: u8,
        client: SocketAddr,
        token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        let key = SharedListenerKey::from_addrs(protocol, client, token_dst)?;
        let mut bpf = lock(&self.bpf);
        let orig_val = {
            let token_map = bpf.map_mut("shared_flow_by_token")?;
            let hash =
                HashMap::<_, SharedListenerKey, SharedOriginalValue>::try_from(token_map).ok()?;
            hash.get(&key, 0).ok()?
        };
        let orig_ip_addr = decode_addr(orig_val.family, &orig_val.addr, orig_val.port)?;
        let orig_key = SharedOriginalKey {
            ifindex: orig_val.ifindex,
            family: orig_val.family,
            protocol: orig_val.protocol,
            client_port: client.port(),
            original_port: orig_val.port,
            reserved: 0,
            client_addr: key.client_addr,
            original_addr: orig_val.addr,
        };
        let token_ok = {
            let orig_map = bpf.map_mut("shared_flow_by_original")?;
            let hash =
                HashMap::<_, SharedOriginalKey, SharedTokenValue>::try_from(orig_map).ok()?;
            hash.get(&orig_key, 0).ok().is_some_and(|tv| {
                tv.generation == orig_val.generation && tv.token_addr == key.token_addr
            })
        };
        if !token_ok {
            return None;
        }
        if protocol == super::abi::PROTO_UDP {
            lock(&self.udp_reply_tokens).insert((orig_ip_addr, client), token_dst);
        }
        Some((
            orig_ip_addr,
            EbpfFlowMeta {
                socket_cookie: 0,
                interface_index: orig_val.ifindex,
                shared: true,
                source_mac: Some(orig_val.source_mac),
            },
        ))
    }

    pub(crate) fn reply_token_for(
        &self,
        original_dst: SocketAddr,
        client: SocketAddr,
    ) -> Option<SocketAddr> {
        lock(&self.udp_reply_tokens)
            .get(&(original_dst, client))
            .copied()
    }

    pub(crate) fn update_bypass_rule_sets(&self, shared_cidrs: &[IpNetwork]) -> io::Result<()> {
        let mut bpf = lock(&self.bpf);
        let (has4, has6) = {
            let mut sync_state = lock(&self.bypass_sync);
            let h4 = sync_state.sync_dynamic_v4(bpf.map_mut("shared_bypass_ipv4"), shared_cidrs)?;
            let h6 = sync_state.sync_dynamic_v6(bpf.map_mut("shared_bypass_ipv6"), shared_cidrs)?;
            (h4, h6)
        };
        let mut ctl = lock(&self.control);
        if has4 {
            ctl.flags |= SHARED_FLAG_BYPASS_IPV4;
        } else {
            ctl.flags &= !SHARED_FLAG_BYPASS_IPV4;
        }
        if has6 {
            ctl.flags |= SHARED_FLAG_BYPASS_IPV6;
        } else {
            ctl.flags &= !SHARED_FLAG_BYPASS_IPV6;
        }
        let val = *ctl;
        drop(ctl);
        write_shared_control(&mut bpf, &val)
    }

    pub(crate) fn is_token_dst(&self, dst: SocketAddr) -> bool {
        match concord_common::addr::unmap(dst.ip()) {
            IpAddr::V4(v4) => v4.octets()[..2] == SHARED_TOKEN_V4_PREFIX[..2],
            IpAddr::V6(v6) => v6.octets()[..8] == SHARED_TOKEN_V6_PREFIX[..8],
        }
    }

    pub(crate) fn disable(&self) -> io::Result<()> {
        lock(&self.control).enabled = 0;
        let val = *lock(&self.control);
        write_shared_control(&mut lock(&self.bpf), &val)
    }
}

fn populate_shared_rewrite_policies(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    platform: &dyn Platform,
) -> io::Result<u32> {
    let mut flags = populate_host_lpm_ips(
        bpf,
        "shared_host_ipv4",
        "shared_host_ipv6",
        platform,
        SHARED_FLAG_HOST_IPV4,
        SHARED_FLAG_HOST_IPV6,
    )?;
    let (in4, in6) = split_cidrs(&config.shared.include_source_cidr);
    if !in4.is_empty() || !in6.is_empty() {
        flags |= SHARED_FLAG_INCLUDE_SOURCE | SHARED_FLAG_DEFAULT_BYPASS;
        insert_lpm4(bpf.map_mut("shared_include_source_ipv4"), &in4)?;
        insert_lpm6(bpf.map_mut("shared_include_source_ipv6"), &in6)?;
    }
    let (ex4, ex6) = split_cidrs(&config.shared.exclude_source_cidr);
    if !ex4.is_empty() || !ex6.is_empty() {
        flags |= SHARED_FLAG_EXCLUDE_SOURCE;
        insert_lpm4(bpf.map_mut("shared_exclude_source_ipv4"), &ex4)?;
        insert_lpm6(bpf.map_mut("shared_exclude_source_ipv6"), &ex6)?;
    }
    if !config.shared.include_mac_address.is_empty() {
        flags |= SHARED_FLAG_INCLUDE_SOURCE_MAC | SHARED_FLAG_DEFAULT_BYPASS;
        insert_macs(
            bpf.map_mut("shared_include_source_mac"),
            &config.shared.include_mac_address,
        )?;
    }
    if !config.shared.exclude_mac_address.is_empty() {
        flags |= SHARED_FLAG_EXCLUDE_SOURCE_MAC;
        insert_macs(
            bpf.map_mut("shared_exclude_source_mac"),
            &config.shared.exclude_mac_address,
        )?;
    }
    let (mut b4, mut b6) = split_cidrs(&config.shared.bypass_cidrs);
    if config.shared.bypass_private_address {
        let (p4, p6) = split_cidrs(&private_bypass_networks());
        b4.extend(p4);
        b6.extend(p6);
    }
    let (r4, r6) = split_cidrs(&config.shared_bypass_rule_set_cidrs);
    b4.extend(r4);
    b6.extend(r6);
    if !b4.is_empty() {
        flags |= SHARED_FLAG_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("shared_bypass_ipv4"), &b4)?;
    }
    if !b6.is_empty() {
        flags |= SHARED_FLAG_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("shared_bypass_ipv6"), &b6)?;
    }
    let (mut f4, mut f6) = split_cidrs(&config.shared.bypass_exclude_cidrs);
    append_fakeip_splits(config, &mut f4, &mut f6);
    if !f4.is_empty() {
        flags |= SHARED_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("shared_force4"), &f4)?;
    }
    if !f6.is_empty() {
        flags |= SHARED_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("shared_force6"), &f6)?;
    }
    let ports = compile_port_actions(
        &config.shared.bypass_ports,
        config.shared.dns_mode,
        true,
        true,
    );
    if !ports.is_empty() {
        flags |= SHARED_FLAG_BYPASS_PORT;
        insert_port_actions(bpf.map_mut("shared_bypass_port"), &ports)?;
    }
    Ok(flags)
}

fn enable_route_localnet(iface: &str) -> io::Result<()> {
    validate_iface_name(iface)?;
    let path = format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet");
    if let Err(err) = fs::write(&path, b"1\n") {
        tracing::warn!("failed enabling {path} for shared packet_rewrite: {err}");
    }
    Ok(())
}

fn write_shared_control(bpf: &mut Ebpf, val: &SharedControl) -> io::Result<()> {
    let map = bpf
        .map_mut("shared_control")
        .ok_or_else(|| io::Error::other("missing shared_control map"))?;
    let mut array = Array::<_, SharedControl>::try_from(map).map_err(map_err)?;
    array.set(0, val, 0).map_err(map_err)
}
