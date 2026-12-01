#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size ABI IP address arrays verified against AF_INET/AF_INET6"
)]

use std::collections::HashMap as StdHashMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aya::maps::{Array, HashMap, MapData};
use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockAddr};
use aya::{Ebpf, EbpfLoader};
use concord_common::sync::lock;
use ipnetwork::IpNetwork;

use super::abi::{PROTO_TCP, PROTO_UDP, SELF_BYPASS_CAP, split_cidrs};
use super::abi_dataplane::{
    CGROUP_FLAG_BYPASS_IPV4, CGROUP_FLAG_BYPASS_IPV6, CGROUP_FLAG_BYPASS_PORT,
    CGROUP_FLAG_FORCE_INTERCEPT_IPV4, CGROUP_FLAG_FORCE_INTERCEPT_IPV6, CGROUP_FLAG_HOST_IPV4,
    CGROUP_FLAG_HOST_IPV6, CGROUP_FLAG_IPV4, CGROUP_FLAG_IPV6, CGROUP_FLAG_TCP, CGROUP_FLAG_UDP,
    CGROUP_FLAG_UID_DEFAULT_BYPASS, CGROUP_FLAG_UID_POLICY, CgroupControl, CgroupListenerKey,
    CgroupOriginalDst, decode_addr,
};
use super::android_uid::ResolvedUidPolicy;
use super::assets::{BpfObject, load_bpf_bytes};
use super::backend::SelfBypassHandle;
use super::policy::{
    append_fakeip_splits, compile_port_actions, insert_lpm4, insert_lpm6, insert_port_actions,
    map_err, populate_host_lpm_ips, populate_uid_policy_map, private_bypass_networks,
};
use super::probe::{
    CgroupVariant, cgroup_variant_candidates, detect_cgroup2_root, detect_process_cgroup2_path,
    self_tgid,
};
use super::rule_set_sync::ScopeBypassSync;
use super::{EbpfConfig, EbpfFlowMeta};
use crate::Platform;

const CGROUP_REDIRECT_V4_PREFIX: u32 = 0x7f10_0000;
const CGROUP_REDIRECT_V4_MASK: u32 = 0x0000_ffff;
const CGROUP_REDIRECT_V6_PREFIX: [u8; 8] = [0xfc, 0x00, 0x5e, 0xb6, 0x00, 0x01, 0x00, 0x00];
const DEFAULT_UDP_TIMEOUT_SECS: u32 = 120;

pub(crate) struct CgroupBackend {
    bpf: Mutex<Ebpf>,
    self_bypass: Arc<SelfBypassHandle>,
    control: Mutex<CgroupControl>,
    bypass_sync: Mutex<ScopeBypassSync>,
    udp_reply_tokens: Mutex<StdHashMap<(SocketAddr, SocketAddr), SocketAddr>>,
    cgroup_path: PathBuf,
    _cgroup_dir: File,
    variant: CgroupVariant,
}

impl CgroupBackend {
    pub(crate) fn load(
        config: &EbpfConfig,
        uid_policy: &ResolvedUidPolicy,
        platform: &dyn Platform,
        listener_port: u16,
    ) -> io::Result<Self> {
        let cgroup_path = resolve_cgroup_mount_path(&config.local.cgroup_path)?;
        let cgroup_dir = File::open(&cgroup_path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("open cgroup2 path {}: {err}", cgroup_path.display()),
            )
        })?;
        let tgid = self_tgid();
        let candidates = cgroup_variant_candidates(tgid.is_some(), true, config.local.enable_udp);

        let mut last_err = io::Error::other("no compatible cgroup eBPF variant succeeded");
        for variant in candidates {
            match Self::try_load_variant(
                config,
                uid_policy,
                platform,
                listener_port,
                &cgroup_path,
                variant,
                tgid.unwrap_or(0),
            ) {
                Ok(mut backend) => match backend.attach_programs(&cgroup_dir, config) {
                    Ok(()) => return Ok(backend),
                    Err(err) => {
                        tracing::debug!("cgroup attach failed for {variant:?}: {err}");
                        last_err = err;
                    }
                },
                Err(err) => {
                    tracing::debug!("cgroup load failed for {variant:?}: {err}");
                    last_err = err;
                }
            }
        }
        Err(last_err)
    }

    fn try_load_variant(
        config: &EbpfConfig,
        uid_policy: &ResolvedUidPolicy,
        platform: &dyn Platform,
        listener_port: u16,
        cgroup_path: &PathBuf,
        variant: CgroupVariant,
        tgid: u32,
    ) -> io::Result<Self> {
        let elf = load_bpf_bytes(BpfObject::Cgroup {
            tgid: variant.tgid,
            storage: variant.storage,
            coarse: variant.coarse,
        })?;
        let mut bpf = EbpfLoader::new()
            .map_max_entries("cgroup_socket_bypass", SELF_BYPASS_CAP)
            .load(&elf)
            .map_err(|err| io::Error::other(format!("load cgroup eBPF {variant:?}: {err}")))?;

        let bypass_map = bpf
            .take_map("cgroup_socket_bypass")
            .ok_or_else(|| io::Error::other("missing cgroup_socket_bypass map"))?;
        let self_hash = HashMap::<MapData, u64, u32>::try_from(bypass_map).map_err(map_err)?;

        let mut flags = CGROUP_FLAG_IPV4;
        if config.local.ipv6 {
            flags |= CGROUP_FLAG_IPV6;
        }
        if config.local.enable_tcp {
            flags |= CGROUP_FLAG_TCP;
        }
        if config.local.enable_udp {
            flags |= CGROUP_FLAG_UDP;
        }
        flags |= populate_cgroup_policies(&mut bpf, config, uid_policy, platform)?;

        let udp_timeout = u32::try_from(config.udp_timeout_secs)
            .ok()
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_UDP_TIMEOUT_SECS);
        let control = CgroupControl {
            flags,
            network_generation: 1,
            udp_timeout_seconds: udp_timeout,
            redirect_ipv4_prefix: CGROUP_REDIRECT_V4_PREFIX,
            redirect_ipv4_host_mask: CGROUP_REDIRECT_V4_MASK,
            listener_port,
            reserved_policy: 0,
            redirect_ipv6_prefix: CGROUP_REDIRECT_V6_PREFIX,
            self_bypass_tgid: if variant.tgid { tgid } else { 0 },
        };
        write_cgroup_control(&mut bpf, &control)?;

        let mut static_local = config.local.bypass_cidrs.clone();
        if config.local.bypass_private_address {
            static_local.extend(private_bypass_networks());
        }
        let bypass_sync =
            ScopeBypassSync::new(&static_local, &[], &config.local_bypass_rule_set_cidrs);

        let dir_handle = File::open(cgroup_path)?;
        Ok(CgroupBackend {
            bpf: Mutex::new(bpf),
            self_bypass: Arc::new(SelfBypassHandle::new(self_hash, None)),
            control: Mutex::new(control),
            bypass_sync: Mutex::new(bypass_sync),
            udp_reply_tokens: Mutex::new(StdHashMap::new()),
            cgroup_path: cgroup_path.clone(),
            _cgroup_dir: dir_handle,
            variant,
        })
    }

    fn attach_programs(&mut self, cgroup_dir: &File, config: &EbpfConfig) -> io::Result<()> {
        let mut bpf = lock(&self.bpf);
        let fd = cgroup_dir.as_fd();
        let ipv6 = config.local.ipv6;
        let conn4_name = match (config.local.enable_tcp, config.local.enable_udp) {
            (true, false) => "sb_ebpf_conn4_cookie_tcp",
            (false, true) => "sb_ebpf_conn4_cookie_udp",
            _ => "sb_ebpf_conn4_cookie",
        };
        let conn6_name = match (ipv6, config.local.enable_tcp, config.local.enable_udp) {
            (true, true, false) => "sb_ebpf_conn6_cookie_tcp",
            (true, false, true) => "sb_ebpf_conn6_cookie_udp",
            (true, _, _) => "sb_ebpf_conn6_cookie",
            (false, true, false) => "sb_ebpf_conn6_mapped_cookie_tcp",
            (false, false, true) => "sb_ebpf_conn6_mapped_cookie_udp",
            (false, _, _) => "sb_ebpf_conn6_mapped_cookie",
        };
        attach_sock_addr(&mut bpf, conn4_name, fd)?;
        attach_sock_addr(&mut bpf, conn6_name, fd)?;

        if config.local.enable_udp {
            attach_sock_addr(&mut bpf, "sb_ebpf_udp4_cookie", fd)?;
            attach_sock_addr(&mut bpf, "sb_ebpf_urcv4_c", fd)?;
            let send6 = if ipv6 {
                "sb_ebpf_udp6_cookie"
            } else {
                "sb_ebpf_udp6_mapped_cookie"
            };
            let recv6 = if ipv6 {
                "sb_ebpf_urcv6_c"
            } else {
                "sb_ebpf_urcv6_mapped_c"
            };
            attach_sock_addr(&mut bpf, send6, fd)?;
            attach_sock_addr(&mut bpf, recv6, fd)?;
        }

        if let Some(prog) = bpf.program_mut("sb_ebpf_rel_cookie") {
            let sock: &mut CgroupSock = prog.try_into().map_err(map_err)?;
            sock.load().map_err(map_err)?;
            let link_id = sock
                .attach(fd, CgroupAttachMode::Single)
                .or_else(|_| sock.attach(fd, CgroupAttachMode::AllowMultiple))
                .map_err(map_err)?;
            if let Ok(link) = sock.take_link(link_id) {
                std::mem::forget(link);
            }
        }
        // Optional getpeername restoration; older kernels tolerate skipping.
        for peer_name in [
            "sb_ebpf_peer4_c",
            if ipv6 {
                "sb_ebpf_peer6_c"
            } else {
                "sb_ebpf_peer6_mapped_c"
            },
        ] {
            if let Err(err) = attach_sock_addr(&mut bpf, peer_name, fd) {
                tracing::debug!("optional cgroup getpeername '{peer_name}' unavailable: {err}");
            }
        }
        tracing::info!(
            "attached cgroup eBPF backend at {} (variant {:?})",
            self.cgroup_path.display(),
            self.variant
        );
        Ok(())
    }

    pub(crate) fn self_bypass(&self) -> Arc<SelfBypassHandle> {
        Arc::clone(&self.self_bypass)
    }

    pub(crate) fn lookup_tcp_flow(
        &self,
        token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        let key = CgroupListenerKey::from_token(PROTO_TCP, token_dst)?;
        let mut bpf = lock(&self.bpf);
        let map = bpf.map_mut("cgroup_tcp_redirect")?;
        let mut hash = HashMap::<_, CgroupListenerKey, CgroupOriginalDst>::try_from(map).ok()?;
        let val = hash.get(&key, 0).ok()?;
        let _ = hash.remove(&key);
        let orig = decode_addr(val.family, &val.addr, val.port)?;
        Some((
            orig,
            EbpfFlowMeta {
                socket_cookie: val.socket_cookie,
                interface_index: 0,
                shared: false,
                source_mac: None,
            },
        ))
    }

    pub(crate) fn lookup_udp_flow(
        &self,
        client: SocketAddr,
        token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        let key = CgroupListenerKey::from_token(PROTO_UDP, token_dst)?;
        let mut bpf = lock(&self.bpf);
        let val = {
            let map = bpf.map_mut("cgroup_udp_redirect")?;
            let hash = HashMap::<_, CgroupListenerKey, CgroupOriginalDst>::try_from(map).ok()?;
            hash.get(&key, 0).ok()
        }
        .or_else(|| {
            let rec = bpf.map_mut("cgroup_udp_recovery")?;
            let hash = HashMap::<_, CgroupListenerKey, CgroupOriginalDst>::try_from(rec).ok()?;
            hash.get(&key, 0).ok()
        })?;
        let orig = decode_addr(val.family, &val.addr, val.port)?;
        lock(&self.udp_reply_tokens).insert((orig, client), token_dst);
        Some((
            orig,
            EbpfFlowMeta {
                socket_cookie: val.socket_cookie,
                interface_index: 0,
                shared: false,
                source_mac: None,
            },
        ))
    }

    pub(crate) fn reply_token_for(
        &self,
        original_dst: SocketAddr,
        client: SocketAddr,
    ) -> SocketAddr {
        lock(&self.udp_reply_tokens)
            .get(&(original_dst, client))
            .copied()
            .unwrap_or(original_dst)
    }

    pub(crate) fn update_bypass_rule_sets(&self, local_cidrs: &[IpNetwork]) -> io::Result<()> {
        let mut bpf = lock(&self.bpf);
        let (has4, has6) = {
            let mut sync_state = lock(&self.bypass_sync);
            let h4 = sync_state.sync_dynamic_v4(bpf.map_mut("cgroup_bypass_ipv4"), local_cidrs)?;
            let h6 = sync_state.sync_dynamic_v6(bpf.map_mut("cgroup_bypass_ipv6"), local_cidrs)?;
            (h4, h6)
        };
        let mut ctl = lock(&self.control);
        if has4 {
            ctl.flags |= CGROUP_FLAG_BYPASS_IPV4;
        } else {
            ctl.flags &= !CGROUP_FLAG_BYPASS_IPV4;
        }
        if has6 {
            ctl.flags |= CGROUP_FLAG_BYPASS_IPV6;
        } else {
            ctl.flags &= !CGROUP_FLAG_BYPASS_IPV6;
        }
        let val = *ctl;
        drop(ctl);
        write_cgroup_control(&mut bpf, &val)
    }

    pub(crate) fn is_redirect_token(&self, dst: SocketAddr) -> bool {
        match concord_common::addr::unmap(dst.ip()) {
            IpAddr::V4(v4) => {
                (u32::from(v4) & !CGROUP_REDIRECT_V4_MASK) == CGROUP_REDIRECT_V4_PREFIX
            }
            IpAddr::V6(v6) => {
                let octets = v6.octets();
                octets[..6] == CGROUP_REDIRECT_V6_PREFIX[..6]
                    && octets[8] == 0x5e
                    && octets[9] == 0xb6
            }
        }
    }
}

fn resolve_cgroup_mount_path(configured: &str) -> io::Result<PathBuf> {
    if !configured.is_empty() {
        return Ok(PathBuf::from(configured));
    }
    detect_cgroup2_root().or_else(|_| detect_process_cgroup2_path())
}

fn attach_sock_addr(
    bpf: &mut Ebpf,
    prog_name: &str,
    fd: std::os::fd::BorrowedFd<'_>,
) -> io::Result<()> {
    let prog: &mut CgroupSockAddr = bpf
        .program_mut(prog_name)
        .ok_or_else(|| io::Error::other(format!("missing cgroup program {prog_name}")))?
        .try_into()
        .map_err(map_err)?;
    prog.load()
        .map_err(|err| io::Error::other(format!("verify {prog_name}: {err}")))?;
    let link_id = prog
        .attach(fd, CgroupAttachMode::Single)
        .or_else(|_| prog.attach(fd, CgroupAttachMode::AllowMultiple))
        .map_err(|err| io::Error::other(format!("attach {prog_name}: {err}")))?;
    if let Ok(link) = prog.take_link(link_id) {
        std::mem::forget(link);
    }
    Ok(())
}

fn populate_cgroup_policies(
    bpf: &mut Ebpf,
    config: &EbpfConfig,
    uid_policy: &ResolvedUidPolicy,
    platform: &dyn Platform,
) -> io::Result<u32> {
    let mut flags = populate_uid_policy_map(
        bpf.map_mut("cgroup_uid_policy"),
        uid_policy,
        CGROUP_FLAG_UID_POLICY,
        CGROUP_FLAG_UID_DEFAULT_BYPASS,
    )?;
    flags |= populate_host_lpm_ips(
        bpf,
        "cgroup_host_ipv4",
        "cgroup_host_ipv6",
        platform,
        CGROUP_FLAG_HOST_IPV4,
        CGROUP_FLAG_HOST_IPV6,
    )?;
    let (mut b4, mut b6) = split_cidrs(&config.local.bypass_cidrs);
    if config.local.bypass_private_address {
        let (p4, p6) = split_cidrs(&private_bypass_networks());
        b4.extend(p4);
        b6.extend(p6);
    }
    let (r4, r6) = split_cidrs(&config.local_bypass_rule_set_cidrs);
    b4.extend(r4);
    b6.extend(r6);
    if !b4.is_empty() {
        flags |= CGROUP_FLAG_BYPASS_IPV4;
        insert_lpm4(bpf.map_mut("cgroup_bypass_ipv4"), &b4)?;
    }
    if !b6.is_empty() {
        flags |= CGROUP_FLAG_BYPASS_IPV6;
        insert_lpm6(bpf.map_mut("cgroup_bypass_ipv6"), &b6)?;
    }
    let (mut f4, mut f6) = split_cidrs(&config.local.bypass_exclude_cidrs);
    append_fakeip_splits(config, &mut f4, &mut f6);
    if !f4.is_empty() {
        flags |= CGROUP_FLAG_FORCE_INTERCEPT_IPV4;
        insert_lpm4(bpf.map_mut("cgroup_force4"), &f4)?;
    }
    if !f6.is_empty() {
        flags |= CGROUP_FLAG_FORCE_INTERCEPT_IPV6;
        insert_lpm6(bpf.map_mut("cgroup_force6"), &f6)?;
    }
    let ports = compile_port_actions(
        &config.local.bypass_ports,
        config.local.dns_mode,
        config.local.enable_tcp,
        config.local.enable_udp,
    );
    if !ports.is_empty() {
        flags |= CGROUP_FLAG_BYPASS_PORT;
        insert_port_actions(bpf.map_mut("cgroup_bypass_port"), &ports)?;
    }
    Ok(flags)
}

fn write_cgroup_control(bpf: &mut Ebpf, val: &CgroupControl) -> io::Result<()> {
    let map = bpf
        .map_mut("cgroup_control")
        .ok_or_else(|| io::Error::other("missing cgroup_control map"))?;
    let mut array = Array::<_, CgroupControl>::try_from(map).map_err(map_err)?;
    array.set(0, val, 0).map_err(map_err)
}
