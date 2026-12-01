#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size ABI IP address arrays verified against AF_INET/AF_INET6"
)]

use std::collections::HashMap as StdHashMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, RawFd};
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

const BPF_CMD_PROG_ATTACH: libc::c_long = 8;
const BPF_CMD_PROG_DETACH: libc::c_long = 9;
const BPF_CMD_PROG_QUERY: libc::c_long = 18;
const BPF_FLAG_ALLOW_MULTI: u32 = 2;

const ATTACH_INET4_CONNECT: u32 = 10;
const ATTACH_INET6_CONNECT: u32 = 11;
const ATTACH_UDP4_SENDMSG: u32 = 14;
const ATTACH_UDP6_SENDMSG: u32 = 15;
const ATTACH_UDP4_RECVMSG: u32 = 19;
const ATTACH_UDP6_RECVMSG: u32 = 20;
const ATTACH_INET4_GETPEERNAME: u32 = 29;
const ATTACH_INET6_GETPEERNAME: u32 = 30;
const ATTACH_INET_SOCK_RELEASE: u32 = 34;

#[repr(C)]
struct BpfProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
}

#[repr(C)]
struct BpfProgQueryAttr {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    prog_attach_flags: u64,
}

struct LegacyCgroupAttachment {
    attach_type: u32,
    prog_fd: RawFd,
}

pub(crate) struct CgroupBackend {
    bpf: Mutex<Ebpf>,
    self_bypass: Arc<SelfBypassHandle>,
    control: Mutex<CgroupControl>,
    bypass_sync: Mutex<ScopeBypassSync>,
    udp_reply_tokens: Mutex<StdHashMap<(SocketAddr, SocketAddr), SocketAddr>>,
    cgroup_path: PathBuf,
    cgroup_dir: File,
    legacy_attachments: Vec<LegacyCgroupAttachment>,
    variant: CgroupVariant,
}

impl Drop for CgroupBackend {
    fn drop(&mut self) {
        let cgroup_fd = self.cgroup_dir.as_raw_fd();
        for att in self.legacy_attachments.drain(..) {
            let _ = bpf_prog_detach(cgroup_fd, att.prog_fd, att.attach_type);
        }
    }
}

impl CgroupBackend {
    pub(crate) fn load(
        config: &EbpfConfig,
        uid_policy: &ResolvedUidPolicy,
        platform: &dyn Platform,
        listener_port: u16,
    ) -> io::Result<Self> {
        let cgroup_path = resolve_cgroup_mount_path(&config.local.cgroup_path)?;
        let _ = File::open(&cgroup_path).map_err(|err| {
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
                Ok(mut backend) => match backend.attach_programs(config) {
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
            cgroup_dir: dir_handle,
            legacy_attachments: Vec::new(),
            variant,
        })
    }

    fn attach_programs(&mut self, config: &EbpfConfig) -> io::Result<()> {
        let cgroup_fd = self.cgroup_dir.as_raw_fd();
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

        let mut required = vec![
            (conn4_name, ATTACH_INET4_CONNECT),
            (conn6_name, ATTACH_INET6_CONNECT),
        ];
        if config.local.enable_udp {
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
            required.extend([
                ("sb_ebpf_udp4_cookie", ATTACH_UDP4_SENDMSG),
                ("sb_ebpf_urcv4_c", ATTACH_UDP4_RECVMSG),
                (send6, ATTACH_UDP6_SENDMSG),
                (recv6, ATTACH_UDP6_RECVMSG),
            ]);
        }

        let mut legacy = Vec::new();
        {
            let mut bpf = lock(&self.bpf);
            let borrowed_cg = self.cgroup_dir.as_fd();
            for (name, attach_type) in required {
                if let Some(att) =
                    attach_sock_addr(&mut bpf, name, borrowed_cg, cgroup_fd, attach_type)?
                {
                    legacy.push(att);
                }
            }
            if let Some(prog) = bpf.program_mut("sb_ebpf_rel_cookie") {
                let sock: &mut CgroupSock = prog.try_into().map_err(map_err)?;
                sock.load().map_err(map_err)?;
                let prog_fd = sock.fd().map_err(map_err)?.as_fd().as_raw_fd();
                match sock.attach(borrowed_cg, CgroupAttachMode::Single) {
                    Ok(link_id) => {
                        if let Ok(link) = sock.take_link(link_id) {
                            std::mem::forget(link);
                        }
                    }
                    Err(link_err) => {
                        legacy_attach_fd(
                            "sb_ebpf_rel_cookie",
                            cgroup_fd,
                            prog_fd,
                            ATTACH_INET_SOCK_RELEASE,
                            &link_err,
                        )?;
                        legacy.push(LegacyCgroupAttachment {
                            attach_type: ATTACH_INET_SOCK_RELEASE,
                            prog_fd,
                        });
                    }
                }
            }
            for (peer_name, attach_type) in [
                ("sb_ebpf_peer4_c", ATTACH_INET4_GETPEERNAME),
                (
                    if ipv6 {
                        "sb_ebpf_peer6_c"
                    } else {
                        "sb_ebpf_peer6_mapped_c"
                    },
                    ATTACH_INET6_GETPEERNAME,
                ),
            ] {
                match attach_sock_addr(&mut bpf, peer_name, borrowed_cg, cgroup_fd, attach_type) {
                    Ok(Some(att)) => legacy.push(att),
                    Ok(None) => {}
                    Err(err) => {
                        tracing::debug!(
                            "optional cgroup getpeername '{peer_name}' unavailable: {err}"
                        );
                    }
                }
            }
        }
        self.legacy_attachments = legacy;
        tracing::info!(
            "attached cgroup eBPF backend at {} (variant {:?}, legacy={})",
            self.cgroup_path.display(),
            self.variant,
            !self.legacy_attachments.is_empty()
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
    cgroup_fd: RawFd,
    attach_type: u32,
) -> io::Result<Option<LegacyCgroupAttachment>> {
    let prog: &mut CgroupSockAddr = bpf
        .program_mut(prog_name)
        .ok_or_else(|| io::Error::other(format!("missing cgroup program {prog_name}")))?
        .try_into()
        .map_err(map_err)?;
    prog.load()
        .map_err(|err| io::Error::other(format!("verify {prog_name}: {err}")))?;
    let prog_fd = prog.fd().map_err(map_err)?.as_fd().as_raw_fd();
    match prog.attach(fd, CgroupAttachMode::Single) {
        Ok(link_id) => {
            if let Ok(link) = prog.take_link(link_id) {
                std::mem::forget(link);
            }
            Ok(None)
        }
        Err(link_err) => {
            legacy_attach_fd(prog_name, cgroup_fd, prog_fd, attach_type, &link_err)?;
            Ok(Some(LegacyCgroupAttachment {
                attach_type,
                prog_fd,
            }))
        }
    }
}

fn legacy_attach_fd(
    prog_name: &str,
    cgroup_fd: RawFd,
    prog_fd: RawFd,
    attach_type: u32,
    link_err: &aya::programs::ProgramError,
) -> io::Result<()> {
    match bpf_prog_attach(cgroup_fd, prog_fd, attach_type, BPF_FLAG_ALLOW_MULTI) {
        Ok(()) => Ok(()),
        Err(multi_err) => {
            // Only fall back to unflagged BPF_PROG_ATTACH when this target cgroup hook is empty,
            // never clobbering an existing foreign owner (such as Android netd on cgroup root).
            if matches!(bpf_prog_query_count(cgroup_fd, attach_type), Ok(0))
                && bpf_prog_attach(cgroup_fd, prog_fd, attach_type, 0).is_ok()
            {
                return Ok(());
            }
            Err(io::Error::other(format!(
                "attach {prog_name}: bpf_link_create failed ({link_err:?}); legacy BPF_PROG_ATTACH failed ({multi_err})"
            )))
        }
    }
}

fn bpf_prog_attach(
    cgroup_fd: RawFd,
    prog_fd: RawFd,
    attach_type: u32,
    flags: u32,
) -> io::Result<()> {
    let mut attr = BpfProgAttachAttr {
        target_fd: u32::try_from(cgroup_fd).unwrap_or(0),
        attach_bpf_fd: u32::try_from(prog_fd).unwrap_or(0),
        attach_type,
        attach_flags: flags,
        replace_bpf_fd: 0,
    };
    // SAFETY: `attr` is a valid `BPF_PROG_ATTACH` attribute struct for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_CMD_PROG_ATTACH,
            &mut attr,
            std::mem::size_of::<BpfProgAttachAttr>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn bpf_prog_detach(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> io::Result<()> {
    let mut attr = BpfProgAttachAttr {
        target_fd: u32::try_from(cgroup_fd).unwrap_or(0),
        attach_bpf_fd: u32::try_from(prog_fd).unwrap_or(0),
        attach_type,
        attach_flags: 0,
        replace_bpf_fd: 0,
    };
    // SAFETY: `attr` is a valid `BPF_PROG_DETACH` attribute struct for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_CMD_PROG_DETACH,
            &mut attr,
            std::mem::size_of::<BpfProgAttachAttr>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn bpf_prog_query_count(cgroup_fd: RawFd, attach_type: u32) -> io::Result<u32> {
    let mut attr = BpfProgQueryAttr {
        target_fd: u32::try_from(cgroup_fd).unwrap_or(0),
        attach_type,
        query_flags: 0,
        attach_flags: 0,
        prog_ids: 0,
        prog_cnt: 0,
        prog_attach_flags: 0,
    };
    // SAFETY: `attr` is a valid `BPF_PROG_QUERY` attribute struct for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_CMD_PROG_QUERY,
            &mut attr,
            std::mem::size_of::<BpfProgQueryAttr>(),
        )
    };
    if rc == 0 {
        Ok(attr.prog_cnt)
    } else {
        Err(io::Error::last_os_error())
    }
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
