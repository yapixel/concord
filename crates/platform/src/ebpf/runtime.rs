use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::RawSocket;
use ipnetwork::IpNetwork;

use super::abi;
use super::android_uid;
use super::backend::{SelfBypassHandle, TcAttachment, TcBackend};
use super::cgroup::CgroupBackend;
use super::guard::{AndroidEgressGuard, VpnReadinessMonitor};
use super::icmp_reply::{ICMP_SHARED_REWRITE_HANDLE, ICMP_SHARED_TC_HANDLE, IcmpEchoResponder};
use super::netns::{DeliveryLink, NetNsWorker, bind_listeners_in_ns};
use super::shared_rewrite::SharedPacketRewriteBackend;
use super::{
    EbpfBundles, EbpfConfig, EbpfFakeIpIcmp, EbpfFlowMeta, EbpfLocalDataPlane, EbpfSharedDataPlane,
    EbpfSocketBundle,
};
use crate::Platform;

pub struct EbpfRuntime {
    config: EbpfConfig,
    tc_backend: Option<Arc<TcBackend>>,
    cgroup_backend: Option<Arc<CgroupBackend>>,
    shared_rewrite: Option<Arc<SharedPacketRewriteBackend>>,
    shared_rewrite_attached: Mutex<Vec<TcAttachment>>,
    icmp: Option<IcmpEchoResponder>,
    icmp_attached: Mutex<Vec<TcAttachment>>,
    netns: Option<NetNsWorker>,
    delivery: Mutex<Option<DeliveryLink>>,
    attached: Mutex<Vec<TcAttachment>>,
    guard: AndroidEgressGuard,
    preserve_guard: AtomicBool,
    stopped: AtomicBool,
    vpn_monitor: Mutex<VpnReadinessMonitor>,
    self_bypass: Vec<Arc<SelfBypassHandle>>,
}

struct StartupCleanup<'a> {
    tc_backend: Option<&'a TcBackend>,
    shared_rewrite: Option<&'a SharedPacketRewriteBackend>,
    netns: Option<&'a NetNsWorker>,
    guard: &'a AndroidEgressGuard,
    local_tc_active: bool,
    delivery: Option<DeliveryLink>,
    attached: Vec<TcAttachment>,
    shared_rewrite_attached: Vec<TcAttachment>,
    icmp_attached: Vec<TcAttachment>,
    preserve_guard: bool,
    armed: bool,
}

impl Drop for StartupCleanup<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(tc) = self.tc_backend {
            let _ = tc.disable();
        }
        if let Some(sr) = self.shared_rewrite {
            let _ = sr.disable();
        }
        if self.local_tc_active && !self.preserve_guard {
            self.guard.remove(true);
        }
        self.icmp_attached.clear();
        self.shared_rewrite_attached.clear();
        self.attached.clear();
        if let (Some(ns), Some(d)) = (self.netns, self.delivery.take()) {
            let _ = ns.teardown_delivery(d);
        }
        if let Some(ns) = self.netns {
            let _ = ns.shutdown();
        }
    }
}

impl EbpfRuntime {
    pub fn start(
        config: EbpfConfig,
        platform: &dyn Platform,
        excluded: &[String],
        preserve_guard_on_error: bool,
    ) -> io::Result<(Self, EbpfBundles)> {
        let loaded = load_planes(&config, platform)?;
        let flags = loaded.flags;
        let netns = loaded.netns;
        let tc_backend = loaded.tc_backend;
        let host_bundle = loaded.host_bundle;
        let cgroup_backend = loaded.cgroup_backend;
        let shared_rewrite = loaded.shared_rewrite;
        let icmp = loaded.icmp;

        let guard = AndroidEgressGuard::new(config.tag.clone(), flags.ipv6_enabled);
        let mut cleanup = StartupCleanup {
            tc_backend: tc_backend.as_deref(),
            shared_rewrite: shared_rewrite.as_deref(),
            netns: netns.as_ref(),
            guard: &guard,
            local_tc_active: flags.local_tc_active,
            delivery: None,
            attached: Vec::new(),
            shared_rewrite_attached: Vec::new(),
            icmp_attached: Vec::new(),
            preserve_guard: preserve_guard_on_error,
            armed: true,
        };

        let default_if = platform.default_interface();
        let local_if = flags
            .local_tc_active
            .then(|| default_if.as_ref().map(|i| i.name.as_ref().to_string()))
            .flatten();
        let shared_ifs = collect_shared_interfaces(&config, default_if.as_ref());
        let prio = tc_priority(&config);

        let netns_bundle = setup_tc_plane(
            &config,
            netns.as_ref(),
            tc_backend.as_ref(),
            local_if.as_deref(),
            &shared_ifs,
            prio,
            &mut cleanup,
        )?;
        attach_rewrite_and_icmp(
            shared_rewrite.as_deref(),
            icmp.as_ref(),
            local_if.as_deref(),
            &shared_ifs,
            prio,
            &mut cleanup,
        )?;

        if flags.local_tc_active {
            guard.sync(local_if.as_deref().unwrap_or(""), &config.local)?;
        }

        let mut self_bypass = Vec::new();
        if let Some(ref tc) = tc_backend {
            self_bypass.push(tc.self_bypass());
        }
        if let Some(ref cg) = cgroup_backend {
            self_bypass.push(cg.self_bypass());
        }
        let mut vpn_monitor = VpnReadinessMonitor::new(config.local.vpn_server_bypass.clone());
        if flags.local_tc_active
            && config.local.vpn_server_bypass.enable
            && let Some(ref tc) = tc_backend
        {
            let ready = vpn_monitor.sample(excluded);
            let _ = tc.set_vpn_ready(ready);
        }

        cleanup.armed = false;
        let delivery = cleanup.delivery.take();
        let attached = std::mem::take(&mut cleanup.attached);
        let shared_rewrite_attached = std::mem::take(&mut cleanup.shared_rewrite_attached);
        let icmp_attached = std::mem::take(&mut cleanup.icmp_attached);
        drop(cleanup);

        Ok((
            EbpfRuntime {
                config,
                tc_backend,
                cgroup_backend,
                shared_rewrite,
                shared_rewrite_attached: Mutex::new(shared_rewrite_attached),
                icmp,
                icmp_attached: Mutex::new(icmp_attached),
                netns,
                delivery: Mutex::new(delivery),
                attached: Mutex::new(attached),
                guard,
                preserve_guard: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                vpn_monitor: Mutex::new(vpn_monitor),
                self_bypass,
            },
            EbpfBundles {
                netns: netns_bundle,
                host: host_bundle,
            },
        ))
    }

    pub fn preserve_guard(&self) {
        self.preserve_guard.store(true, Ordering::Release);
    }

    pub fn stop_preserving_guard(&self) {
        self.preserve_guard();
        self.shutdown_inner();
    }

    pub fn bind_reply_udp(
        &self,
        from: SocketAddr,
        to: SocketAddr,
    ) -> io::Result<std::net::UdpSocket> {
        let Some(ref ns) = self.netns else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no isolated netns active for reply socket",
            ));
        };
        ns.bind_foreign_udp(from, to, self.config.udp_fragment)
    }

    pub fn bind_host_reply_udp(
        &self,
        original_dst: SocketAddr,
        client: SocketAddr,
    ) -> io::Result<std::net::UdpSocket> {
        let token_src = self
            .shared_rewrite
            .as_ref()
            .and_then(|sr| sr.reply_token_for(original_dst, client))
            .or_else(|| {
                self.cgroup_backend
                    .as_ref()
                    .map(|cg| cg.reply_token_for(original_dst, client))
            })
            .unwrap_or(original_dst);
        crate::bind_foreign_udp_with_fragment(token_src, client, self.config.udp_fragment)
    }

    pub fn lookup_tcp_meta(&self, src: SocketAddr, dst: SocketAddr) -> Option<EbpfFlowMeta> {
        self.tc_backend
            .as_ref()?
            .lookup_assignment(abi::PROTO_TCP, src, dst, 0, true)
            .map(|val| EbpfFlowMeta {
                socket_cookie: val.socket_cookie,
                interface_index: val.interface_index,
                shared: val.path == abi::TC_PATH_SHARED,
                source_mac: (val.source_mac_valid != 0).then_some(val.source_mac),
            })
    }

    pub fn lookup_udp_meta(&self, src: SocketAddr, dst: SocketAddr) -> Option<EbpfFlowMeta> {
        self.tc_backend
            .as_ref()?
            .lookup_assignment(abi::PROTO_UDP, src, dst, 0, false)
            .map(|val| EbpfFlowMeta {
                socket_cookie: val.socket_cookie,
                interface_index: val.interface_index,
                shared: val.path == abi::TC_PATH_SHARED,
                source_mac: (val.source_mac_valid != 0).then_some(val.source_mac),
            })
    }

    pub fn lookup_host_tcp_flow(
        &self,
        client: SocketAddr,
        token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        if let Some(ref sr) = self.shared_rewrite
            && sr.is_token_dst(token_dst)
        {
            return sr.lookup_flow(abi::PROTO_TCP, client, token_dst);
        }
        if let Some(ref cg) = self.cgroup_backend
            && cg.is_redirect_token(token_dst)
        {
            return cg.lookup_tcp_flow(token_dst);
        }
        None
    }

    pub fn lookup_host_udp_flow(
        &self,
        client: SocketAddr,
        token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        if let Some(ref sr) = self.shared_rewrite
            && sr.is_token_dst(token_dst)
        {
            return sr.lookup_flow(abi::PROTO_UDP, client, token_dst);
        }
        if let Some(ref cg) = self.cgroup_backend
            && cg.is_redirect_token(token_dst)
        {
            return cg.lookup_udp_flow(client, token_dst);
        }
        None
    }

    pub fn is_udp_shared(&self, src: SocketAddr, dst: SocketAddr) -> bool {
        if let Some(meta) = self.lookup_udp_meta(src, dst) {
            return meta.shared;
        }
        self.shared_rewrite
            .as_ref()
            .is_some_and(|sr| sr.reply_token_for(dst, src).is_some())
    }

    /// Fails when an interface could not be attached, which leaves its traffic unintercepted.
    pub fn sync_network_state(
        &self,
        platform: &dyn Platform,
        excluded: &[String],
    ) -> io::Result<()> {
        let local_tc_active = self.config.local.enable
            && self.config.local.data_plane == EbpfLocalDataPlane::SocketAssign;
        let default_if = platform.default_interface();
        let local_if = local_tc_active
            .then(|| default_if.as_ref().map(|i| i.name.as_ref().to_string()))
            .flatten();
        let shared_ifs = collect_shared_interfaces(&self.config, default_if.as_ref());
        let prio = tc_priority(&self.config);
        let mut attach = Ok(());

        if let Some(ref tc) = self.tc_backend {
            let tc_shared_ifs = if self.config.shared.enable
                && self.config.shared.data_plane == EbpfSharedDataPlane::SocketAssign
            {
                shared_ifs.clone()
            } else {
                Vec::new()
            };
            let redirect_name = concord_common::sync::lock(&self.delivery)
                .as_ref()
                .map(|d| d.redirect_name.clone());
            if let Ok(specs) = TcBackend::build_host_attach_specs(
                local_if.as_deref(),
                &tc_shared_ifs,
                redirect_name.as_deref(),
                prio,
            ) {
                let mut attached = concord_common::sync::lock(&self.attached);
                attach = tc.reconcile_attachments(&mut attached, &specs);
            }
            if local_tc_active && self.config.local.vpn_server_bypass.enable {
                let ready = concord_common::sync::lock(&self.vpn_monitor).sample(excluded);
                if let Err(err) = tc.set_vpn_ready(ready) {
                    tracing::warn!("eBPF VPN server bypass gate update failed: {err}");
                }
            }
            tc.sweep_idle();
        }

        if let Some(ref sr) = self.shared_rewrite
            && let Ok(specs) = SharedPacketRewriteBackend::build_attach_specs(&shared_ifs, prio)
        {
            let mut sr_att = concord_common::sync::lock(&self.shared_rewrite_attached);
            if let Err(err) = sr.reconcile_attachments(&mut sr_att, &specs) {
                attach = attach.and(Err(err));
            }
        }

        if let Some(ref icmp_mod) = self.icmp
            && let Ok(icmp_specs) =
                icmp_mod.build_attach_specs(local_if.as_deref(), &shared_ifs, prio)
        {
            let mut icmp_att = concord_common::sync::lock(&self.icmp_attached);
            if let Err(err) = icmp_mod.reconcile_attachments(&mut icmp_att, &icmp_specs) {
                tracing::warn!("eBPF ICMP echo reply attach update failed: {err}");
            }
        }
        if local_tc_active
            && let Err(err) = self
                .guard
                .sync(local_if.as_deref().unwrap_or(""), &self.config.local)
        {
            tracing::warn!("eBPF android egress guard sync failed (keeping active guard): {err}");
        }
        attach
    }

    pub fn update_bypass_rule_sets(
        &self,
        local_cidrs: &[IpNetwork],
        shared_cidrs: &[IpNetwork],
    ) -> io::Result<()> {
        if let Some(ref tc) = self.tc_backend {
            tc.update_bypass_rule_sets(local_cidrs, shared_cidrs)?;
        }
        if let Some(ref cg) = self.cgroup_backend {
            cg.update_bypass_rule_sets(local_cidrs)?;
        }
        if let Some(ref sr) = self.shared_rewrite {
            sr.update_bypass_rule_sets(shared_cidrs)?;
        }
        Ok(())
    }

    pub fn self_bypass_hook(&self) -> Arc<dyn Fn(RawSocket) + Send + Sync> {
        let handles = self.self_bypass.clone();
        Arc::new(move |raw| {
            for handle in &handles {
                handle.register_socket(raw);
            }
        })
    }

    /// Detaches now, even while replies still hold the runtime; a later drop does nothing.
    pub fn stop(&self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ref tc) = self.tc_backend {
            let _ = tc.disable();
        }
        if let Some(ref sr) = self.shared_rewrite {
            let _ = sr.disable();
        }
        concord_common::sync::lock(&self.icmp_attached).clear();
        concord_common::sync::lock(&self.shared_rewrite_attached).clear();
        concord_common::sync::lock(&self.attached).clear();
        let delivery = concord_common::sync::lock(&self.delivery).take();
        if let (Some(ns), Some(d)) = (self.netns.as_ref(), delivery) {
            let _ = ns.teardown_delivery(d);
        }
        let local_tc_active = self.config.local.enable
            && self.config.local.data_plane == EbpfLocalDataPlane::SocketAssign;
        if local_tc_active && !self.preserve_guard.load(Ordering::Acquire) {
            self.guard.remove(false);
        }
        if let Some(ref ns) = self.netns {
            let _ = ns.shutdown();
        }
    }
}

impl Drop for EbpfRuntime {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

struct PlaneFlags {
    needs_tc: bool,
    needs_cgroup: bool,
    needs_shared_rewrite: bool,
    ipv6_enabled: bool,
    local_tc_active: bool,
}

impl PlaneFlags {
    fn from_config(config: &EbpfConfig) -> Self {
        let local_tc_active =
            config.local.enable && config.local.data_plane == EbpfLocalDataPlane::SocketAssign;
        let shared_tc =
            config.shared.enable && config.shared.data_plane == EbpfSharedDataPlane::SocketAssign;
        PlaneFlags {
            needs_tc: local_tc_active || shared_tc,
            needs_cgroup: config.local.enable
                && config.local.data_plane == EbpfLocalDataPlane::Cgroup,
            needs_shared_rewrite: config.shared.enable
                && config.shared.data_plane == EbpfSharedDataPlane::PacketRewrite,
            ipv6_enabled: config.local.ipv6 || config.shared.ipv6,
            local_tc_active,
        }
    }
}

struct LoadedPlanes {
    flags: PlaneFlags,
    netns: Option<NetNsWorker>,
    tc_backend: Option<Arc<TcBackend>>,
    host_bundle: Option<EbpfSocketBundle>,
    cgroup_backend: Option<Arc<CgroupBackend>>,
    shared_rewrite: Option<Arc<SharedPacketRewriteBackend>>,
    icmp: Option<IcmpEchoResponder>,
}

fn load_planes(config: &EbpfConfig, platform: &dyn Platform) -> io::Result<LoadedPlanes> {
    let uid_policy = android_uid::resolve_local_uid_policy(&config.local)?;
    let flags = PlaneFlags::from_config(config);
    let netns = flags.needs_tc.then(NetNsWorker::spawn).transpose()?;
    let tc_backend = load_tc_backend(config, &uid_policy, platform, flags.needs_tc)?;
    let host_bundle = (flags.needs_cgroup || flags.needs_shared_rewrite)
        .then(|| bind_listeners_in_ns(flags.ipv6_enabled, config.udp_fragment))
        .transpose()?;
    let port = host_bundle.as_ref().map_or(0, |b| b.listener_port);
    let cgroup_backend = flags
        .needs_cgroup
        .then(|| CgroupBackend::load(config, &uid_policy, platform, port).map(Arc::new))
        .transpose()?;
    let shared_rewrite = flags
        .needs_shared_rewrite
        .then(|| SharedPacketRewriteBackend::load(config, platform, port).map(Arc::new))
        .transpose()?;
    let icmp = load_icmp_responder(config, flags.needs_shared_rewrite)?;
    Ok(LoadedPlanes {
        flags,
        netns,
        tc_backend,
        host_bundle,
        cgroup_backend,
        shared_rewrite,
        icmp,
    })
}

fn load_tc_backend(
    config: &EbpfConfig,
    uid_policy: &android_uid::ResolvedUidPolicy,
    platform: &dyn Platform,
    needs_tc: bool,
) -> io::Result<Option<Arc<TcBackend>>> {
    if !needs_tc {
        return Ok(None);
    }
    let mut tc_cfg = config.clone();
    if tc_cfg.local.enable && tc_cfg.local.data_plane != EbpfLocalDataPlane::SocketAssign {
        tc_cfg.local.enable = false;
    }
    if tc_cfg.shared.enable && tc_cfg.shared.data_plane != EbpfSharedDataPlane::SocketAssign {
        tc_cfg.shared.enable = false;
    }
    Ok(Some(Arc::new(TcBackend::load(
        &tc_cfg, uid_policy, platform,
    )?)))
}

fn load_icmp_responder(
    config: &EbpfConfig,
    needs_shared_rewrite: bool,
) -> io::Result<Option<IcmpEchoResponder>> {
    if config.fakeip_icmp != EbpfFakeIpIcmp::Reply {
        return Ok(None);
    }
    let handle = if needs_shared_rewrite {
        ICMP_SHARED_REWRITE_HANDLE
    } else {
        ICMP_SHARED_TC_HANDLE
    };
    IcmpEchoResponder::load(config, handle)
}

fn setup_tc_plane(
    config: &EbpfConfig,
    netns: Option<&NetNsWorker>,
    tc_backend: Option<&Arc<TcBackend>>,
    local_if: Option<&str>,
    shared_ifs: &[String],
    prio: u16,
    cleanup: &mut StartupCleanup<'_>,
) -> io::Result<Option<EbpfSocketBundle>> {
    let (Some(ns), Some(tc)) = (netns, tc_backend) else {
        return Ok(None);
    };
    let ipv6_enabled = config.local.ipv6 || config.shared.ipv6;
    let bundle = ns.bind_listeners(ipv6_enabled, config.udp_fragment)?;
    tc.set_listener_port(bundle.listener_port)?;
    tc.register_tcp_listener(false, &bundle.tcp_v4)?;
    if let Some(ref tcp6) = bundle.tcp_v6 {
        tc.register_tcp_listener(true, tcp6)?;
    }
    let tc_shared_ifs =
        if config.shared.enable && config.shared.data_plane == EbpfSharedDataPlane::SocketAssign {
            shared_ifs.to_vec()
        } else {
            Vec::new()
        };
    let mut reply_targets: Vec<String> = Vec::new();
    if let Some(iface) = local_if {
        reply_targets.push(iface.to_string());
    }
    reply_targets.extend(tc_shared_ifs.iter().cloned());

    let delivery = ns.setup_isolated_delivery(ipv6_enabled, &reply_targets)?;
    let delivery_name = delivery.delivery_name.clone();
    let redirect_name = delivery.redirect_name.clone();
    let redirect_ifindex = delivery.redirect_ifindex;
    let delivery_mac = delivery.delivery_mac;
    cleanup.delivery = Some(delivery);

    let tc_for_ns = Arc::clone(tc);
    ns.run_in_priv_ns(move || tc_for_ns.attach_delivery_in_current_ns(&delivery_name, prio))?;
    tc.set_delivery_target(redirect_ifindex, delivery_mac)?;
    tc.enable()?;

    let specs =
        TcBackend::build_host_attach_specs(local_if, &tc_shared_ifs, Some(&redirect_name), prio)?;
    tc.reconcile_attachments(&mut cleanup.attached, &specs)?;
    Ok(Some(bundle))
}

fn attach_rewrite_and_icmp(
    shared_rewrite: Option<&SharedPacketRewriteBackend>,
    icmp: Option<&IcmpEchoResponder>,
    local_if: Option<&str>,
    shared_ifs: &[String],
    prio: u16,
    cleanup: &mut StartupCleanup<'_>,
) -> io::Result<()> {
    if let Some(sr) = shared_rewrite {
        let specs = SharedPacketRewriteBackend::build_attach_specs(shared_ifs, prio)?;
        sr.reconcile_attachments(&mut cleanup.shared_rewrite_attached, &specs)?;
    }
    if let Some(icmp_mod) = icmp {
        let icmp_specs = icmp_mod.build_attach_specs(local_if, shared_ifs, prio)?;
        icmp_mod.reconcile_attachments(&mut cleanup.icmp_attached, &icmp_specs)?;
    }
    Ok(())
}

fn tc_priority(config: &EbpfConfig) -> u16 {
    if config.tc_priority != 0 {
        config.tc_priority
    } else if cfg!(target_os = "android") {
        2
    } else {
        1
    }
}

fn collect_shared_interfaces(
    config: &EbpfConfig,
    default_if: Option<&crate::InterfaceInfo>,
) -> Vec<String> {
    if !config.shared.enable {
        return Vec::new();
    }
    let mut out = config.shared.interfaces.clone();
    if config.shared.default_interface
        && let Some(def) = default_if
        && !out.iter().any(|existing| existing == def.name.as_ref())
    {
        out.push(def.name.as_ref().to_string());
    }
    out
}
