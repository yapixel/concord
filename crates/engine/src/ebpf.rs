use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::sync::lock;
use concord_config::ebpf as cfg;
use concord_platform::ebpf::{
    EbpfConfig, EbpfDnsMode, EbpfFakeIpIcmp, EbpfLocalConfig, EbpfLocalDataPlane, EbpfPortRange,
    EbpfSharedConfig, EbpfSharedDataPlane, EbpfUidRange, EbpfVpnServerBypassConfig,
};
use ipnetwork::IpNetwork;
use tokio_util::sync::CancellationToken;

use crate::apply::{Applied, listen_spec};
use crate::engine::Engine;
use crate::faults::{Faults, Service, ServiceFault};

const EBPF_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn to_platform_config(src: &cfg::EbpfConfig) -> EbpfConfig {
    EbpfConfig {
        enable: src.enable,
        tag: src.tag.clone(),
        tc_priority: src.tc_priority,
        udp_timeout_secs: src.udp_timeout_secs,
        udp_fragment: src.udp_fragment,
        fakeip_icmp: map_fakeip_icmp(src.fakeip_icmp),
        fake_ip_v4: None,
        fake_ip_v6: None,
        local_bypass_rule_set_cidrs: Vec::new(),
        shared_bypass_rule_set_cidrs: Vec::new(),
        local: EbpfLocalConfig {
            enable: src.local.enable,
            data_plane: map_local_dp(src.local.data_plane),
            cgroup_path: src.local.cgroup_path.clone(),
            dns_mode: map_dns_mode(src.local.dns_mode),
            ipv6: src.local.ipv6,
            enable_tcp: src.local.enable_tcp,
            enable_udp: src.local.enable_udp,
            bypass_private_address: src.local.bypass_private_address,
            bypass_rule_set: src.local.bypass_rule_set.clone(),
            include_uid: src
                .local
                .include_uid
                .iter()
                .map(|r| EbpfUidRange {
                    start: r.start,
                    end: r.end,
                })
                .collect(),
            exclude_uid: src
                .local
                .exclude_uid
                .iter()
                .map(|r| EbpfUidRange {
                    start: r.start,
                    end: r.end,
                })
                .collect(),
            include_android_user: src.local.include_android_user.clone(),
            include_package: src.local.include_package.clone(),
            exclude_package: src.local.exclude_package.clone(),
            bypass_ports: map_ports(&src.local.bypass_ports),
            bypass_cidrs: map_cidrs(&src.local.bypass_cidrs),
            bypass_exclude_cidrs: map_cidrs(&src.local.bypass_exclude_cidrs),
            vpn_server_bypass: EbpfVpnServerBypassConfig {
                enable: src.local.vpn_server_bypass.enable,
                enable_tcp: src.local.vpn_server_bypass.enable_tcp,
                enable_udp: src.local.vpn_server_bypass.enable_udp,
                vpn_interface_address: map_cidrs(
                    &src.local.vpn_server_bypass.vpn_interface_address,
                ),
                ports: map_ports(&src.local.vpn_server_bypass.ports),
                cidrs: map_cidrs(&src.local.vpn_server_bypass.cidrs),
            },
        },
        shared: EbpfSharedConfig {
            enable: src.shared.enable,
            data_plane: map_shared_dp(src.shared.data_plane),
            interfaces: src.shared.interfaces.clone(),
            default_interface: src.shared.default_interface,
            dns_mode: map_dns_mode(src.shared.dns_mode),
            ipv6: src.shared.ipv6,
            bypass_private_address: src.shared.bypass_private_address,
            bypass_rule_set: src.shared.bypass_rule_set.clone(),
            include_source_cidr: map_cidrs(&src.shared.include_source_cidr),
            exclude_source_cidr: map_cidrs(&src.shared.exclude_source_cidr),
            include_mac_address: src.shared.include_mac_address.clone(),
            exclude_mac_address: src.shared.exclude_mac_address.clone(),
            bypass_ports: map_ports(&src.shared.bypass_ports),
            bypass_cidrs: map_cidrs(&src.shared.bypass_cidrs),
            bypass_exclude_cidrs: map_cidrs(&src.shared.bypass_exclude_cidrs),
        },
    }
}

fn map_local_dp(dp: cfg::EbpfLocalDataPlane) -> EbpfLocalDataPlane {
    match dp {
        cfg::EbpfLocalDataPlane::Cgroup => EbpfLocalDataPlane::Cgroup,
        cfg::EbpfLocalDataPlane::SocketAssign => EbpfLocalDataPlane::SocketAssign,
    }
}

fn map_shared_dp(dp: cfg::EbpfSharedDataPlane) -> EbpfSharedDataPlane {
    match dp {
        cfg::EbpfSharedDataPlane::PacketRewrite => EbpfSharedDataPlane::PacketRewrite,
        cfg::EbpfSharedDataPlane::SocketAssign => EbpfSharedDataPlane::SocketAssign,
    }
}

fn map_fakeip_icmp(mode: cfg::EbpfFakeIpIcmp) -> EbpfFakeIpIcmp {
    match mode {
        cfg::EbpfFakeIpIcmp::Off => EbpfFakeIpIcmp::Off,
        cfg::EbpfFakeIpIcmp::Reply => EbpfFakeIpIcmp::Reply,
    }
}

fn map_dns_mode(m: cfg::EbpfDnsMode) -> EbpfDnsMode {
    match m {
        cfg::EbpfDnsMode::Hijack => EbpfDnsMode::Hijack,
        cfg::EbpfDnsMode::RespectPolicy => EbpfDnsMode::RespectPolicy,
        cfg::EbpfDnsMode::Off => EbpfDnsMode::Off,
    }
}

fn map_ports(ports: &[cfg::EbpfPortRange]) -> Vec<EbpfPortRange> {
    ports
        .iter()
        .map(|p| EbpfPortRange {
            start: p.start,
            end: p.end,
        })
        .collect()
}

fn map_cidrs(cidrs: &[concord_config::net::IpCidr]) -> Vec<IpNetwork> {
    cidrs
        .iter()
        .filter_map(|c| IpNetwork::new(c.addr, c.prefix).ok())
        .collect()
}

impl Engine {
    pub(crate) async fn reconcile_ebpf(&self, applied: &Applied) {
        let mut cfg = to_platform_config(&applied.ebpf);
        self.populate_ebpf_runtime_inputs(&applied.ebpf, &mut cfg);
        let spec = listen_spec(&applied.general);
        let handler = Arc::new(self.shared.tunnel.clone());
        let dns_hijack: Option<Arc<dyn concord_common::dns_relay::DnsHijack>> =
            Some(Arc::new(crate::tun::TunnelDns(self.shared.tunnel.clone())));
        let excluded = self.ebpf_excluded_interfaces();
        match self
            .ebpf
            .reconcile(
                &cfg,
                &spec,
                handler,
                dns_hijack,
                concord_inbound::EbpfEnv {
                    platform: &self.shared.platform,
                    excluded: &excluded,
                    tasks: &self.shared.proxy_tasks.tasks(),
                },
            )
            .await
        {
            Ok(Some(runtime)) => {
                self.shared
                    .sockets
                    .set_self_bypass(Some(runtime.self_bypass_hook()));
                if let Some(rt) = self.shared.tunnel.runtime() {
                    rt.outbounds.reset_sessions();
                    rt.dns.reset_connections();
                }
                self.faults.set_ebpf(None);
                self.spawn_ebpf_maintenance(applied.stop.child_token(), applied.ebpf.clone());
            }
            Ok(None) => {
                self.shared.sockets.set_self_bypass(None);
                self.faults.set_ebpf(None);
            }
            Err(err) => {
                self.shared.sockets.set_self_bypass(None);
                let message = format!("Start eBPF inbound error: {err}");
                tracing::error!("{message}");
                self.faults.set_ebpf(Some(ServiceFault {
                    service: Service::Ebpf,
                    address: applied.ebpf.tag.clone(),
                    kind: err.kind(),
                    message,
                }));
            }
        }
    }

    fn populate_ebpf_runtime_inputs(&self, src: &cfg::EbpfConfig, dst: &mut EbpfConfig) {
        if let Some(rt) = self.shared.tunnel.runtime() {
            for (name, pool) in rt.dns.fake_ip_pools() {
                let net = pool.network();
                if let Ok(ip_net) = IpNetwork::new(net.addr, net.prefix) {
                    if name == "fake-ip.cache" {
                        dst.fake_ip_v4 = Some(ip_net);
                    } else {
                        dst.fake_ip_v6 = Some(ip_net);
                    }
                }
            }
        }
        let providers = self.shared.rule_providers.load_full();
        dst.local_bypass_rule_set_cidrs =
            extract_rule_set_cidrs(providers.as_deref(), &src.local.bypass_rule_set);
        dst.shared_bypass_rule_set_cidrs =
            extract_rule_set_cidrs(providers.as_deref(), &src.shared.bypass_rule_set);
    }

    fn spawn_ebpf_maintenance(&self, stop: CancellationToken, cfg_src: cfg::EbpfConfig) {
        let ebpf = Arc::clone(&self.ebpf);
        let platform = Arc::clone(&self.shared.platform);
        let excluded = self.ebpf_excluded_interfaces();
        let faults = Arc::clone(&self.faults);
        let providers = self.shared.rule_providers.load_full();
        let notify = providers.as_ref().map(|p| p.changed());
        let has_rule_sets =
            !cfg_src.local.bypass_rule_set.is_empty() || !cfg_src.shared.bypass_rule_set.is_empty();
        self.own.with_stop(stop.clone()).spawn(async move {
            let mut interval = tokio::time::interval(EBPF_MAINTENANCE_INTERVAL);
            let mut last_versions = rule_set_versions(providers.as_deref(), &cfg_src);
            let mut rule_sync_pending = false;
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = wait_rule_change(notify.as_ref()), if notify.is_some() && has_rule_sets => {
                        rule_sync_pending = true;
                    }
                    _ = interval.tick() => {
                        let synced = ebpf.sync_network_state(&*platform, &excluded);
                        record_sync(&faults, synced);
                    }
                }
                if has_rule_sets {
                    let cur_versions = rule_set_versions(providers.as_deref(), &cfg_src);
                    if rule_sync_pending || cur_versions != last_versions {
                        let local = extract_rule_set_cidrs(
                            providers.as_deref(),
                            &cfg_src.local.bypass_rule_set,
                        );
                        let shared = extract_rule_set_cidrs(
                            providers.as_deref(),
                            &cfg_src.shared.bypass_rule_set,
                        );
                        match ebpf.update_bypass_rule_sets(&local, &shared) {
                            Ok(()) => {
                                last_versions = cur_versions;
                                rule_sync_pending = false;
                            }
                            Err(err) => {
                                rule_sync_pending = true;
                                tracing::warn!("eBPF bypass-rule-set sync failed (will retry): {err}");
                            }
                        }
                    }
                }
            }
        });
    }

    pub(crate) fn note_ebpf_sync(&self, synced: Option<io::Result<()>>) {
        record_sync(&self.faults, synced);
    }

    pub(crate) fn ebpf_excluded_interfaces(&self) -> Vec<String> {
        let mut excluded = Vec::new();
        if let Some((ref tun, _, _)) = *lock(&self.tun_config)
            && !tun.device.is_empty()
        {
            excluded.push(tun.device.clone());
        }
        excluded
    }
}

/// A network change the runtime could not attach to leaves that interface's traffic direct,
/// so it is reported like a failed start until a later sync attaches it.
fn record_sync(faults: &Faults, synced: Option<io::Result<()>>) {
    match synced {
        None => {}
        Some(Ok(())) => faults.set_ebpf(None),
        Some(Err(err)) => {
            let message = format!("eBPF TC attach after a network change failed: {err}");
            tracing::warn!("{message}");
            faults.set_ebpf(Some(ServiceFault {
                service: Service::Ebpf,
                address: String::new(),
                kind: err.kind(),
                message,
            }));
        }
    }
}

async fn wait_rule_change(notify: Option<&Arc<tokio::sync::Notify>>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

fn rule_set_versions(
    providers: Option<&crate::resources::RuleProviders>,
    cfg: &cfg::EbpfConfig,
) -> (Vec<u64>, Vec<u64>) {
    let Some(providers) = providers else {
        return (Vec::new(), Vec::new());
    };
    let get = |names: &[String]| {
        names
            .iter()
            .map(|n| providers.get(n).map_or(0, |p| p.handle.version()))
            .collect()
    };
    (
        get(&cfg.local.bypass_rule_set),
        get(&cfg.shared.bypass_rule_set),
    )
}

fn extract_rule_set_cidrs(
    providers: Option<&crate::resources::RuleProviders>,
    names: &[String],
) -> Vec<IpNetwork> {
    let Some(providers) = providers else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in names {
        let Some(provider) = providers.get(name) else {
            continue;
        };
        let set = provider.handle.load();
        let Some(prefixes) = set.ip_cidr_prefixes() else {
            tracing::warn!(
                "ebpf bypass-rule-set '{name}' has behavior {:?}; only IP-CIDR rule sets populate eBPF bypass maps",
                provider.def.behavior
            );
            continue;
        };
        for (ip, prefix) in prefixes {
            if let Ok(net) = IpNetwork::new(ip, prefix) {
                out.push(net);
            }
        }
    }
    out
}
