use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::sync::lock;
use concord_config::ebpf as cfg;
use concord_platform::ebpf::{
    EbpfConfig, EbpfDnsMode, EbpfLocalConfig, EbpfPortRange, EbpfSharedConfig, EbpfUidRange,
    EbpfVpnServerBypassConfig,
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
        local: EbpfLocalConfig {
            enable: src.local.enable,
            dns_mode: map_dns_mode(src.local.dns_mode),
            ipv6: src.local.ipv6,
            enable_tcp: src.local.enable_tcp,
            enable_udp: src.local.enable_udp,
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
            bypass_ports: map_ports(&src.local.bypass_ports),
            bypass_cidrs: map_cidrs(&src.local.bypass_cidrs),
            bypass_exclude_cidrs: map_cidrs(&src.local.bypass_exclude_cidrs),
            vpn_server_bypass: EbpfVpnServerBypassConfig {
                enable: src.local.vpn_server_bypass.enable,
                vpn_interface_address: map_cidrs(
                    &src.local.vpn_server_bypass.vpn_interface_address,
                ),
                ports: map_ports(&src.local.vpn_server_bypass.ports),
                cidrs: map_cidrs(&src.local.vpn_server_bypass.cidrs),
            },
        },
        shared: EbpfSharedConfig {
            enable: src.shared.enable,
            interfaces: src.shared.interfaces.clone(),
            default_interface: src.shared.default_interface,
            dns_mode: map_dns_mode(src.shared.dns_mode),
            ipv6: src.shared.ipv6,
            bypass_private_address: src.shared.bypass_private_address,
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
        let cfg = to_platform_config(&applied.ebpf);
        let spec = listen_spec(&applied.general);
        let handler = Arc::new(self.shared.tunnel.clone());
        let excluded = self.ebpf_excluded_interfaces();
        match self
            .ebpf
            .reconcile(
                &cfg,
                &spec,
                handler,
                &self.shared.platform,
                &excluded,
                &self.shared.proxy_tasks.tasks(),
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
                self.spawn_ebpf_maintenance(applied.stop.child_token());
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

    fn spawn_ebpf_maintenance(&self, stop: CancellationToken) {
        let ebpf = Arc::clone(&self.ebpf);
        let platform = Arc::clone(&self.shared.platform);
        let excluded = self.ebpf_excluded_interfaces();
        let faults = Arc::clone(&self.faults);
        self.own.with_stop(stop.clone()).spawn(async move {
            let mut interval = tokio::time::interval(EBPF_MAINTENANCE_INTERVAL);
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = interval.tick() => {
                        let synced = ebpf.sync_network_state(&*platform, &excluded);
                        record_sync(&faults, synced);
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
