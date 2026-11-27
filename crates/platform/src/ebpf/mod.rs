#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod abi;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod backend;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod guard;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netns;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod policy;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::RawSocket;
use ipnetwork::IpNetwork;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfDnsMode {
    #[default]
    Hijack,
    RespectPolicy,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfPortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfUidRange {
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfVpnServerBypassConfig {
    pub enable: bool,
    pub vpn_interface_address: Vec<IpNetwork>,
    pub ports: Vec<EbpfPortRange>,
    pub cidrs: Vec<IpNetwork>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfLocalConfig {
    pub enable: bool,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub include_uid: Vec<EbpfUidRange>,
    pub exclude_uid: Vec<EbpfUidRange>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpNetwork>,
    pub vpn_server_bypass: EbpfVpnServerBypassConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfSharedConfig {
    pub enable: bool,
    pub interfaces: Vec<String>,
    pub default_interface: bool,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub include_source_cidr: Vec<IpNetwork>,
    pub exclude_source_cidr: Vec<IpNetwork>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpNetwork>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfConfig {
    pub enable: bool,
    pub tag: String,
    pub tc_priority: u16,
    pub udp_timeout_secs: u64,
    pub local: EbpfLocalConfig,
    pub shared: EbpfSharedConfig,
}

#[derive(Clone, Debug)]
pub struct EbpfFlowMeta {
    pub socket_cookie: u64,
    pub interface_index: u32,
    pub shared: bool,
    pub source_mac: Option<[u8; 6]>,
}

pub struct EbpfSocketBundle {
    pub listener_port: u16,
    pub tcp_v4: std::net::TcpListener,
    pub tcp_v6: Option<std::net::TcpListener>,
    pub udp_v4: std::net::UdpSocket,
    pub udp_v6: Option<std::net::UdpSocket>,
}

/// Validates a Linux network interface name against the strict kernel IFNAMSIZ whitelist.
pub fn validate_iface_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 15 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name length: {name}"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid characters in interface name: {name}"),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use backend::SelfBypassHandle;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform_impl {
    use super::*;
    use crate::Platform;
    use backend::TcBackend;
    use guard::{AndroidEgressGuard, VpnReadinessMonitor};
    use netns::{DeliveryLink, NetNsWorker};
    use std::sync::Mutex;

    pub struct EbpfRuntime {
        config: EbpfConfig,
        backend: Arc<TcBackend>,
        netns: NetNsWorker,
        delivery: Mutex<Option<DeliveryLink>>,
        attached: Mutex<Vec<backend::TcAttachment>>,
        guard: AndroidEgressGuard,
        vpn_monitor: Mutex<VpnReadinessMonitor>,
        self_bypass: Arc<SelfBypassHandle>,
    }

    impl EbpfRuntime {
        pub fn start(
            config: EbpfConfig,
            platform: &dyn Platform,
        ) -> io::Result<(Self, EbpfSocketBundle)> {
            let netns = NetNsWorker::spawn()?;
            let backend = TcBackend::load(&config, platform)?;
            let bundle = netns.bind_listeners(config.local.ipv6 || config.shared.ipv6)?;
            backend.set_listener_port(bundle.listener_port)?;
            backend.register_tcp_listener(false, &bundle.tcp_v4)?;
            if let Some(ref tcp6) = bundle.tcp_v6 {
                backend.register_tcp_listener(true, tcp6)?;
            }

            let backend = Arc::new(backend);
            let default_if = platform.default_interface();
            let local_if = config
                .local
                .enable
                .then(|| default_if.as_ref().map(|i| i.name.as_ref().to_string()))
                .flatten();

            let shared_ifs = collect_shared_interfaces(&config, default_if.as_ref());
            let mut reply_targets: Vec<String> = Vec::new();
            if let Some(ref iface) = local_if {
                reply_targets.push(iface.clone());
            }
            reply_targets.extend(shared_ifs.iter().cloned());

            let ipv6_enabled = config.local.ipv6 || config.shared.ipv6;
            let prio = if config.tc_priority == 0 {
                default_tc_priority()
            } else {
                config.tc_priority
            };
            let delivery = netns.setup_isolated_delivery(ipv6_enabled, &reply_targets)?;
            let delivery_name = delivery.delivery_name.clone();
            let redirect_name = delivery.redirect_name.clone();
            let backend_for_ns = Arc::clone(&backend);
            netns.run_in_priv_ns(move || {
                backend_for_ns.attach_delivery_in_current_ns(&delivery_name, prio)
            })?;

            backend.set_delivery_target(delivery.redirect_ifindex, delivery.delivery_mac)?;
            backend.enable()?;

            let mut attached =
                backend.attach_host_interfaces(local_if.as_deref(), &shared_ifs, prio)?;
            attached.push(backend.attach_return_in_host_ns(&redirect_name, prio)?);

            let guard = AndroidEgressGuard::new(config.tag.clone(), ipv6_enabled);
            if config.local.enable
                && let Err(err) = guard.sync(local_if.as_deref().unwrap_or(""), &config.local)
            {
                guard.remove(true);
                drop(attached);
                drop(delivery);
                let _ = netns.shutdown();
                return Err(err);
            }

            let self_bypass = backend.self_bypass();
            let mut vpn_monitor = VpnReadinessMonitor::new(config.local.vpn_server_bypass.clone());
            let mut excluded: Vec<String> = Vec::new();
            if let Some(ref local) = local_if {
                // Physical default interface is not excluded; tunnel names outside config are scanned.
                let _ = local;
            }
            let _ = &mut excluded;
            if config.local.vpn_server_bypass.enable {
                let ready = vpn_monitor.sample(&[]);
                let _ = backend.set_vpn_ready(ready);
            }

            Ok((
                EbpfRuntime {
                    config,
                    backend,
                    netns,
                    delivery: Mutex::new(Some(delivery)),
                    attached: Mutex::new(attached),
                    guard,
                    vpn_monitor: Mutex::new(vpn_monitor),
                    self_bypass,
                },
                bundle,
            ))
        }

        pub fn self_bypass_hook(&self) -> Arc<dyn Fn(RawSocket) + Send + Sync> {
            let handle = Arc::clone(&self.self_bypass);
            Arc::new(move |raw| handle.register_socket(raw))
        }

        pub fn bind_reply_udp(
            &self,
            from: SocketAddr,
            to: SocketAddr,
        ) -> io::Result<std::net::UdpSocket> {
            self.netns.bind_foreign_udp(from, to)
        }

        pub fn lookup_tcp_meta(&self, src: SocketAddr, dst: SocketAddr) -> Option<EbpfFlowMeta> {
            self.backend
                .lookup_assignment(abi::PROTO_TCP, src, dst, 0, true)
                .map(|val| EbpfFlowMeta {
                    socket_cookie: val.socket_cookie,
                    interface_index: val.interface_index,
                    shared: val.path == abi::TC_PATH_SHARED,
                    source_mac: (val.source_mac_valid != 0).then_some(val.source_mac),
                })
        }

        pub fn lookup_udp_meta(&self, src: SocketAddr, dst: SocketAddr) -> Option<EbpfFlowMeta> {
            self.backend
                .lookup_assignment(abi::PROTO_UDP, src, dst, 0, false)
                .map(|val| EbpfFlowMeta {
                    socket_cookie: val.socket_cookie,
                    interface_index: val.interface_index,
                    shared: val.path == abi::TC_PATH_SHARED,
                    source_mac: (val.source_mac_valid != 0).then_some(val.source_mac),
                })
        }

        pub fn sync_network_state(&self, platform: &dyn Platform, excluded: &[String]) {
            let default_if = platform.default_interface();
            let local_if = self
                .config
                .local
                .enable
                .then(|| default_if.as_ref().map(|i| i.name.as_ref().to_string()))
                .flatten();
            let shared_ifs = collect_shared_interfaces(&self.config, default_if.as_ref());
            let prio = if self.config.tc_priority == 0 {
                default_tc_priority()
            } else {
                self.config.tc_priority
            };
            if let Ok(mut new_attached) =
                self.backend
                    .attach_host_interfaces(local_if.as_deref(), &shared_ifs, prio)
            {
                if let Some(ref d) = *concord_common::sync::lock(&self.delivery)
                    && let Ok(ret) = self
                        .backend
                        .attach_return_in_host_ns(&d.redirect_name, prio)
                {
                    new_attached.push(ret);
                }
                *concord_common::sync::lock(&self.attached) = new_attached;
            }
            if self.config.local.enable
                && let Err(err) = self
                    .guard
                    .sync(local_if.as_deref().unwrap_or(""), &self.config.local)
            {
                tracing::warn!(
                    "eBPF android egress guard sync failed (keeping active guard): {err}"
                );
            }
            if self.config.local.vpn_server_bypass.enable {
                let ready = concord_common::sync::lock(&self.vpn_monitor).sample(excluded);
                if let Err(err) = self.backend.set_vpn_ready(ready) {
                    tracing::warn!("eBPF VPN server bypass gate update failed: {err}");
                }
            }
            self.backend.sweep_idle();
        }

        pub fn stop(self) {
            self.shutdown_inner();
        }

        fn shutdown_inner(&self) {
            let _ = self.backend.disable();
            concord_common::sync::lock(&self.attached).clear();
            let delivery = concord_common::sync::lock(&self.delivery).take();
            if let Some(d) = delivery {
                let _ = self.netns.teardown_delivery(d);
            }
            self.guard.remove(false);
            let _ = self.netns.shutdown();
        }
    }

    impl Drop for EbpfRuntime {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }

    fn default_tc_priority() -> u16 {
        if cfg!(target_os = "android") { 2 } else { 1 }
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
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform_impl::EbpfRuntime;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod fallback_impl {
    use super::*;
    use crate::Platform;

    pub struct EbpfRuntime;

    impl EbpfRuntime {
        pub fn start(
            _config: EbpfConfig,
            _platform: &dyn Platform,
        ) -> io::Result<(Self, EbpfSocketBundle)> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "eBPF runtime is supported only on Linux and Android",
            ))
        }

        pub fn self_bypass_hook(&self) -> Arc<dyn Fn(RawSocket) + Send + Sync> {
            Arc::new(|_| {})
        }

        pub fn bind_reply_udp(
            &self,
            _from: SocketAddr,
            _to: SocketAddr,
        ) -> io::Result<std::net::UdpSocket> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }

        pub fn lookup_tcp_meta(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<EbpfFlowMeta> {
            None
        }

        pub fn lookup_udp_meta(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<EbpfFlowMeta> {
            None
        }

        pub fn sync_network_state(&self, _platform: &dyn Platform, _excluded: &[String]) {}

        pub fn stop(self) {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use fallback_impl::EbpfRuntime;
