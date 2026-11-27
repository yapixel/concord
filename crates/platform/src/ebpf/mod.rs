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
    pub bypass_exclude_cidrs: Vec<IpNetwork>,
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
    pub bypass_exclude_cidrs: Vec<IpNetwork>,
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
pub use guard::AndroidEgressGuard;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform_impl {
    use super::*;
    use crate::Platform;
    use backend::TcBackend;
    use guard::VpnReadinessMonitor;
    use netns::{DeliveryLink, NetNsWorker};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub struct EbpfRuntime {
        config: EbpfConfig,
        backend: Arc<TcBackend>,
        netns: NetNsWorker,
        delivery: Mutex<Option<DeliveryLink>>,
        attached: Mutex<Vec<backend::TcAttachment>>,
        guard: AndroidEgressGuard,
        preserve_guard: AtomicBool,
        stopped: AtomicBool,
        vpn_monitor: Mutex<VpnReadinessMonitor>,
        self_bypass: Arc<SelfBypassHandle>,
    }

    struct StartupCleanup<'a> {
        backend: &'a TcBackend,
        netns: &'a NetNsWorker,
        guard: &'a AndroidEgressGuard,
        delivery: Option<DeliveryLink>,
        attached: Vec<backend::TcAttachment>,
        preserve_guard: bool,
        armed: bool,
    }

    impl Drop for StartupCleanup<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let _ = self.backend.disable();
            if !self.preserve_guard {
                self.guard.remove(true);
            }
            self.attached.clear();
            if let Some(d) = self.delivery.take() {
                let _ = self.netns.teardown_delivery(d);
            }
            let _ = self.netns.shutdown();
        }
    }

    impl EbpfRuntime {
        pub fn start(
            config: EbpfConfig,
            platform: &dyn Platform,
            excluded: &[String],
            preserve_guard_on_error: bool,
        ) -> io::Result<(Self, EbpfSocketBundle)> {
            let netns = NetNsWorker::spawn()?;
            let backend = Arc::new(TcBackend::load(&config, platform)?);
            let ipv6_enabled = config.local.ipv6 || config.shared.ipv6;
            let guard = AndroidEgressGuard::new(config.tag.clone(), ipv6_enabled);
            let mut cleanup = StartupCleanup {
                backend: &backend,
                netns: &netns,
                guard: &guard,
                delivery: None,
                attached: Vec::new(),
                preserve_guard: preserve_guard_on_error,
                armed: true,
            };

            let bundle = netns.bind_listeners(ipv6_enabled)?;
            backend.set_listener_port(bundle.listener_port)?;
            backend.register_tcp_listener(false, &bundle.tcp_v4)?;
            if let Some(ref tcp6) = bundle.tcp_v6 {
                backend.register_tcp_listener(true, tcp6)?;
            }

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

            let prio = tc_priority(&config);
            let delivery = netns.setup_isolated_delivery(ipv6_enabled, &reply_targets)?;
            let delivery_name = delivery.delivery_name.clone();
            let redirect_name = delivery.redirect_name.clone();
            let redirect_ifindex = delivery.redirect_ifindex;
            let delivery_mac = delivery.delivery_mac;
            cleanup.delivery = Some(delivery);

            let backend_for_ns = Arc::clone(&backend);
            netns.run_in_priv_ns(move || {
                backend_for_ns.attach_delivery_in_current_ns(&delivery_name, prio)
            })?;

            backend.set_delivery_target(redirect_ifindex, delivery_mac)?;
            backend.enable()?;

            let specs = TcBackend::build_host_attach_specs(
                local_if.as_deref(),
                &shared_ifs,
                Some(&redirect_name),
                prio,
            )?;
            backend.reconcile_attachments(&mut cleanup.attached, &specs)?;

            if config.local.enable {
                guard.sync(local_if.as_deref().unwrap_or(""), &config.local)?;
            }

            let self_bypass = backend.self_bypass();
            let mut vpn_monitor = VpnReadinessMonitor::new(config.local.vpn_server_bypass.clone());
            if config.local.vpn_server_bypass.enable {
                let ready = vpn_monitor.sample(excluded);
                let _ = backend.set_vpn_ready(ready);
            }

            cleanup.armed = false;
            let delivery = cleanup.delivery.take();
            let attached = std::mem::take(&mut cleanup.attached);
            drop(cleanup);

            Ok((
                EbpfRuntime {
                    config,
                    backend,
                    netns,
                    delivery: Mutex::new(delivery),
                    attached: Mutex::new(attached),
                    guard,
                    preserve_guard: AtomicBool::new(false),
                    stopped: AtomicBool::new(false),
                    vpn_monitor: Mutex::new(vpn_monitor),
                    self_bypass,
                },
                bundle,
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

        /// Fails when an interface could not be attached, which leaves its traffic unintercepted.
        pub fn sync_network_state(
            &self,
            platform: &dyn Platform,
            excluded: &[String],
        ) -> io::Result<()> {
            let default_if = platform.default_interface();
            let local_if = self
                .config
                .local
                .enable
                .then(|| default_if.as_ref().map(|i| i.name.as_ref().to_string()))
                .flatten();
            let shared_ifs = collect_shared_interfaces(&self.config, default_if.as_ref());
            let prio = tc_priority(&self.config);
            let redirect_name = concord_common::sync::lock(&self.delivery)
                .as_ref()
                .map(|d| d.redirect_name.clone());
            let mut attach = Ok(());
            if let Ok(specs) = TcBackend::build_host_attach_specs(
                local_if.as_deref(),
                &shared_ifs,
                redirect_name.as_deref(),
                prio,
            ) {
                let mut attached = concord_common::sync::lock(&self.attached);
                attach = self.backend.reconcile_attachments(&mut attached, &specs);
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
            attach
        }

        pub fn self_bypass_hook(&self) -> Arc<dyn Fn(RawSocket) + Send + Sync> {
            let handle = Arc::clone(&self.self_bypass);
            Arc::new(move |raw| handle.register_socket(raw))
        }

        /// Detaches now, even while replies still hold the runtime; a later drop does nothing.
        pub fn stop(&self) {
            self.shutdown_inner();
        }

        fn shutdown_inner(&self) {
            if self.stopped.swap(true, Ordering::AcqRel) {
                return;
            }
            let _ = self.backend.disable();
            concord_common::sync::lock(&self.attached).clear();
            let delivery = concord_common::sync::lock(&self.delivery).take();
            if let Some(d) = delivery {
                let _ = self.netns.teardown_delivery(d);
            }
            if !self.preserve_guard.load(Ordering::Acquire) {
                self.guard.remove(false);
            }
            let _ = self.netns.shutdown();
        }
    }

    impl Drop for EbpfRuntime {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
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
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform_impl::EbpfRuntime;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod fallback_impl {
    use super::*;
    use crate::Platform;

    pub struct AndroidEgressGuard;

    impl AndroidEgressGuard {
        pub fn new(_tag: String, _ipv6: bool) -> Self {
            Self
        }

        pub fn sync(&self, _local_iface: &str, _local: &EbpfLocalConfig) -> io::Result<()> {
            Ok(())
        }

        pub fn remove(&self, _stale: bool) {}
    }

    pub struct EbpfRuntime;

    impl EbpfRuntime {
        pub fn start(
            _config: EbpfConfig,
            _platform: &dyn Platform,
            _excluded: &[String],
            _preserve_guard_on_error: bool,
        ) -> io::Result<(Self, EbpfSocketBundle)> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "eBPF runtime is supported only on Linux and Android",
            ))
        }

        pub fn self_bypass_hook(&self) -> Arc<dyn Fn(RawSocket) + Send + Sync> {
            Arc::new(|_| {})
        }

        pub fn preserve_guard(&self) {}

        pub fn stop_preserving_guard(&self) {}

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

        pub fn sync_network_state(
            &self,
            _platform: &dyn Platform,
            _excluded: &[String],
        ) -> io::Result<()> {
            Ok(())
        }

        pub fn stop(&self) {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use fallback_impl::{AndroidEgressGuard, EbpfRuntime};
