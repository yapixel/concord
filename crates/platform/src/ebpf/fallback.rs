use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::RawSocket;
use ipnetwork::IpNetwork;

use super::{EbpfBundles, EbpfConfig, EbpfFlowMeta, EbpfLocalConfig};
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
    ) -> io::Result<(Self, EbpfBundles)> {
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

    pub fn bind_host_reply_udp(
        &self,
        _original_dst: SocketAddr,
        _client: SocketAddr,
    ) -> io::Result<std::net::UdpSocket> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub fn lookup_tcp_meta(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<EbpfFlowMeta> {
        None
    }

    pub fn lookup_udp_meta(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<EbpfFlowMeta> {
        None
    }

    pub fn lookup_host_tcp_flow(
        &self,
        _client: SocketAddr,
        _token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        None
    }

    pub fn lookup_host_udp_flow(
        &self,
        _client: SocketAddr,
        _token_dst: SocketAddr,
    ) -> Option<(SocketAddr, EbpfFlowMeta)> {
        None
    }

    pub fn is_udp_shared(&self, _src: SocketAddr, _dst: SocketAddr) -> bool {
        false
    }

    pub fn sync_network_state(
        &self,
        _platform: &dyn Platform,
        _excluded: &[String],
    ) -> io::Result<()> {
        Ok(())
    }

    pub fn update_bypass_rule_sets(
        &self,
        _local_cidrs: &[IpNetwork],
        _shared_cidrs: &[IpNetwork],
    ) -> io::Result<()> {
        Ok(())
    }

    pub fn stop(&self) {}
}
