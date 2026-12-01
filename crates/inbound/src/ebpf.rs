use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::dns_relay::{self, DnsHijack};
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, FlowHandler, FlowMeta, InboundInfo, InboundKind, Tasks, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_platform::Platform;
use concord_platform::ebpf::{
    AndroidEgressGuard, EbpfBundles, EbpfConfig, EbpfDnsMode, EbpfFlowMeta, EbpfLocalDataPlane,
    EbpfRuntime, EbpfSocketBundle,
};
use ipnetwork::IpNetwork;
use socket2::Socket;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::accept::accept_loop;
use crate::ctx::{Client, ListenCtx, Peer, Shared, unmap_addr};
use crate::spec::{ListenSpec, Policy};
use crate::tproxy_udp;
use crate::transparent::{TproxyDatagram, Transparent};
use crate::udp::Associations;

const DNS_RELAY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub struct EbpfEnv<'a> {
    pub platform: &'a Arc<dyn Platform>,
    pub excluded: &'a [String],
    pub tasks: &'a Tasks,
}

#[derive(Clone)]
struct BundleDispatch {
    ctx: Arc<ListenCtx>,
    runtime: Arc<EbpfRuntime>,
    dns_hijack: Option<Arc<dyn DnsHijack>>,
    local_dns: EbpfDnsMode,
    shared_dns: EbpfDnsMode,
    host_token: bool,
    tasks: Tasks,
}

fn same_static_ebpf_config(a: &EbpfConfig, b: &EbpfConfig) -> bool {
    let mut norm_a = a.clone();
    let mut norm_b = b.clone();
    norm_a.local_bypass_rule_set_cidrs.clear();
    norm_a.shared_bypass_rule_set_cidrs.clear();
    norm_b.local_bypass_rule_set_cidrs.clear();
    norm_b.shared_bypass_rule_set_cidrs.clear();
    norm_a == norm_b
}

struct EbpfDnsHandler {
    inner: Arc<dyn FlowHandler>,
    runtime: Arc<EbpfRuntime>,
    dns_hijack: Option<Arc<dyn DnsHijack>>,
    local_dns: EbpfDnsMode,
    shared_dns: EbpfDnsMode,
    tasks: Tasks,
}

impl EbpfDnsHandler {
    fn should_relay_udp(&self, flow: &UdpFlow<'_>) -> Option<(Arc<dyn DnsHijack>, SocketAddr)> {
        if flow.inbound.kind != InboundKind::Ebpf || flow.dst.port() != 53 {
            return None;
        }
        let hijack = self.dns_hijack.as_ref()?;
        let dst = match flow.dst {
            Address::Socket(sa) => unmap_addr(sa),
            Address::Domain(..) => return None,
        };
        let is_shared = self.runtime.is_udp_shared(flow.src, dst);
        let mode = if is_shared {
            self.shared_dns
        } else {
            self.local_dns
        };
        (mode != EbpfDnsMode::Off).then(|| (Arc::clone(hijack), dst))
    }
}

impl FlowHandler for EbpfDnsHandler {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.inner.handle_tcp(meta, stream);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        if let Some((hijack, dst)) = self.should_relay_udp(&flow) {
            let query = payload.as_slice().to_vec();
            let reply = Arc::clone(reply);
            self.tasks.spawn(async move {
                let Some(answer) = dns_relay::answer_datagram(hijack.as_ref(), &query).await else {
                    return;
                };
                let from = Address::Socket(dst);
                let _ = poll_fn(|cx| reply.poll_write_back(cx, &answer, &from)).await;
            });
            return;
        }
        self.inner.handle_udp(flow, payload, reply);
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        self.inner.udp_round(round);
    }
}

struct RunningEbpf {
    config: EbpfConfig,
    runtime: Arc<EbpfRuntime>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningEbpf {
    async fn stop(self, preserve_guard: bool) {
        self.cancel.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
        // UDP replies may still hold the runtime, so stop it here rather than at its last drop.
        if preserve_guard {
            self.runtime.stop_preserving_guard();
        } else {
            self.runtime.stop();
        }
    }
}

struct EbpfTransparent {
    runtime: Arc<EbpfRuntime>,
    udp_fragment: bool,
}

impl Transparent for EbpfTransparent {
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr> {
        conn.local_addr()
    }

    fn make_transparent(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::make_transparent(socket, is_v6)
    }

    fn prepare_udp(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::prepare_tproxy_udp_with_fragment(socket, is_v6, self.udp_fragment)
    }

    fn recv_udp(&self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
        concord_platform::recv_original_dst(socket, buf)
    }

    fn reply_socket(&self, from: SocketAddr, to: SocketAddr) -> io::Result<std::net::UdpSocket> {
        self.runtime.bind_reply_udp(from, to)
    }

    fn enrich_udp(&self, inbound: &mut InboundInfo, src: SocketAddr, dst: SocketAddr) {
        inbound.kind = InboundKind::Ebpf;
        if let Some(meta) = self.runtime.lookup_udp_meta(src, dst) {
            inbound.ingress_iface = interface_name_cached(meta.interface_index);
        }
    }
}

struct EbpfHostTransparent {
    runtime: Arc<EbpfRuntime>,
    udp_fragment: bool,
    pending_meta: Mutex<HashMap<(SocketAddr, SocketAddr), EbpfFlowMeta>>,
}

impl Transparent for EbpfHostTransparent {
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr> {
        conn.local_addr()
    }

    fn make_transparent(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::make_transparent(socket, is_v6)
    }

    fn prepare_udp(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::prepare_tproxy_udp_with_fragment(socket, is_v6, self.udp_fragment)
    }

    fn recv_udp(&self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
        let mut dgram = concord_platform::recv_original_dst(socket, buf)?;
        let src = unmap_addr(dgram.src);
        let token_dst = unmap_addr(dgram.dst);
        let Some((orig_dst, meta)) = self.runtime.lookup_host_udp_flow(src, token_dst) else {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        };
        let mut cache = lock(&self.pending_meta);
        if cache.len() > 1024 {
            cache.clear();
        }
        cache.insert((src, orig_dst), meta);
        dgram.dst = orig_dst;
        Ok(dgram)
    }

    fn reply_socket(&self, from: SocketAddr, to: SocketAddr) -> io::Result<std::net::UdpSocket> {
        self.runtime.bind_host_reply_udp(from, to)
    }

    fn enrich_udp(&self, inbound: &mut InboundInfo, src: SocketAddr, dst: SocketAddr) {
        inbound.kind = InboundKind::Ebpf;
        if let Some(meta) = lock(&self.pending_meta).remove(&(src, dst)) {
            inbound.ingress_iface = interface_name_cached(meta.interface_index);
        }
    }
}

/// Manages an active eBPF `tc + socket_assign` runtime and its isolated NetNS listeners.
pub struct EbpfListener {
    shared: Arc<Shared>,
    running: tokio::sync::Mutex<Option<RunningEbpf>>,
    active_runtime: Mutex<Option<Arc<EbpfRuntime>>>,
    fallback_guard: Mutex<Option<(String, AndroidEgressGuard)>>,
}

impl EbpfListener {
    pub fn new() -> Self {
        EbpfListener {
            shared: Arc::new(Shared::new(Policy::from_spec(&ListenSpec::default()))),
            running: tokio::sync::Mutex::new(None),
            active_runtime: Mutex::new(None),
            fallback_guard: Mutex::new(None),
        }
    }

    pub async fn reconcile(
        &self,
        config: &EbpfConfig,
        spec: &ListenSpec,
        handler: Arc<dyn FlowHandler>,
        dns_hijack: Option<Arc<dyn DnsHijack>>,
        env: EbpfEnv<'_>,
    ) -> io::Result<Option<Arc<EbpfRuntime>>> {
        let EbpfEnv {
            platform,
            excluded,
            tasks,
        } = env;
        let mut slot = self.running.lock().await;

        if !config.enable {
            self.shared.update(handler, Policy::from_spec(spec));
            if let Some(old) = slot.take() {
                *lock(&self.active_runtime) = None;
                old.stop(false).await;
            }
            if let Some((_, guard)) = lock(&self.fallback_guard).take() {
                guard.remove(false);
            }
            return Ok(None);
        }

        if let Some(current) = slot.as_ref()
            && same_static_ebpf_config(&current.config, config)
        {
            let wrapped: Arc<dyn FlowHandler> = Arc::new(EbpfDnsHandler {
                inner: handler,
                runtime: Arc::clone(&current.runtime),
                dns_hijack,
                local_dns: config.local.dns_mode,
                shared_dns: config.shared.dns_mode,
                tasks: tasks.clone(),
            });
            self.shared.update(wrapped, Policy::from_spec(spec));
            current.runtime.update_bypass_rule_sets(
                &config.local_bypass_rule_set_cidrs,
                &config.shared_bypass_rule_set_cidrs,
            )?;
            return Ok(Some(Arc::clone(&current.runtime)));
        }

        let local_tc_active =
            config.local.enable && config.local.data_plane == EbpfLocalDataPlane::SocketAssign;
        let preserve_guard = local_tc_active
            && (slot.as_ref().is_some_and(|old| {
                old.config.local.enable
                    && old.config.local.data_plane == EbpfLocalDataPlane::SocketAssign
            }) || lock(&self.fallback_guard).is_some());
        let old_tag = slot.as_ref().map(|old| old.config.tag.clone());
        if let Some(old) = slot.take() {
            *lock(&self.active_runtime) = None;
            old.stop(preserve_guard).await;
        }

        let started =
            EbpfRuntime::start(config.clone(), platform.as_ref(), excluded, preserve_guard);
        let (runtime, bundles) = match started {
            Ok(ok) => ok,
            Err(err) => {
                self.enforce_fail_closed_guard(config, platform.as_ref(), old_tag.as_deref());
                return Err(err);
            }
        };

        let runtime = Arc::new(runtime);
        let wrapped: Arc<dyn FlowHandler> = Arc::new(EbpfDnsHandler {
            inner: handler,
            runtime: Arc::clone(&runtime),
            dns_hijack: dns_hijack.clone(),
            local_dns: config.local.dns_mode,
            shared_dns: config.shared.dns_mode,
            tasks: tasks.clone(),
        });
        self.shared.update(wrapped, Policy::from_spec(spec));
        let cancel = CancellationToken::new();
        let handles =
            match self.spawn_listeners(config, &runtime, dns_hijack, bundles, &cancel, tasks) {
                Ok(handles) => handles,
                Err(err) => {
                    if local_tc_active {
                        runtime.preserve_guard();
                    }
                    drop(runtime);
                    self.enforce_fail_closed_guard(config, platform.as_ref(), old_tag.as_deref());
                    return Err(err);
                }
            };

        if let Some((prev_tag, prev_guard)) = lock(&self.fallback_guard).take()
            && prev_tag != config.tag
        {
            prev_guard.remove(false);
        }
        if preserve_guard
            && let Some(prev) = old_tag
            && prev != config.tag
        {
            let ipv6 = config.local.ipv6 || config.shared.ipv6;
            AndroidEgressGuard::new(prev, ipv6).remove(true);
        }

        *lock(&self.active_runtime) = Some(Arc::clone(&runtime));
        *slot = Some(RunningEbpf {
            config: config.clone(),
            runtime: Arc::clone(&runtime),
            cancel,
            tasks: handles,
        });
        Ok(Some(runtime))
    }

    fn spawn_listeners(
        &self,
        config: &EbpfConfig,
        runtime: &Arc<EbpfRuntime>,
        dns_hijack: Option<Arc<dyn DnsHijack>>,
        bundles: EbpfBundles,
        cancel: &CancellationToken,
        tasks: &Tasks,
    ) -> io::Result<Vec<JoinHandle<()>>> {
        let ctx = Arc::new(ListenCtx {
            shared: Arc::clone(&self.shared),
            name: Arc::from(if config.tag.is_empty() {
                "ebpf"
            } else {
                config.tag.as_str()
            }),
            assoc: Arc::new(Associations::default()),
        });
        let mut handles = Vec::new();
        if let Some(bundle) = bundles.netns {
            let transparent: Arc<dyn Transparent> = Arc::new(EbpfTransparent {
                runtime: Arc::clone(runtime),
                udp_fragment: config.udp_fragment,
            });
            let dispatch = BundleDispatch {
                ctx: Arc::clone(&ctx),
                runtime: Arc::clone(runtime),
                dns_hijack: dns_hijack.clone(),
                local_dns: config.local.dns_mode,
                shared_dns: config.shared.dns_mode,
                host_token: false,
                tasks: tasks.clone(),
            };
            self.spawn_bundle(dispatch, transparent, bundle, cancel, &mut handles)?;
        }
        if let Some(bundle) = bundles.host {
            let transparent: Arc<dyn Transparent> = Arc::new(EbpfHostTransparent {
                runtime: Arc::clone(runtime),
                udp_fragment: config.udp_fragment,
                pending_meta: Mutex::new(HashMap::new()),
            });
            let dispatch = BundleDispatch {
                ctx,
                runtime: Arc::clone(runtime),
                dns_hijack,
                local_dns: config.local.dns_mode,
                shared_dns: config.shared.dns_mode,
                host_token: true,
                tasks: tasks.clone(),
            };
            self.spawn_bundle(dispatch, transparent, bundle, cancel, &mut handles)?;
        }
        Ok(handles)
    }

    fn spawn_bundle(
        &self,
        dispatch: BundleDispatch,
        transparent: Arc<dyn Transparent>,
        bundle: EbpfSocketBundle,
        cancel: &CancellationToken,
        handles: &mut Vec<JoinHandle<()>>,
    ) -> io::Result<()> {
        for std_tcp in [Some(bundle.tcp_v4), bundle.tcp_v6].into_iter().flatten() {
            let listener = TcpListener::from_std(std_tcp)?;
            let local = listener.local_addr()?;
            let accept_dispatch = dispatch.clone();
            handles.push(dispatch.tasks.spawn(accept_loop(
                listener,
                cancel.clone(),
                move |stream, from| {
                    handle_ebpf_tcp(&accept_dispatch, stream, from, local);
                },
            )));
        }

        for std_udp in [Some(bundle.udp_v4), bundle.udp_v6].into_iter().flatten() {
            let socket = UdpSocket::from_std(std_udp)?;
            handles.push(dispatch.tasks.spawn(tproxy_udp::run(
                Arc::clone(&dispatch.ctx),
                socket,
                Arc::clone(&transparent),
                cancel.clone(),
                dispatch.tasks.clone(),
            )));
        }
        Ok(())
    }

    fn enforce_fail_closed_guard(
        &self,
        config: &EbpfConfig,
        platform: &dyn Platform,
        old_tag: Option<&str>,
    ) {
        if !config.local.enable || config.local.data_plane != EbpfLocalDataPlane::SocketAssign {
            if let Some((_, guard)) = lock(&self.fallback_guard).take() {
                guard.remove(false);
            }
            return;
        }
        let ipv6 = config.local.ipv6 || config.shared.ipv6;
        let guard = AndroidEgressGuard::new(config.tag.clone(), ipv6);
        let local_iface = platform
            .default_interface()
            .map(|i| i.name.as_ref().to_string())
            .unwrap_or_default();
        let synced = match guard.sync(&local_iface, &config.local) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!("eBPF fail-closed fallback guard sync failed: {err}");
                false
            }
        };
        if !synced {
            return;
        }
        let mut slot = lock(&self.fallback_guard);
        if let Some((prev_tag, prev_guard)) = slot.take()
            && prev_tag != config.tag
        {
            prev_guard.remove(false);
        }
        if let Some(prev) = old_tag
            && prev != config.tag
        {
            AndroidEgressGuard::new(prev.to_string(), ipv6).remove(true);
        }
        *slot = Some((config.tag.clone(), guard));
    }

    pub async fn stop(&self) {
        if let Some(old) = self.running.lock().await.take() {
            *lock(&self.active_runtime) = None;
            old.stop(false).await;
        }
        if let Some((_, guard)) = lock(&self.fallback_guard).take() {
            guard.remove(false);
        }
    }

    /// `None` while no runtime runs; otherwise whether every interface is attached.
    pub fn sync_network_state(
        &self,
        platform: &dyn Platform,
        excluded: &[String],
    ) -> Option<io::Result<()>> {
        let rt = lock(&self.active_runtime).clone()?;
        Some(rt.sync_network_state(platform, excluded))
    }

    pub fn update_bypass_rule_sets(
        &self,
        local_cidrs: &[IpNetwork],
        shared_cidrs: &[IpNetwork],
    ) -> io::Result<()> {
        let Some(rt) = lock(&self.active_runtime).clone() else {
            return Ok(());
        };
        rt.update_bypass_rule_sets(local_cidrs, shared_cidrs)
    }
}

impl Default for EbpfListener {
    fn default() -> Self {
        Self::new()
    }
}

fn handle_ebpf_tcp(
    dispatch: &BundleDispatch,
    stream: TcpStream,
    from: SocketAddr,
    listener: SocketAddr,
) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let peer = Peer {
        src: unmap_addr(from),
        local: unmap_addr(listener),
    };
    let token_or_dst = unmap_addr(local);
    let (dst_addr, ebpf_meta) = if dispatch.host_token {
        let Some((orig, meta)) = dispatch
            .runtime
            .lookup_host_tcp_flow(peer.src, token_or_dst)
        else {
            return;
        };
        (orig, Some(meta))
    } else {
        (
            token_or_dst,
            dispatch.runtime.lookup_tcp_meta(peer.src, token_or_dst),
        )
    };
    if dst_addr.port() == 53
        && let Some(hijack) = dispatch.dns_hijack.as_ref()
    {
        let mode = if ebpf_meta.as_ref().is_some_and(|m| m.shared) {
            dispatch.shared_dns
        } else {
            dispatch.local_dns
        };
        if mode != EbpfDnsMode::Off {
            let hijack = Arc::clone(hijack);
            dispatch.tasks.spawn(async move {
                dns_relay::serve_stream(stream, hijack.as_ref(), Some(DNS_RELAY_READ_TIMEOUT))
                    .await;
            });
            return;
        }
    }
    let mut meta = dispatch.ctx.tcp_meta(
        InboundKind::Ebpf,
        &peer,
        Address::from(dst_addr),
        Client::default(),
    );
    if let Some(ebpf_meta) = ebpf_meta {
        meta.inbound.ingress_iface = interface_name_cached(ebpf_meta.interface_index);
    }
    dispatch.ctx.hand_off(meta, Box::new(stream));
}

#[cfg(unix)]
fn interface_name_cached(index: u32) -> Option<Arc<str>> {
    if index == 0 {
        return None;
    }
    concord_platform::interface_name_of(index).map(|s| Arc::from(s.as_str()))
}

#[cfg(not(unix))]
fn interface_name_cached(_index: u32) -> Option<Arc<str>> {
    None
}
