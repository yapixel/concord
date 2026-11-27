mod control;
mod crypto;
mod derp;
mod dns;
mod magicsock;
mod state;
mod wire;

use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, ConnStep, DialCx, DialEnv, HostResolver, Initiator, Outbound, OutboundInfo,
    OutboundKind, PacketSession, SockOpts, Tasks,
};
use concord_config::proxy::{ProxyDef, TailscaleOpts};
use concord_net::{DirectPacketSession, dial_tcp};
use concord_netstack::Congestion;
use concord_tls::TrustStore;
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use self::control::{ControlEndpoint, DialLink, NoiseH2Client, fetch_server_key};
use self::crypto::{
    CURRENT_CAPABILITY_VERSION, DISCOKEY_PREFIX, NODEKEY_PREFIX, parse_prefixed_key,
};
use self::derp::{DerpEvent, DerpSender, sync_derps};
use self::dns::{MAGIC_DNS_ADDR, MagicDns, MagicDnsSession};
use self::magicsock::{MagicFactory, MagicState, PeerMeta};
use self::state::{IdentityKeys, build_hostinfo, default_hostname};
use self::wire::{
    MapRequest, MapResponse, NodeMsg, RegisterAuth, RegisterRequest, apply_peer_updates,
    collect_allowed_ips, matches_exit_node, pick_ip, should_bypass_exit_node_for_lan,
};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, info_for};
use crate::stack::{
    SessionTunnel, Stack, StackConfig, StackDriver, StackRecv, StackSend, StackSession, TcpConn,
};

const CONTROL_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const DERP_RETRY_BACKOFF: Duration = Duration::from_secs(3);
const STACK_MTU: usize = 1280;
const KEEPALIVE_SECS: u16 = 25;

type TsDevice = Device<(MagicFactory, StackSend, StackRecv)>;

struct RuntimeStack {
    stack: Arc<Stack>,
    driver: StackDriver,
    device: tokio::sync::Mutex<Option<TsDevice>>,
    tasks: Tasks,
}

impl RuntimeStack {
    async fn stop_device(&self) {
        if let Some(dev) = self.device.lock().await.take() {
            dev.stop().await;
        }
        self.driver.stop();
    }
}

impl Drop for RuntimeStack {
    fn drop(&mut self) {
        let stopped = self
            .device
            .try_lock()
            .ok()
            .and_then(|mut g| g.take())
            .is_some_and(|dev| self.tasks.spawn_to_end(dev.stop()));
        if !stopped {
            self.driver.stop();
        }
    }
}

struct Shared {
    info: OutboundInfo,
    egress: Egress,
    opts: TailscaleOpts,
    hostname: String,
    keys: Mutex<IdentityKeys>,
    trust: Arc<TrustStore>,
    tasks: Tasks,
    magic_dns: Arc<MagicDns>,
    runtime: ArcSwap<Option<Arc<RuntimeStack>>>,
    accepted_routes: ArcSwap<Vec<IpNetwork>>,
    started: AtomicBool,
    stop: CancellationToken,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Tailscale {
    shared: Arc<Shared>,
}

impl Drop for Tailscale {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

struct TsUdpSession {
    runtime: Arc<RuntimeStack>,
    magic_dns: Arc<MagicDns>,
    resolver: Arc<dyn HostResolver>,
    initiator: Initiator,
    egress: Egress,
}

impl SessionTunnel for TsUdpSession {
    fn resolve(
        &self,
        host: String,
    ) -> impl std::future::Future<Output = io::Result<IpAddr>> + Send + 'static {
        let mdns = self.magic_dns.clone();
        let resolver = self.resolver.clone();
        let initiator = self.initiator;
        let version = self.egress.version();
        async move {
            if let Some(ip) = mdns.lookup(&host).and_then(|ips| pick_ip(&ips, version)) {
                return Ok(ip);
            }
            let found = resolver.lookup(&host, version, initiator).await?;
            let combined: Vec<IpAddr> = found.v4.into_iter().chain(found.v6).collect();
            pick_ip(&combined, version)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no matching IP"))
        }
    }

    fn usable(&self) -> bool {
        !self.runtime.driver.is_finished()
    }
}

#[async_trait]
impl Outbound for Tailscale {
    fn info(&self) -> &OutboundInfo {
        &self.shared.info
    }

    fn start_endpoint(&self, env: &Arc<DialEnv>) {
        if self
            .shared
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let weak = Arc::downgrade(&self.shared);
            let env = env.clone();
            let _ = self.shared.tasks.spawn_to_end(async move {
                run_tailscale_loop(weak, env).await;
            });
        }
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let target = self.resolve_target(cx, dst).await?;
        if self.should_bypass_exit_node_for_lan(target.ip()) {
            let direct = DialCx::new(cx.env, Initiator::Direct, cx.deadline).with_trace(cx.trace());
            let stream = dial_tcp(
                &direct,
                &Address::Socket(target),
                self.shared.egress.version(),
                &self.shared.egress.sock_opts(cx.env),
            )
            .await?;
            cx.mark(ConnStep::Connected);
            return Ok(Box::new(stream));
        }
        let Some(rt) = self.shared.runtime.load_full().as_ref().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale endpoint is still connecting",
            ));
        };
        let mut conn: TcpConn = rt.stack.connect_tcp(target, Congestion::Cubic)?;
        let established = poll_fn(|poll_cx| conn.poll_established(poll_cx));
        match cx.remaining() {
            Some(wait) => timeout(wait, established).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "tailscale connect timeout")
            })??,
            None => established.await?,
        }
        Ok(Box::new(conn))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if let Address::Socket(sa) = hint
            && sa.ip() == MAGIC_DNS_ADDR
            && sa.port() == 53
        {
            return Ok(Arc::new(MagicDnsSession::new(
                self.shared.magic_dns.clone(),
            )));
        }
        if !self.shared.opts.exit_node.is_empty() && self.shared.opts.exit_node_allow_lan_access {
            let target = self.resolve_target(cx, hint).await?;
            if self.should_bypass_exit_node_for_lan(target.ip()) {
                let direct =
                    DialCx::new(cx.env, Initiator::Direct, cx.deadline).with_trace(cx.trace());
                let session = DirectPacketSession::associate(
                    &direct,
                    &Address::Socket(target),
                    self.shared.egress.version(),
                    &self.shared.egress.sock_opts(cx.env),
                    None,
                    &self.shared.tasks,
                )
                .await?;
                return Ok(Arc::new(session));
            }
        }
        let Some(rt) = self.shared.runtime.load_full().as_ref().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale endpoint is still connecting",
            ));
        };
        let port = rt.stack.bind_udp()?;
        Ok(Arc::new(StackSession::new(
            port,
            TsUdpSession {
                runtime: rt,
                magic_dns: self.shared.magic_dns.clone(),
                resolver: cx.env.resolver.clone(),
                initiator: cx.initiator,
                egress: self.shared.egress.clone(),
            },
        )))
    }

    fn multi_destination_udp(&self) -> bool {
        false
    }
}

impl Tailscale {
    async fn resolve_target(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<SocketAddr> {
        match dst {
            Address::Socket(sa) => Ok(*sa),
            Address::Domain(host, port) => {
                let ip = if let Some(ip) = self
                    .shared
                    .magic_dns
                    .lookup(host)
                    .and_then(|ips| pick_ip(&ips, self.shared.egress.version()))
                {
                    ip
                } else {
                    let found = cx
                        .env
                        .resolver
                        .lookup(host, self.shared.egress.version(), cx.initiator)
                        .await?;
                    let combined: Vec<IpAddr> = found.v4.into_iter().chain(found.v6).collect();
                    pick_ip(&combined, self.shared.egress.version()).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "no matching IP")
                    })?
                };
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }

    fn should_bypass_exit_node_for_lan(&self, ip: IpAddr) -> bool {
        should_bypass_exit_node_for_lan(
            !self.shared.opts.exit_node.is_empty(),
            self.shared.opts.exit_node_allow_lan_access,
            ip,
            &self.shared.accepted_routes.load(),
        )
    }
}

async fn run_tailscale_loop(weak: Weak<Shared>, env: Arc<DialEnv>) {
    let Some(shared_init) = weak.upgrade() else {
        return;
    };
    let endpoint = match ControlEndpoint::parse(&shared_init.opts.control_url) {
        Ok(ep) => ep,
        Err(err) => {
            tracing::error!("tailscale endpoint invalid control-url: {err}");
            return;
        }
    };
    let link = Arc::new(DialLink {
        env,
        egress: shared_init.egress.clone(),
        trust: shared_init.trust.clone(),
    });
    let udp4 = link
        .env
        .sockets
        .bind_udp(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            &SockOpts {
                tunnel_udp_buffers: true,
                ..shared_init.egress.sock_opts(&link.env)
            },
        )
        .ok()
        .map(Arc::new);
    let udp6 = link
        .env
        .sockets
        .bind_udp(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            &SockOpts {
                tunnel_udp_buffers: true,
                ..shared_init.egress.sock_opts(&link.env)
            },
        )
        .ok()
        .map(Arc::new);

    let (machine_priv, _node_priv, node_pub, disco_priv, disco_pub) = {
        let keys = lock(&shared_init.keys);
        (
            keys.machine_priv,
            keys.node_priv,
            keys.node_public_bytes(),
            keys.disco_priv,
            keys.disco_public_bytes(),
        )
    };
    let stop = shared_init.stop.clone();
    drop(shared_init);
    let magic_state = Arc::new(MagicState::new(disco_priv, disco_pub, node_pub, udp4, udp6));

    loop {
        if stop.is_cancelled() {
            return;
        }
        let Some(shared) = weak.upgrade() else {
            return;
        };
        let res = run_once(&shared, &endpoint, &link, &magic_state, machine_priv).await;
        drop(shared);
        if stop.is_cancelled() {
            return;
        }
        match res {
            Ok(()) => tracing::info!("tailscale control loop reconnecting after stream close"),
            Err(err) => tracing::warn!("tailscale control loop reconnecting after error: {err}"),
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = sleep(CONTROL_RETRY_BACKOFF) => {}
        }
    }
}

async fn register_node(shared: &Arc<Shared>, client: &mut NoiseH2Client) -> io::Result<bool> {
    let mut old_node_key = String::new();
    let mut followup = String::new();
    loop {
        let (node_key_str, hostinfo) = {
            let keys = lock(&shared.keys);
            (
                keys.node_public_str(),
                build_hostinfo(
                    &shared.hostname,
                    &shared.opts.advertise_routes,
                    shared.opts.advertise_exit_node,
                    &shared.opts.advertise_tags,
                    0,
                ),
            )
        };
        let auth = (!shared.opts.auth_key.is_empty()).then(|| RegisterAuth {
            auth_key: shared.opts.auth_key.clone(),
        });
        let reg = client
            .register(&RegisterRequest {
                version: CURRENT_CAPABILITY_VERSION,
                node_key: node_key_str.clone(),
                old_node_key: old_node_key.clone(),
                auth,
                hostinfo,
                ephemeral: shared.opts.ephemeral,
            })
            .await?;
        if !reg.error.is_empty() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reg.error));
        }
        if reg.node_key_expired {
            old_node_key = node_key_str;
            lock(&shared.keys).rotate_node_key();
            continue;
        }
        if reg.machine_authorized {
            return Ok(true);
        }
        if !reg.auth_url.is_empty() && reg.auth_url != followup {
            followup = reg.auth_url.clone();
            tracing::warn!(
                "Tailscale auth required for [{}]: {}",
                shared.info.name,
                followup
            );
        }
        tokio::select! {
            () = shared.stop.cancelled() => return Ok(false),
            () = sleep(CONTROL_RETRY_BACKOFF) => {}
        }
    }
}

async fn drive_map(
    shared: &Arc<Shared>,
    magic: &Arc<MagicState>,
    link: &Arc<DialLink>,
    node_priv: [u8; 32],
    mut client: NoiseH2Client,
    map_req: MapRequest,
) -> io::Result<()> {
    let (map_tx, mut map_rx) = mpsc::channel::<MapResponse>(32);
    let poll_stop = shared.stop.child_token();
    let poll_fut = shared
        .tasks
        .with_stop(poll_stop.clone())
        .spawn_returning(async move { client.poll_map(&map_req, map_tx).await });

    let (derp_ev_tx, derp_ev_rx) = mpsc::channel::<DerpEvent>(512);
    let (derp_ready_tx, mut derp_ready_rx) = mpsc::channel::<(u16, DerpSender)>(16);
    let mut magic_factory = Some(MagicFactory::new(magic.clone(), derp_ev_rx));
    let mut derp_stops: HashMap<u16, CancellationToken> = HashMap::new();
    let mut active_peers: HashMap<u64, NodeMsg> = HashMap::new();
    let mut self_node: Option<NodeMsg> = None;
    let mut last_domain = String::new();
    let mut last_dns = None;

    loop {
        tokio::select! {
            () = shared.stop.cancelled() => {
                poll_stop.cancel();
                for (_, stop) in derp_stops {
                    stop.cancel();
                }
                magic.clear_derps();
                return Ok(());
            }
            Some((region, sender)) = derp_ready_rx.recv() => {
                magic.register_derp(region, sender);
            }
            maybe_map = map_rx.recv() => {
                let Some(resp) = maybe_map else {
                    break;
                };
                if !resp.pop_browser_url.is_empty() {
                    tracing::info!("Tailscale URL for [{}]: {}", shared.info.name, resp.pop_browser_url);
                }
                if resp.keep_alive {
                    continue;
                }
                if let Some(node) = resp.node {
                    magic.set_home_derp(node.home_derp_id());
                    self_node = Some(node);
                }
                if let Some(derp_map) = resp.derp_map {
                    sync_derps(
                        &derp_map,
                        self_node.as_ref().map(NodeMsg::home_derp_id).unwrap_or(0),
                        node_priv,
                        link,
                        &derp_ev_tx,
                        &derp_ready_tx,
                        &shared.tasks,
                        &shared.stop,
                        &mut derp_stops,
                        DERP_RETRY_BACKOFF,
                    );
                }
                apply_peer_updates(
                    &mut active_peers,
                    resp.peers,
                    resp.peers_changed,
                    resp.peers_removed,
                    resp.peers_changed_patch,
                );
                if !resp.domain.is_empty() {
                    last_domain = resp.domain;
                }
                if resp.dns_config.is_some() {
                    last_dns = resp.dns_config;
                }
                let peer_list: Vec<NodeMsg> = active_peers.values().cloned().collect();
                shared.magic_dns.update(
                    self_node.as_ref(),
                    &peer_list,
                    last_dns.as_ref(),
                    &last_domain,
                );
                if let Some(factory) = magic_factory.take()
                    && let Some(sn) = self_node.as_ref()
                {
                    let old_rt = shared.runtime.swap(Arc::new(None));
                    if let Some(prev) = old_rt.as_ref() {
                        prev.stop_device().await;
                    }
                    let rt = start_stack(shared, sn, node_priv, factory).await?;
                    shared.runtime.store(Arc::new(Some(rt)));
                }
                if let Some(rt) = shared.runtime.load_full().as_ref().as_ref() {
                    let routes = sync_gotatun_peers(rt, magic, &shared.opts, &peer_list).await;
                    shared.accepted_routes.store(Arc::new(routes));
                }
            }
        }
    }

    poll_stop.cancel();
    for (_, stop) in derp_stops {
        stop.cancel();
    }
    magic.clear_derps();
    match poll_fut.await {
        Ok(Some(res)) => res,
        _ => Ok(()),
    }
}

async fn run_once(
    shared: &Arc<Shared>,
    endpoint: &ControlEndpoint,
    link: &Arc<DialLink>,
    magic: &Arc<MagicState>,
    machine_priv: [u8; 32],
) -> io::Result<()> {
    let server_pub = fetch_server_key(endpoint, link).await?;
    let mut client =
        NoiseH2Client::connect(endpoint, link, machine_priv, server_pub, &shared.tasks).await?;

    if !register_node(shared, &mut client).await? {
        return Ok(());
    }

    let (node_priv, node_pub_str, disco_pub_str) = {
        let keys = lock(&shared.keys);
        (
            keys.node_priv,
            keys.node_public_str(),
            keys.disco_public_str(),
        )
    };
    let eps: Vec<String> = magic
        .local_endpoints()
        .into_iter()
        .map(|ap| ap.to_string())
        .collect();
    let ep_types = vec![1u8; eps.len()];
    let map_req = MapRequest {
        version: CURRENT_CAPABILITY_VERSION,
        compress: "zstd".to_string(),
        keep_alive: true,
        node_key: node_pub_str,
        disco_key: disco_pub_str,
        endpoints: eps,
        endpoint_types: ep_types,
        stream: true,
        omit_peers: false,
        hostinfo: build_hostinfo(
            &shared.hostname,
            &shared.opts.advertise_routes,
            shared.opts.advertise_exit_node,
            &shared.opts.advertise_tags,
            0,
        ),
    };
    drive_map(shared, magic, link, node_priv, client, map_req).await
}

async fn start_stack(
    shared: &Arc<Shared>,
    self_node: &NodeMsg,
    node_priv: [u8; 32],
    magic_factory: MagicFactory,
) -> io::Result<Arc<RuntimeStack>> {
    let addrs: Vec<IpAddr> = self_node
        .addresses
        .iter()
        .filter_map(|cidr| cidr.split('/').next()?.parse::<IpAddr>().ok())
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tailscale MapResponse self node has no addresses",
        ));
    }
    let wired = Stack::start(
        &StackConfig {
            addrs,
            mtu: STACK_MTU,
        },
        &shared.tasks,
    );
    let built = DeviceBuilder::new()
        .with_udp(magic_factory)
        .with_ip_pair(wired.send, wired.recv)
        .with_private_key(StaticSecret::from(node_priv))
        .build()
        .await
        .map_err(|err| io::Error::other(format!("gotatun tailscale build failed: {err}")))?;
    Ok(Arc::new(RuntimeStack {
        stack: wired.stack,
        driver: wired.driver,
        device: tokio::sync::Mutex::new(Some(built)),
        tasks: shared.tasks.clone(),
    }))
}

async fn sync_gotatun_peers(
    rt: &Arc<RuntimeStack>,
    magic: &Arc<MagicState>,
    opts: &TailscaleOpts,
    peers: &[NodeMsg],
) -> Vec<IpNetwork> {
    let mut desired = Vec::with_capacity(peers.len());
    let mut keep_keys = HashSet::with_capacity(peers.len());
    let mut accepted_routes = Vec::new();
    for peer in peers {
        let Ok(node_key) = parse_prefixed_key(&peer.key, NODEKEY_PREFIX) else {
            continue;
        };
        keep_keys.insert(node_key);
        let disco_key = parse_prefixed_key(&peer.disco_key, DISCOKEY_PREFIX).ok();
        let endpoints: Vec<SocketAddr> = peer
            .endpoints
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .collect();
        let synth = magic.upsert_peer(&PeerMeta {
            node_key,
            disco_key,
            home_derp: peer.home_derp_id(),
            endpoints,
        });
        let is_exit = !opts.exit_node.is_empty() && matches_exit_node(peer, &opts.exit_node);
        let allowed_ips = collect_allowed_ips(peer, opts.accept_routes, is_exit);
        if opts.accept_routes {
            for net in &allowed_ips {
                if net.prefix() > 0 && !accepted_routes.contains(net) {
                    accepted_routes.push(*net);
                }
            }
        }
        let mut wg_peer = Peer::new(PublicKey::from(node_key))
            .with_endpoint(synth)
            .with_allowed_ips(allowed_ips);
        wg_peer.keepalive = Some(KEEPALIVE_SECS);
        desired.push(wg_peer);
    }

    let guard = rt.device.lock().await;
    if let Some(dev) = guard.as_ref() {
        let _ = dev
            .write(async |d| {
                let current = d.peers().await;
                for existing in current {
                    if !keep_keys.contains(existing.peer.public_key.as_bytes()) {
                        d.remove_peer(&existing.peer.public_key).await;
                        magic.remove_peer(existing.peer.public_key.as_bytes());
                    }
                }
                d.add_or_update_peers(desired).await;
            })
            .await;
    }
    accepted_routes
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &TailscaleOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let keys = IdentityKeys::load_or_create(&def.name, &opts.state_directory, opts.ephemeral, ctx)?;
    let hostname = default_hostname(&opts.hostname, &def.name);
    let host = if opts.control_url.is_empty() {
        "controlplane.tailscale.com"
    } else {
        opts.control_url.as_str()
    };
    Ok(Arc::new(Tailscale {
        shared: Arc::new(Shared {
            info: info_for(def, OutboundKind::Tailscale, host, opts.listen_port, true),
            egress: Egress::new(&def.name, &def.common),
            opts: opts.clone(),
            hostname,
            keys: Mutex::new(keys),
            trust: ctx.trust.clone(),
            tasks: ctx.tasks.clone(),
            magic_dns: Arc::new(MagicDns::new()),
            runtime: ArcSwap::from_pointee(None),
            accepted_routes: ArcSwap::from_pointee(Vec::new()),
            started: AtomicBool::new(false),
            stop: CancellationToken::new(),
        }),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_tailscale_cancels_stop_token_and_breaks_cycle() {
        let shared = Arc::new(Shared {
            info: crate::direct::info("ts", OutboundKind::Tailscale),
            egress: Egress::new("ts", &concord_config::proxy::CommonOpts::default()),
            opts: TailscaleOpts::default(),
            hostname: "host".to_string(),
            keys: Mutex::new(IdentityKeys::dummy_for_test()),
            trust: TrustStore::new(&[], Vec::new()),
            tasks: Tasks::default(),
            magic_dns: Arc::new(MagicDns::new()),
            runtime: ArcSwap::from_pointee(None),
            accepted_routes: ArcSwap::from_pointee(Vec::new()),
            started: AtomicBool::new(false),
            stop: CancellationToken::new(),
        });
        let stop = shared.stop.clone();
        let weak = Arc::downgrade(&shared);
        let ts = Tailscale { shared };
        assert!(!ts.multi_destination_udp());
        assert!(!stop.is_cancelled());
        drop(ts);
        assert!(stop.is_cancelled());
        assert!(weak.upgrade().is_none());
    }
}
