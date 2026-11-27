use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::sync::lock;
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::crypto::{nacl_box_open_precomputed, nacl_box_seal_precomputed, nacl_box_shared_key};
use super::derp::{DerpEvent, DerpSender};

const DISCO_MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";
const DISCO_PING: u8 = 0x01;
const DISCO_PONG: u8 = 0x02;
const DISCO_CALL_ME_MAYBE: u8 = 0x03;
const DIRECT_PATH_TTL: Duration = Duration::from_secs(15);
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
const SYNTH_NET_PREFIX: [u16; 4] = [0xfd7a, 0x115c, 0xa1e0, 0xdead];
const SYNTH_PORT: u16 = 51820;

#[derive(Clone)]
pub(crate) struct PeerMeta {
    pub(crate) node_key: [u8; 32],
    pub(crate) disco_key: Option<[u8; 32]>,
    pub(crate) home_derp: u16,
    pub(crate) endpoints: Vec<SocketAddr>,
}

struct PeerState {
    node_key: [u8; 32],
    synth_addr: SocketAddr,
    disco_key: Option<[u8; 32]>,
    disco_shared: Option<[u8; 32]>,
    home_derp: u16,
    endpoints: Vec<SocketAddr>,
    best_direct: Option<SocketAddr>,
    last_pong: Option<Instant>,
    last_probe: Option<Instant>,
}

struct PeerTable {
    next_id: u64,
    by_node: HashMap<[u8; 32], usize>,
    by_synth: HashMap<SocketAddr, usize>,
    by_disco: HashMap<[u8; 32], usize>,
    by_remote: HashMap<SocketAddr, usize>,
    peers: Vec<Option<PeerState>>,
    derps: HashMap<u16, DerpSender>,
    home_derp: u16,
    reflexive: Vec<SocketAddr>,
}

impl PeerTable {
    fn new() -> Self {
        PeerTable {
            next_id: 1,
            by_node: HashMap::new(),
            by_synth: HashMap::new(),
            by_disco: HashMap::new(),
            by_remote: HashMap::new(),
            peers: Vec::new(),
            derps: HashMap::new(),
            home_derp: 0,
            reflexive: Vec::new(),
        }
    }

    fn alloc_synth(&mut self) -> SocketAddr {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let seg5 = ((id >> 16) & 0xffff) as u16;
        let seg6 = (id & 0xffff) as u16;
        let ip = Ipv6Addr::new(
            SYNTH_NET_PREFIX[0],
            SYNTH_NET_PREFIX[1],
            SYNTH_NET_PREFIX[2],
            SYNTH_NET_PREFIX[3],
            0,
            0,
            seg5,
            seg6.max(1),
        );
        SocketAddr::V6(SocketAddrV6::new(ip, SYNTH_PORT, 0, 0))
    }

    fn upsert(&mut self, disco_priv: &[u8; 32], meta: &PeerMeta) -> SocketAddr {
        if let Some(&idx) = self.by_node.get(&meta.node_key)
            && let Some(Some(peer)) = self.peers.get_mut(idx)
        {
            if peer.disco_key != meta.disco_key {
                if let Some(old_disco) = peer.disco_key.take() {
                    self.by_disco.remove(&old_disco);
                }
                peer.disco_key = meta.disco_key;
                peer.disco_shared = meta
                    .disco_key
                    .map(|pk| nacl_box_shared_key(disco_priv, &pk));
                if let Some(dk) = meta.disco_key {
                    self.by_disco.insert(dk, idx);
                }
            }
            if meta.home_derp != 0 {
                peer.home_derp = meta.home_derp;
            }
            if !meta.endpoints.is_empty() {
                peer.endpoints = meta.endpoints.clone();
                for ep in &peer.endpoints {
                    self.by_remote.insert(*ep, idx);
                }
            }
            return peer.synth_addr;
        }

        let synth_addr = self.alloc_synth();
        let idx = self.peers.len();
        let disco_shared = meta
            .disco_key
            .map(|pk| nacl_box_shared_key(disco_priv, &pk));
        if let Some(dk) = meta.disco_key {
            self.by_disco.insert(dk, idx);
        }
        for ep in &meta.endpoints {
            self.by_remote.insert(*ep, idx);
        }
        self.by_node.insert(meta.node_key, idx);
        self.by_synth.insert(synth_addr, idx);
        self.peers.push(Some(PeerState {
            node_key: meta.node_key,
            synth_addr,
            disco_key: meta.disco_key,
            disco_shared,
            home_derp: meta.home_derp,
            endpoints: meta.endpoints.clone(),
            best_direct: None,
            last_pong: None,
            last_probe: None,
        }));
        synth_addr
    }

    fn remove(&mut self, node_key: &[u8; 32]) {
        let Some(idx) = self.by_node.remove(node_key) else {
            return;
        };
        if let Some(slot) = self.peers.get_mut(idx)
            && let Some(peer) = slot.take()
        {
            self.by_synth.remove(&peer.synth_addr);
            if let Some(dk) = peer.disco_key {
                self.by_disco.remove(&dk);
            }
            for ep in &peer.endpoints {
                self.by_remote.remove(ep);
            }
            if let Some(best) = peer.best_direct {
                self.by_remote.remove(&best);
            }
        }
    }

    fn pick_derp(&self, preferred: u16) -> Option<DerpSender> {
        if preferred != 0
            && let Some(sender) = self.derps.get(&preferred)
        {
            return Some(sender.clone());
        }
        if self.home_derp != 0
            && let Some(sender) = self.derps.get(&self.home_derp)
        {
            return Some(sender.clone());
        }
        self.derps.values().next().cloned()
    }
}

#[derive(Clone)]
pub(crate) struct MagicState {
    disco_priv: [u8; 32],
    disco_pub: [u8; 32],
    node_pub: [u8; 32],
    udp4: Option<Arc<UdpSocket>>,
    udp6: Option<Arc<UdpSocket>>,
    table: Arc<Mutex<PeerTable>>,
}

impl MagicState {
    pub(crate) fn new(
        disco_priv: [u8; 32],
        disco_pub: [u8; 32],
        node_pub: [u8; 32],
        udp4: Option<Arc<UdpSocket>>,
        udp6: Option<Arc<UdpSocket>>,
    ) -> Self {
        MagicState {
            disco_priv,
            disco_pub,
            node_pub,
            udp4,
            udp6,
            table: Arc::new(Mutex::new(PeerTable::new())),
        }
    }

    pub(crate) fn upsert_peer(&self, meta: &PeerMeta) -> SocketAddr {
        lock(&self.table).upsert(&self.disco_priv, meta)
    }

    pub(crate) fn remove_peer(&self, node_key: &[u8; 32]) {
        lock(&self.table).remove(node_key);
    }

    pub(crate) fn set_home_derp(&self, region: u16) {
        lock(&self.table).home_derp = region;
    }

    pub(crate) fn register_derp(&self, region: u16, sender: DerpSender) {
        lock(&self.table).derps.insert(region, sender);
    }

    pub(crate) fn clear_derps(&self) {
        lock(&self.table).derps.clear();
    }

    pub(crate) fn add_reflexive_endpoint(&self, ep: SocketAddr) {
        let mut table = lock(&self.table);
        if !table.reflexive.contains(&ep) {
            table.reflexive.push(ep);
        }
    }

    pub(crate) fn local_endpoints(&self) -> Vec<SocketAddr> {
        let mut out = lock(&self.table).reflexive.clone();
        let port4 = self
            .udp4
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .filter(|p| *p != 0);
        let port6 = self
            .udp6
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .filter(|p| *p != 0);
        for ip in concord_platform::interface_addrs() {
            let port = match ip {
                IpAddr::V4(v4) if is_usable_local_v4(v4) => port4,
                IpAddr::V6(v6) if is_usable_local_v6(v6) => port6,
                _ => None,
            };
            if let Some(p) = port {
                let sa = SocketAddr::new(ip, p);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        out
    }

    fn send_udp_raw(&self, addr: SocketAddr, data: &[u8]) {
        let sock = match addr {
            SocketAddr::V4(_) => self.udp4.as_ref(),
            SocketAddr::V6(_) => self.udp6.as_ref(),
        };
        if let Some(sock) = sock {
            let _ = sock.try_send_to(data, addr);
        }
    }

    fn seal_disco(&self, shared: &[u8; 32], payload: &[u8]) -> Vec<u8> {
        let sealed = nacl_box_seal_precomputed(shared, payload);
        let mut out = Vec::with_capacity(DISCO_MAGIC.len() + 32 + sealed.len());
        out.extend_from_slice(DISCO_MAGIC);
        out.extend_from_slice(&self.disco_pub);
        out.extend_from_slice(&sealed);
        out
    }

    fn handle_disco(&self, raw: &[u8], remote_udp: Option<SocketAddr>) -> bool {
        if raw.len() < DISCO_MAGIC.len() + 32 || !raw.starts_with(DISCO_MAGIC) {
            return false;
        }
        let Some(rest) = raw.get(DISCO_MAGIC.len()..) else {
            return false;
        };
        let Some((sender_disco, sealed)) = rest.split_first_chunk::<32>() else {
            return true;
        };
        let (peer_idx, shared) = {
            let table = lock(&self.table);
            let Some(&idx) = table.by_disco.get(sender_disco) else {
                return true;
            };
            let Some(Some(peer)) = table.peers.get(idx) else {
                return true;
            };
            let Some(shared) = peer.disco_shared else {
                return true;
            };
            (idx, shared)
        };
        let Ok(plain) = nacl_box_open_precomputed(&shared, sealed) else {
            return true;
        };
        let [msg_type, _, body @ ..] = plain.as_slice() else {
            return true;
        };
        match *msg_type {
            DISCO_PING => {
                if let Some((txid, _)) = body.split_first_chunk::<12>() {
                    let reported_src = remote_udp
                        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                    let mut pong = Vec::with_capacity(2 + 12 + 18);
                    pong.extend_from_slice(&[DISCO_PONG, 0]);
                    pong.extend_from_slice(txid);
                    pong.extend_from_slice(&encode_addr_port(reported_src));
                    let pkt = self.seal_disco(&shared, &pong);
                    if let Some(src) = remote_udp {
                        self.send_udp_raw(src, &pkt);
                        let mut table = lock(&self.table);
                        if let Some(Some(peer)) = table.peers.get_mut(peer_idx)
                            && !peer.endpoints.contains(&src)
                        {
                            peer.endpoints.push(src);
                        }
                        table.by_remote.insert(src, peer_idx);
                    } else {
                        let derp_target =
                            {
                                let table = lock(&self.table);
                                table.peers.get(peer_idx).and_then(|p| p.as_ref()).and_then(
                                    |peer| {
                                        table.pick_derp(peer.home_derp).map(|s| (s, peer.node_key))
                                    },
                                )
                            };
                        if let Some((sender, node_key)) = derp_target {
                            let _ = sender.try_send(node_key, pkt);
                        }
                    }
                }
            }
            DISCO_PONG => {
                if let Some(src) = remote_udp {
                    let mut table = lock(&self.table);
                    if let Some(Some(peer)) = table.peers.get_mut(peer_idx) {
                        peer.best_direct = Some(src);
                        peer.last_pong = Some(Instant::now());
                    }
                    table.by_remote.insert(src, peer_idx);
                    if let Some(obs_slice) = body.get(12..30)
                        && let Some(observed) = decode_addr_port(obs_slice)
                        && !table.reflexive.contains(&observed)
                    {
                        table.reflexive.push(observed);
                    }
                }
            }
            DISCO_CALL_ME_MAYBE => {
                let mut addrs = Vec::new();
                for chunk in body.as_chunks::<18>().0 {
                    if let Some(ap) = decode_addr_port(chunk) {
                        addrs.push(ap);
                    }
                }
                if !addrs.is_empty() {
                    {
                        let mut table = lock(&self.table);
                        for ap in &addrs {
                            table.by_remote.insert(*ap, peer_idx);
                        }
                        if let Some(Some(peer)) = table.peers.get_mut(peer_idx) {
                            peer.endpoints = addrs.clone();
                        }
                    }
                    self.send_pings(&shared, &addrs);
                }
            }
            _ => {}
        }
        true
    }

    fn send_pings(&self, shared: &[u8; 32], endpoints: &[SocketAddr]) {
        let mut txid = [0u8; 12];
        rand::rng().fill_bytes(&mut txid);
        let mut ping = Vec::with_capacity(2 + 12 + 32);
        ping.extend_from_slice(&[DISCO_PING, 0]);
        ping.extend_from_slice(&txid);
        ping.extend_from_slice(&self.node_pub);
        let pkt = self.seal_disco(shared, &ping);
        for ep in endpoints {
            self.send_udp_raw(*ep, &pkt);
        }
    }

    fn try_probe_peer(&self, dst: SocketAddr) {
        let my_eps = self.local_endpoints();
        let probe = {
            let (shared, eps, peer_home_derp, nk) = {
                let mut table = lock(&self.table);
                let Some(&idx) = table.by_synth.get(&dst) else {
                    return;
                };
                let Some(Some(peer)) = table.peers.get_mut(idx) else {
                    return;
                };
                let now = Instant::now();
                if peer
                    .last_probe
                    .is_some_and(|last| now.duration_since(last) < PROBE_INTERVAL)
                {
                    return;
                }
                peer.last_probe = Some(now);
                let Some(shared) = peer.disco_shared else {
                    return;
                };
                (
                    shared,
                    peer.endpoints.clone(),
                    peer.home_derp,
                    peer.node_key,
                )
            };
            let derp_sender = lock(&self.table).pick_derp(peer_home_derp);
            (shared, eps, derp_sender, nk)
        };
        let (shared, eps, derp_sender, nk) = probe;
        self.send_pings(&shared, &eps);
        if let Some(sender) = derp_sender {
            let mut cmm = Vec::with_capacity(2 + my_eps.len() * 18);
            cmm.extend_from_slice(&[DISCO_CALL_ME_MAYBE, 0]);
            for ep in my_eps {
                cmm.extend_from_slice(&encode_addr_port(ep));
            }
            let pkt = self.seal_disco(&shared, &cmm);
            let _ = sender.try_send(nk, pkt);
        }
    }
}

fn encode_addr_port(addr: SocketAddr) -> [u8; 18] {
    let mut out = [0u8; 18];
    let ip16 = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    out[..16].copy_from_slice(&ip16);
    out[16..18].copy_from_slice(&addr.port().to_be_bytes());
    out
}

fn decode_addr_port(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 18 {
        return None;
    }
    let (ip_bytes, port_bytes) = bytes.split_first_chunk::<16>()?;
    let port = u16::from_be_bytes([*port_bytes.first()?, *port_bytes.get(1)?]);
    let v6 = Ipv6Addr::from(*ip_bytes);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    Some(SocketAddr::new(ip, port))
}

pub(crate) fn parse_stun_response(pkt: &[u8]) -> Option<SocketAddr> {
    if pkt.len() < 20 || pkt.get(0..2) != Some(&[0x01, 0x01]) {
        return None;
    }
    if pkt.get(4..8) != Some(&0x2112_A442u32.to_be_bytes()) {
        return None;
    }
    let mut idx = 20;
    while idx + 4 <= pkt.len() {
        let attr_type = u16::from_be_bytes([*pkt.get(idx)?, *pkt.get(idx + 1)?]);
        let attr_len = usize::from(u16::from_be_bytes([*pkt.get(idx + 2)?, *pkt.get(idx + 3)?]));
        idx += 4;
        let val = pkt.get(idx..idx + attr_len)?;
        // 0x0020 XOR-MAPPED-ADDRESS, 0x0001 MAPPED-ADDRESS
        if (attr_type == 0x0020 || attr_type == 0x0001) && val.len() >= 8 {
            let family = *val.get(1)?;
            let raw_port = u16::from_be_bytes([*val.get(2)?, *val.get(3)?]);
            let port = if attr_type == 0x0020 {
                raw_port ^ 0x2112
            } else {
                raw_port
            };
            if family == 0x01
                && let Some([_, _, _, _, a, b, c, d, ..]) = val.get(..8)
            {
                let mut ip = [*a, *b, *c, *d];
                if attr_type == 0x0020 {
                    let cookie = 0x2112_A442u32.to_be_bytes();
                    for (b, c) in ip.iter_mut().zip(cookie.iter()) {
                        *b ^= *c;
                    }
                }
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
            }
        }
        let padded = (attr_len + 3) & !3;
        idx += padded;
    }
    None
}

pub(crate) struct MagicFactory {
    state: Arc<MagicState>,
    derp_rx: Option<mpsc::Receiver<DerpEvent>>,
}

impl MagicFactory {
    pub(crate) fn new(state: Arc<MagicState>, derp_rx: mpsc::Receiver<DerpEvent>) -> Self {
        MagicFactory {
            state,
            derp_rx: Some(derp_rx),
        }
    }
}

#[derive(Clone)]
pub(crate) struct MagicSend {
    state: Arc<MagicState>,
}

pub(crate) struct MagicRecv {
    state: Arc<MagicState>,
    derp_rx: mpsc::Receiver<DerpEvent>,
    buf4: Vec<u8>,
    buf6: Vec<u8>,
}

impl UdpTransportFactory for MagicFactory {
    type Send = MagicSend;
    type Recv = MagicRecv;

    async fn bind(
        &mut self,
        _params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let derp_rx = self
            .derp_rx
            .take()
            .ok_or_else(|| io::Error::other("magicsock transport already bound"))?;
        Ok((
            MagicSend {
                state: self.state.clone(),
            },
            MagicRecv {
                state: self.state.clone(),
                derp_rx,
                buf4: vec![0u8; 65536],
                buf6: vec![0u8; 65536],
            },
        ))
    }
}

impl UdpSend for MagicSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, dst: SocketAddr) -> io::Result<()> {
        let (direct, needs_refresh, derp, node_key) = {
            let table = lock(&self.state.table);
            let Some(&idx) = table.by_synth.get(&dst) else {
                return Ok(());
            };
            let Some(Some(peer)) = table.peers.get(idx) else {
                return Ok(());
            };
            let fresh_direct = peer.best_direct.filter(|_| {
                peer.last_pong
                    .is_some_and(|ts| ts.elapsed() < DIRECT_PATH_TTL)
            });
            let needs_refresh = peer
                .last_pong
                .is_none_or(|ts| ts.elapsed() >= DIRECT_PATH_TTL / 2);
            let derp = table.pick_derp(peer.home_derp);
            (fresh_direct, needs_refresh, derp, peer.node_key)
        };
        if needs_refresh {
            self.state.try_probe_peer(dst);
        }
        if let Some(addr) = direct {
            self.state.send_udp_raw(addr, &packet);
            return Ok(());
        }
        if let Some(sender) = derp {
            let _ = sender.try_send(node_key, packet.to_vec());
        }
        Ok(())
    }
}

impl UdpRecv for MagicRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            tokio::select! {
                maybe_ev = self.derp_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    };
                    match ev {
                        DerpEvent::PeerGone { .. } => {}
                        DerpEvent::Packet { _region: _, src_key, payload } => {
                            if self.state.handle_disco(&payload, None) {
                                continue;
                            }
                            let synth = {
                                let table = lock(&self.state.table);
                                table
                                    .by_node
                                    .get(&src_key)
                                    .and_then(|&idx| table.peers.get(idx))
                                    .and_then(|p| p.as_ref().map(|x| x.synth_addr))
                            };
                            if let Some(synth) = synth {
                                let mut pkt = pool.get();
                                if payload.len() <= pkt.len()
                                    && let Some(slot) = pkt.get_mut(..payload.len())
                                {
                                    slot.copy_from_slice(&payload);
                                    pkt.truncate(payload.len());
                                    return Ok((pkt, synth));
                                }
                            }
                        }
                    }
                }
                res4 = async {
                    match &self.state.udp4 {
                        Some(sock) => sock.recv_from(&mut self.buf4).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (n, src) = match res4 {
                        Ok(ok) => ok,
                        Err(err) if is_transient_udp_error(&err) => {
                            tracing::debug!("tailscale udp4 transient recv error: {err}");
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    let slice = self.buf4.get(..n).unwrap_or(&[]);
                    if let Some(observed) = parse_stun_response(slice) {
                        self.state.add_reflexive_endpoint(observed);
                        continue;
                    }
                    if self.state.handle_disco(slice, Some(src)) {
                        continue;
                    }
                    let synth = {
                        let table = lock(&self.state.table);
                        table
                            .by_remote
                            .get(&src)
                            .and_then(|&idx| table.peers.get(idx))
                            .and_then(|p| p.as_ref().map(|x| x.synth_addr))
                    };
                    if let Some(synth) = synth {
                        let mut pkt = pool.get();
                        if slice.len() <= pkt.len()
                            && let Some(slot) = pkt.get_mut(..slice.len())
                        {
                            slot.copy_from_slice(slice);
                            pkt.truncate(slice.len());
                            return Ok((pkt, synth));
                        }
                    }
                }
                res6 = async {
                    match &self.state.udp6 {
                        Some(sock) => sock.recv_from(&mut self.buf6).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (n, src) = match res6 {
                        Ok(ok) => ok,
                        Err(err) if is_transient_udp_error(&err) => {
                            tracing::debug!("tailscale udp6 transient recv error: {err}");
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    let slice = self.buf6.get(..n).unwrap_or(&[]);
                    if let Some(observed) = parse_stun_response(slice) {
                        self.state.add_reflexive_endpoint(observed);
                        continue;
                    }
                    if self.state.handle_disco(slice, Some(src)) {
                        continue;
                    }
                    let synth = {
                        let table = lock(&self.state.table);
                        table
                            .by_remote
                            .get(&src)
                            .and_then(|&idx| table.peers.get(idx))
                            .and_then(|p| p.as_ref().map(|x| x.synth_addr))
                    };
                    if let Some(synth) = synth {
                        let mut pkt = pool.get();
                        if slice.len() <= pkt.len()
                            && let Some(slot) = pkt.get_mut(..slice.len())
                        {
                            slot.copy_from_slice(slice);
                            pkt.truncate(slice.len());
                            return Ok((pkt, synth));
                        }
                    }
                }
            }
        }
    }
}

fn is_usable_local_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_tailscale_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_tailscale_cgnat
}

fn is_usable_local_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_tailscale = seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0;
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_link_local
        && !is_tailscale
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
    ) || matches!(
        err.raw_os_error(),
        Some(100 | 101 | 110 | 111 | 113 | 10051 | 10052 | 10054 | 10065)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_udp_errors_are_ignored_for_recv() {
        let e = io::Error::new(io::ErrorKind::ConnectionRefused, "icmp unreachable");
        assert!(is_transient_udp_error(&e));
        assert!(!is_transient_udp_error(&io::Error::new(
            io::ErrorKind::BrokenPipe,
            "closed"
        )));
    }

    #[test]
    fn usable_local_addr_filter_excludes_loopback_link_local_and_tailnet() {
        assert!(!is_usable_local_v4(Ipv4Addr::LOCALHOST));
        assert!(!is_usable_local_v4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_usable_local_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_usable_local_v4(Ipv4Addr::new(192, 168, 1, 20)));

        assert!(!is_usable_local_v6(Ipv6Addr::LOCALHOST));
        assert!(!is_usable_local_v6("fe80::1".parse().unwrap()));
        assert!(!is_usable_local_v6("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(is_usable_local_v6("240e::1".parse().unwrap()));
    }

    #[test]
    fn disco_ping_over_derp_replies_over_derp() {
        let peer_disco_priv = [7u8; 32];
        let peer_disco_pub = crate::tailscale::crypto::curve25519_public(&peer_disco_priv);
        let my_disco_priv = [9u8; 32];
        let my_disco_pub = crate::tailscale::crypto::curve25519_public(&my_disco_priv);
        let peer_node = [3u8; 32];
        let state = MagicState::new(my_disco_priv, my_disco_pub, [1u8; 32], None, None);
        state.upsert_peer(&PeerMeta {
            node_key: peer_node,
            disco_key: Some(peer_disco_pub),
            home_derp: 1,
            endpoints: Vec::new(),
        });
        let (tx, mut rx) = mpsc::channel(4);
        state.register_derp(1, crate::tailscale::derp::DerpSender::for_test(tx));

        let shared = nacl_box_shared_key(&peer_disco_priv, &my_disco_pub);
        let mut ping = vec![DISCO_PING, 0];
        ping.extend_from_slice(&[5u8; 12]);
        ping.extend_from_slice(&peer_node);
        let sealed = nacl_box_seal_precomputed(&shared, &ping);
        let mut wire = Vec::new();
        wire.extend_from_slice(DISCO_MAGIC);
        wire.extend_from_slice(&peer_disco_pub);
        wire.extend_from_slice(&sealed);

        assert!(state.handle_disco(&wire, None));
        let (dst_key, reply) = rx.try_recv().unwrap();
        assert_eq!(dst_key, peer_node);
        let opened = nacl_box_open_precomputed(&shared, &reply[DISCO_MAGIC.len() + 32..]).unwrap();
        assert_eq!(opened[0], DISCO_PONG);
    }
}
