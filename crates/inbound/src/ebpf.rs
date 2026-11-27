use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_common::{Address, FlowHandler, InboundInfo, InboundKind, Tasks};
use concord_platform::Platform;
use concord_platform::ebpf::{EbpfConfig, EbpfRuntime};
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

struct RunningEbpf {
    config: EbpfConfig,
    runtime: Arc<EbpfRuntime>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningEbpf {
    async fn stop(self) {
        self.cancel.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
        if let Ok(rt) = Arc::try_unwrap(self.runtime) {
            rt.stop();
        }
    }
}

struct EbpfTransparent {
    runtime: Arc<EbpfRuntime>,
}

impl Transparent for EbpfTransparent {
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr> {
        conn.local_addr()
    }

    fn make_transparent(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::make_transparent(socket, is_v6)
    }

    fn prepare_udp(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::prepare_tproxy_udp(socket, is_v6)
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

/// Manages an active eBPF `tc + socket_assign` runtime and its isolated NetNS listeners.
pub struct EbpfListener {
    shared: Arc<Shared>,
    running: tokio::sync::Mutex<Option<RunningEbpf>>,
    active_runtime: Mutex<Option<Arc<EbpfRuntime>>>,
}

impl EbpfListener {
    pub fn new() -> Self {
        EbpfListener {
            shared: Arc::new(Shared::new(Policy::from_spec(&ListenSpec::default()))),
            running: tokio::sync::Mutex::new(None),
            active_runtime: Mutex::new(None),
        }
    }

    pub async fn reconcile(
        &self,
        config: &EbpfConfig,
        spec: &ListenSpec,
        handler: Arc<dyn FlowHandler>,
        platform: &Arc<dyn Platform>,
        tasks: &Tasks,
    ) -> io::Result<Option<Arc<EbpfRuntime>>> {
        self.shared.update(handler, Policy::from_spec(spec));
        let mut slot = self.running.lock().await;

        if !config.enable {
            if let Some(old) = slot.take() {
                *lock(&self.active_runtime) = None;
                old.stop().await;
            }
            return Ok(None);
        }

        if let Some(current) = slot.as_ref()
            && &current.config == config
        {
            return Ok(Some(Arc::clone(&current.runtime)));
        }

        if let Some(old) = slot.take() {
            *lock(&self.active_runtime) = None;
            old.stop().await;
        }

        let (runtime, bundle) = EbpfRuntime::start(config.clone(), platform.as_ref())?;
        let runtime = Arc::new(runtime);
        let transparent: Arc<dyn Transparent> = Arc::new(EbpfTransparent {
            runtime: Arc::clone(&runtime),
        });
        let ctx = Arc::new(ListenCtx {
            shared: Arc::clone(&self.shared),
            name: Arc::from(if config.tag.is_empty() {
                "ebpf"
            } else {
                config.tag.as_str()
            }),
            assoc: Arc::new(Associations::default()),
        });
        let cancel = CancellationToken::new();
        let mut handles = Vec::new();

        for std_tcp in [Some(bundle.tcp_v4), bundle.tcp_v6].into_iter().flatten() {
            let listener = TcpListener::from_std(std_tcp)?;
            let local = listener.local_addr()?;
            let accept_ctx = Arc::clone(&ctx);
            let accept_rt = Arc::clone(&runtime);
            let child_tasks = tasks.clone();
            handles.push(tasks.spawn(accept_loop(
                listener,
                cancel.clone(),
                move |stream, from| {
                    handle_ebpf_tcp(&accept_ctx, &accept_rt, stream, from, local, &child_tasks);
                },
            )));
        }

        for std_udp in [Some(bundle.udp_v4), bundle.udp_v6].into_iter().flatten() {
            let socket = UdpSocket::from_std(std_udp)?;
            handles.push(tasks.spawn(tproxy_udp::run(
                Arc::clone(&ctx),
                socket,
                Arc::clone(&transparent),
                cancel.clone(),
                tasks.clone(),
            )));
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

    pub async fn stop(&self) {
        if let Some(old) = self.running.lock().await.take() {
            *lock(&self.active_runtime) = None;
            old.stop().await;
        }
    }

    pub fn sync_network_state(&self, platform: &dyn Platform, excluded: &[String]) {
        let rt = lock(&self.active_runtime).clone();
        if let Some(rt) = rt {
            rt.sync_network_state(platform, excluded);
        }
    }
}

impl Default for EbpfListener {
    fn default() -> Self {
        Self::new()
    }
}

fn handle_ebpf_tcp(
    ctx: &Arc<ListenCtx>,
    runtime: &Arc<EbpfRuntime>,
    stream: TcpStream,
    from: SocketAddr,
    listener: SocketAddr,
    _tasks: &Tasks,
) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let peer = Peer {
        src: unmap_addr(from),
        local: unmap_addr(listener),
    };
    let dst_addr = unmap_addr(local);
    let mut meta = ctx.tcp_meta(
        InboundKind::Ebpf,
        &peer,
        Address::from(dst_addr),
        Client::default(),
    );
    if let Some(ebpf_meta) = runtime.lookup_tcp_meta(peer.src, dst_addr) {
        meta.inbound.ingress_iface = interface_name_cached(ebpf_meta.interface_index);
    }
    ctx.hand_off(meta, Box::new(stream));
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
