use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread::JoinHandle;

use concord_common::sync::lock;
use futures_util::TryStreamExt;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags};
use rtnetlink::packet_route::link::{InfoData, InfoKind, InfoVeth, LinkMessage};
use rtnetlink::packet_route::neighbour::NeighbourState;
use rtnetlink::packet_route::route::{RouteFlags, RouteScope, RouteType};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::{Handle, IpVersion, LinkMessageBuilder, LinkUnspec, LinkVeth, RouteMessageBuilder};
use socket2::{Domain, Protocol, Socket, Type};

use super::abi::DEFAULT_TC_ROUTING_MARK;
use super::{EbpfSocketBundle, validate_iface_name};
use crate::{
    bind_foreign_udp_with_fragment, make_transparent, prepare_listener,
    prepare_tproxy_udp_with_fragment,
};

static VETH_SEQ: AtomicU32 = AtomicU32::new(1);

const PRIV_GW4: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 1);
const PRIV_IP4: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 2);
const PRIV_GW6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const PRIV_IP6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const POLICY_TABLE: u32 = 2027;
const POLICY_PRIO: u32 = 8999;

pub struct DeliveryLink {
    pub redirect_name: String,
    pub delivery_name: String,
    pub redirect_ifindex: u32,
    pub delivery_mac: [u8; 6],
    pub policy_table: u32,
    pub policy_prio: u32,
    pub policy_mark: u32,
    pub ipv6: bool,
}

type Task = Box<dyn FnOnce() + Send + 'static>;

/// Owns an unnamed network namespace (`CLONE_NEWNET`) isolated inside one dedicated OS thread so
/// Tokio executor threads never change their namespace.
pub struct NetNsWorker {
    tx: Mutex<Option<mpsc::Sender<Task>>>,
    priv_ns_fd: OwnedFd,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl NetNsWorker {
    pub fn spawn() -> io::Result<Self> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<io::Result<OwnedFd>>(1);
        let (task_tx, task_rx) = mpsc::channel::<Task>();

        let thread = std::thread::Builder::new()
            .name("concord-ebpf-netns".into())
            .spawn(move || {
                // SAFETY: `unshare(CLONE_NEWNET)` creates a private network namespace for this OS thread.
                if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                    let _ = ready_tx.send(Err(io::Error::last_os_error()));
                    return;
                }
                let ns_file = match std::fs::File::open("/proc/thread-self/ns/net")
                    .or_else(|_| std::fs::File::open("/proc/self/ns/net"))
                {
                    Ok(f) => f,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                let owned_fd = OwnedFd::from(ns_file);
                let _ = ready_tx.send(Ok(owned_fd));

                while let Ok(task) = task_rx.recv() {
                    task();
                }
            })?;

        let priv_ns_fd = ready_rx
            .recv()
            .map_err(|_| io::Error::other("eBPF netns worker exited unexpectedly"))??;

        let worker = NetNsWorker {
            tx: Mutex::new(Some(task_tx)),
            priv_ns_fd,
            thread: Mutex::new(Some(thread)),
        };
        worker.run_in_priv_ns(bring_loopback_up)?;
        Ok(worker)
    }

    pub fn run_in_priv_ns<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let tx = lock(&self.tx)
            .as_ref()
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        tx.send(Box::new(move || {
            let _ = done_tx.send(f());
        }))
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        done_rx
            .recv()
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
    }

    pub fn bind_listeners(&self, ipv6: bool, udp_fragment: bool) -> io::Result<EbpfSocketBundle> {
        self.run_in_priv_ns(move || bind_listeners_in_ns(ipv6, udp_fragment))
    }

    pub fn bind_foreign_udp(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        udp_fragment: bool,
    ) -> io::Result<std::net::UdpSocket> {
        self.run_in_priv_ns(move || bind_foreign_udp_with_fragment(from, to, udp_fragment))
    }

    pub fn setup_isolated_delivery(
        &self,
        ipv6: bool,
        reply_ifaces: &[String],
    ) -> io::Result<DeliveryLink> {
        let reply_mtu = compute_reply_mtu(reply_ifaces);
        let (host_name, peer_name) = alloc_veth_names()?;
        let host_mac = random_local_mac();
        let peer_mac = random_local_mac();
        let priv_fd = self.priv_ns_fd.as_raw_fd();

        // Create veth pair in host netns with peer placed in priv_ns_fd, then add host policy routes.
        let (redirect_ifindex, table, prio) = run_netlink(|handle| {
            let hn = host_name.clone();
            let pn = peer_name.clone();
            async move {
                let peer_msg = LinkMessageBuilder::<LinkUnspec>::new()
                    .name(pn)
                    .mtu(65535)
                    .address(peer_mac.to_vec())
                    .setns_by_fd(priv_fd)
                    .build();
                let host_msg = LinkMessageBuilder::<LinkVeth>::new_with_info_kind(InfoKind::Veth)
                    .name(hn.clone())
                    .mtu(65535)
                    .address(host_mac.to_vec())
                    .set_info_data(InfoData::Veth(InfoVeth::Peer(peer_msg)))
                    .build();
                handle
                    .link()
                    .add(host_msg)
                    .execute()
                    .await
                    .map_err(nl_err)?;

                let host_link = find_link_by_name(&handle, &hn).await?;
                let redirect_idx = host_link.header.index;
                if let Err(err) = set_link_up(&handle, redirect_idx).await {
                    let _ = handle.link().del(redirect_idx).execute().await;
                    return Err(err);
                }

                let lo_idx = find_link_by_name(&handle, "lo").await?.header.index;
                let (table, prio) = (POLICY_TABLE, POLICY_PRIO);
                let _ = cleanup_policy_routing(&handle, table, prio, DEFAULT_TC_ROUTING_MARK, ipv6)
                    .await;
                if let Err(err) = install_policy_routing(
                    &handle,
                    lo_idx,
                    table,
                    prio,
                    DEFAULT_TC_ROUTING_MARK,
                    ipv6,
                )
                .await
                {
                    let _ =
                        cleanup_policy_routing(&handle, table, prio, DEFAULT_TC_ROUTING_MARK, ipv6)
                            .await;
                    let _ = handle.link().del(redirect_idx).execute().await;
                    return Err(err);
                }
                Ok((redirect_idx, table, prio))
            }
        })?;

        let delivery = DeliveryLink {
            redirect_name: host_name,
            delivery_name: peer_name.clone(),
            redirect_ifindex,
            delivery_mac: peer_mac,
            policy_table: table,
            policy_prio: prio,
            policy_mark: DEFAULT_TC_ROUTING_MARK,
            ipv6,
        };

        // Configure private netns end (`sbd*`) inside the NetNS worker thread; roll back host state on error.
        if let Err(err) =
            self.run_in_priv_ns(move || configure_priv_veth(&peer_name, host_mac, reply_mtu, ipv6))
        {
            let _ = self.teardown_delivery(delivery);
            return Err(err);
        }

        Ok(delivery)
    }

    pub fn teardown_delivery(&self, delivery: DeliveryLink) -> io::Result<()> {
        run_netlink(|handle| async move {
            let _ = cleanup_policy_routing(
                &handle,
                delivery.policy_table,
                delivery.policy_prio,
                delivery.policy_mark,
                delivery.ipv6,
            )
            .await;
            let _ = handle.link().del(delivery.redirect_ifindex).execute().await;
            Ok(())
        })
    }

    pub fn shutdown(&self) -> io::Result<()> {
        lock(&self.tx).take();
        if let Some(handle) = lock(&self.thread).take() {
            let _ = handle.join();
        }
        Ok(())
    }
}

impl Drop for NetNsWorker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn bring_loopback_up() -> io::Result<()> {
    run_netlink(|handle| async move {
        let lo = find_link_by_name(&handle, "lo").await?;
        set_link_up(&handle, lo.header.index).await
    })
}

fn configure_priv_veth(
    peer_name: &str,
    host_mac: [u8; 6],
    reply_mtu: u32,
    ipv6: bool,
) -> io::Result<()> {
    validate_iface_name(peer_name)?;
    write_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0", false)?;
    write_sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0", false)?;
    write_sysctl(
        &format!("/proc/sys/net/ipv4/conf/{peer_name}/rp_filter"),
        "0",
        false,
    )?;
    write_sysctl(
        &format!("/proc/sys/net/ipv4/conf/{peer_name}/accept_local"),
        "1",
        false,
    )?;
    write_sysctl(
        &format!("/proc/sys/net/ipv4/conf/{peer_name}/route_localnet"),
        "1",
        false,
    )?;
    let _ = write_sysctl("/proc/sys/net/ipv4/tcp_max_tw_buckets", "0", true);

    let peer_name = peer_name.to_string();
    run_netlink(|handle| async move {
        let dev = find_link_by_name(&handle, &peer_name).await?;
        let idx = dev.header.index;
        set_link_up(&handle, idx).await?;

        handle
            .address()
            .add(idx, IpAddr::V4(PRIV_IP4), 32)
            .execute()
            .await
            .or_else(ignore_exists)?;
        handle
            .neighbours()
            .add(idx, IpAddr::V4(PRIV_GW4))
            .link_layer_address(&host_mac)
            .state(NeighbourState::Permanent)
            .replace()
            .execute()
            .await
            .map_err(nl_err)?;

        let mut r4 = RouteMessageBuilder::<Ipv4Addr>::new()
            .output_interface(idx)
            .gateway(PRIV_GW4)
            .table_id(254)
            .scope(RouteScope::Universe)
            .kind(RouteType::Unicast)
            .build();
        r4.header.flags |= RouteFlags::Onlink;
        r4.attributes
            .push(rtnetlink::packet_route::route::RouteAttribute::Metrics(
                vec![rtnetlink::packet_route::route::RouteMetric::Mtu(reply_mtu)],
            ));
        handle
            .route()
            .add(r4)
            .replace()
            .execute()
            .await
            .map_err(nl_err)?;

        if ipv6 {
            let mut req = handle.address().add(idx, IpAddr::V6(PRIV_IP6), 128);
            req.message_mut()
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
            req.execute().await.or_else(ignore_exists)?;

            handle
                .neighbours()
                .add(idx, IpAddr::V6(PRIV_GW6))
                .link_layer_address(&host_mac)
                .state(NeighbourState::Permanent)
                .replace()
                .execute()
                .await
                .map_err(nl_err)?;

            let mut r6 = RouteMessageBuilder::<Ipv6Addr>::new()
                .output_interface(idx)
                .gateway(PRIV_GW6)
                .table_id(254)
                .scope(RouteScope::Universe)
                .kind(RouteType::Unicast)
                .build();
            r6.header.flags |= RouteFlags::Onlink;
            r6.attributes
                .push(rtnetlink::packet_route::route::RouteAttribute::Metrics(
                    vec![rtnetlink::packet_route::route::RouteMetric::Mtu(reply_mtu)],
                ));
            handle
                .route()
                .add(r6)
                .replace()
                .execute()
                .await
                .map_err(nl_err)?;
        }
        Ok(())
    })
}

pub(crate) fn bind_listeners_in_ns(ipv6: bool, udp_fragment: bool) -> io::Result<EbpfSocketBundle> {
    let tcp4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    prepare_listener(&tcp4, false)?;
    make_transparent(&tcp4, false)?;
    tcp4.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into())?;
    tcp4.listen(1024)?;
    tcp4.set_nonblocking(true)?;
    let port = tcp4
        .local_addr()?
        .as_socket()
        .map(|sa| sa.port())
        .ok_or_else(|| io::Error::other("missing eBPF TCP listener port"))?;

    let tcp6 = if ipv6 {
        let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        s.set_only_v6(true)?;
        prepare_listener(&s, false)?;
        make_transparent(&s, true)?;
        s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)).into())?;
        s.listen(1024)?;
        s.set_nonblocking(true)?;
        Some(s.into())
    } else {
        None
    };

    let udp4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    udp4.set_reuse_address(true)?;
    prepare_tproxy_udp_with_fragment(&udp4, false, udp_fragment)?;
    udp4.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).into())?;
    udp4.set_nonblocking(true)?;

    let udp6 = if ipv6 {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(true)?;
        s.set_reuse_address(true)?;
        prepare_tproxy_udp_with_fragment(&s, true, udp_fragment)?;
        s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)).into())?;
        s.set_nonblocking(true)?;
        Some(s.into())
    } else {
        None
    };

    Ok(EbpfSocketBundle {
        listener_port: port,
        tcp_v4: tcp4.into(),
        tcp_v6: tcp6,
        udp_v4: udp4.into(),
        udp_v6: udp6,
    })
}

async fn install_policy_routing(
    handle: &Handle,
    lo_idx: u32,
    table: u32,
    prio: u32,
    mark: u32,
    ipv6: bool,
) -> io::Result<()> {
    for (addr, prefix) in [(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1)] {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(addr, prefix)
            .output_interface(lo_idx)
            .table_id(table)
            .scope(RouteScope::Host)
            .kind(RouteType::Local)
            .build();
        handle.route().add(route).execute().await.map_err(nl_err)?;
    }
    let mut rule4 = handle
        .rule()
        .add()
        .v4()
        .action(RuleAction::ToTable)
        .table_id(table)
        .priority(prio)
        .fw_mark(mark);
    rule4
        .message_mut()
        .attributes
        .push(RuleAttribute::FwMask(mark));
    rule4.execute().await.map_err(nl_err)?;

    if ipv6 {
        for (addr, prefix) in [
            (Ipv6Addr::UNSPECIFIED, 1),
            (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
        ] {
            let route = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(addr, prefix)
                .output_interface(lo_idx)
                .table_id(table)
                .scope(RouteScope::Universe)
                .kind(RouteType::Local)
                .build();
            handle.route().add(route).execute().await.map_err(nl_err)?;
        }
        let mut rule6 = handle
            .rule()
            .add()
            .v6()
            .action(RuleAction::ToTable)
            .table_id(table)
            .priority(prio)
            .fw_mark(mark);
        rule6
            .message_mut()
            .attributes
            .push(RuleAttribute::FwMask(mark));
        rule6.execute().await.map_err(nl_err)?;
    }
    Ok(())
}

async fn cleanup_policy_routing(
    handle: &Handle,
    table: u32,
    prio: u32,
    mark: u32,
    ipv6: bool,
) -> io::Result<()> {
    let mut rules4 = handle.rule().get(IpVersion::V4).execute();
    while let Ok(Some(rule)) = rules4.try_next().await {
        if matches_mark_rule(&rule, mark, table, prio) {
            let _ = handle.rule().del(rule).execute().await;
        }
    }
    let mut routes4 = handle
        .route()
        .get(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(table)
                .build(),
        )
        .execute();
    while let Ok(Some(r)) = routes4.try_next().await {
        if r.header.table as u32 == table {
            let _ = handle.route().del(r).execute().await;
        }
    }
    if ipv6 {
        let mut rules6 = handle.rule().get(IpVersion::V6).execute();
        while let Ok(Some(rule)) = rules6.try_next().await {
            if matches_mark_rule(&rule, mark, table, prio) {
                let _ = handle.rule().del(rule).execute().await;
            }
        }
        let mut routes6 = handle
            .route()
            .get(
                RouteMessageBuilder::<Ipv6Addr>::new()
                    .table_id(table)
                    .build(),
            )
            .execute();
        while let Ok(Some(r)) = routes6.try_next().await {
            if r.header.table as u32 == table {
                let _ = handle.route().del(r).execute().await;
            }
        }
    }
    Ok(())
}

fn matches_mark_rule(rule: &RuleMessage, mark: u32, table: u32, prio: u32) -> bool {
    let has_table = rule
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Table(t) if *t == table));
    let has_prio = rule
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == prio));
    let has_mark = rule
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::FwMark(m) if *m == mark));
    has_table && has_prio && has_mark
}

async fn find_link_by_name(handle: &Handle, name: &str) -> io::Result<LinkMessage> {
    let mut stream = handle.link().get().match_name(name.to_string()).execute();
    stream.try_next().await.map_err(nl_err)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {name} not found"),
        )
    })
}

async fn set_link_up(handle: &Handle, index: u32) -> io::Result<()> {
    let msg = LinkMessageBuilder::<LinkUnspec>::new()
        .index(index)
        .up()
        .build();
    handle.link().set(msg).execute().await.map_err(nl_err)
}

fn run_netlink<T, F, Fut>(op: F) -> io::Result<T>
where
    F: FnOnce(Handle) -> Fut + Send,
    Fut: std::future::Future<Output = io::Result<T>> + Send,
    T: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        return std::thread::scope(|scope| {
            scope
                .spawn(|| run_netlink_blocking(op))
                .join()
                .map_err(|_| io::Error::other("netlink helper thread panicked"))?
        });
    }
    run_netlink_blocking(op)
}

fn run_netlink_blocking<T, F, Fut>(op: F) -> io::Result<T>
where
    F: FnOnce(Handle) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    rt.block_on(async move {
        let (conn, handle, _) = rtnetlink::new_connection()?;
        tokio::select! {
            _ = conn => Err(io::Error::new(io::ErrorKind::BrokenPipe, "netlink connection closed")),
            res = op(handle) => res,
        }
    })
}

fn alloc_veth_names() -> io::Result<(String, String)> {
    // SAFETY: `getpid()` always returns a valid PID.
    let pid = unsafe { libc::getpid() } as u32 & 0xffff;
    let seq = VETH_SEQ.fetch_add(1, Ordering::Relaxed) & 0xffff;
    let host = format!("sbt{pid:04x}{seq:04x}");
    let peer = format!("sbd{pid:04x}{seq:04x}");
    validate_iface_name(&host)?;
    validate_iface_name(&peer)?;
    Ok((host, peer))
}

fn random_local_mac() -> [u8; 6] {
    let mut mac = [0u8; 6];
    let seed = VETH_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    // SAFETY: `getpid()` always returns the calling process PID.
    let pid_low = (unsafe { libc::getpid() } & 0xff) as u8;
    mac[0] = 0x02;
    mac[1] = seed[0] ^ 0x53;
    mac[2] = seed[1] ^ 0x42;
    mac[3] = seed[2] ^ 0x45;
    mac[4] = seed[3] ^ 0x42;
    mac[5] = pid_low;
    mac
}

fn compute_reply_mtu(ifaces: &[String]) -> u32 {
    let mut best = 65535u32;
    for iface in ifaces {
        if validate_iface_name(iface).is_err() {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
            && let Ok(mtu) = text.trim().parse::<u32>()
            && mtu > 0
        {
            best = best.min(mtu);
        }
    }
    if best == 65535 { 1500 } else { best }
}

fn write_sysctl(path: &str, value: &str, optional: bool) -> io::Result<()> {
    match std::fs::read_to_string(path) {
        Ok(cur) if cur.trim() == value => return Ok(()),
        Ok(_) => {}
        Err(err)
            if optional
                && matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err),
    }
    match std::fs::write(path, value) {
        Ok(()) => Ok(()),
        Err(err)
            if optional
                && matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn ignore_exists(err: rtnetlink::Error) -> io::Result<()> {
    if let rtnetlink::Error::NetlinkError(ref msg) = err
        && msg.raw_code().abs() == libc::EEXIST
    {
        return Ok(());
    }
    Err(nl_err(err))
}

fn nl_err(err: rtnetlink::Error) -> io::Error {
    match err {
        rtnetlink::Error::NetlinkError(msg) => io::Error::from_raw_os_error(msg.raw_code().abs()),
        other => io::Error::other(other),
    }
}
