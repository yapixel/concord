use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use arc_swap::ArcSwap;
use concord_common::packet::PacketBuf;
use concord_common::sync::lock;
use concord_common::{Address, HostResolver, Initiator, PacketSession, Tasks};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};

use super::wire::{DNSConfigMsg, NodeMsg};

pub(crate) const MAGIC_DNS_ADDR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 100));
const MAGIC_DNS_TTL_SECS: u32 = 60;

#[derive(Default, Clone)]
struct DnsTable {
    hosts: HashMap<String, Vec<IpAddr>>,
    search_domains: Vec<String>,
}

pub(crate) struct MagicDns {
    state: ArcSwap<DnsTable>,
}

impl MagicDns {
    pub(crate) fn new() -> Self {
        MagicDns {
            state: ArcSwap::from_pointee(DnsTable::default()),
        }
    }

    pub(crate) fn update(
        &self,
        self_node: Option<&NodeMsg>,
        peers: &[NodeMsg],
        dns: Option<&DNSConfigMsg>,
        tailnet_domain: &str,
    ) {
        let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for node in self_node.into_iter().chain(peers.iter()) {
            let ips: Vec<IpAddr> = node
                .addresses
                .iter()
                .filter_map(|cidr| cidr.split('/').next()?.parse::<IpAddr>().ok())
                .collect();
            if ips.is_empty() {
                continue;
            }
            let fqdn = normalize_dns_name(&node.name);
            if !fqdn.is_empty() {
                hosts
                    .entry(fqdn.clone())
                    .or_default()
                    .extend(ips.iter().copied());
                if let Some((short, _)) = fqdn.split_once('.') {
                    hosts
                        .entry(short.to_string())
                        .or_default()
                        .extend(ips.iter().copied());
                }
            }
        }
        let mut search_domains = Vec::new();
        if let Some(cfg) = dns {
            for rec in &cfg.extra_records {
                let name = normalize_dns_name(&rec.name);
                if !name.is_empty()
                    && let Ok(ip) = rec.value.parse::<IpAddr>()
                {
                    hosts.entry(name).or_default().push(ip);
                }
            }
            for dom in &cfg.domains {
                let clean = normalize_dns_name(dom);
                if !clean.is_empty() && !search_domains.contains(&clean) {
                    search_domains.push(clean);
                }
            }
        }
        let dom = normalize_dns_name(tailnet_domain);
        if !dom.is_empty() && !search_domains.contains(&dom) {
            search_domains.push(dom);
        }
        self.state.store(Arc::new(DnsTable {
            hosts,
            search_domains,
        }));
    }

    pub(crate) fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        let key = normalize_dns_name(host);
        if key.is_empty() {
            return None;
        }
        let guard = self.state.load();
        if let Some(ips) = guard.hosts.get(&key) {
            return Some(ips.clone());
        }
        if !key.contains('.') {
            for dom in &guard.search_domains {
                let candidate = format!("{key}.{dom}");
                if let Some(ips) = guard.hosts.get(&candidate) {
                    return Some(ips.clone());
                }
            }
        }
        None
    }

    pub(crate) fn answer_local(&self, query: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let req = Message::from_vec(query)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let Some(question) = req.queries.first() else {
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.response_code = ResponseCode::FormErr;
            return resp
                .to_vec()
                .map(Some)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
        };
        let qname = question.name.to_string();
        let Some(ips) = self.lookup(&qname) else {
            return Ok(None);
        };
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.metadata.message_type = MessageType::Response;
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = ResponseCode::NoError;
        resp.queries.push(question.clone());

        for ip in ips {
            match (question.query_type, ip) {
                (RecordType::A, IpAddr::V4(v4)) => {
                    resp.answers.push(Record::from_rdata(
                        question.name.clone(),
                        MAGIC_DNS_TTL_SECS,
                        RData::A(A::from(v4)),
                    ));
                }
                (RecordType::AAAA, IpAddr::V6(v6)) => {
                    resp.answers.push(Record::from_rdata(
                        question.name.clone(),
                        MAGIC_DNS_TTL_SECS,
                        RData::AAAA(AAAA::from(v6)),
                    ));
                }
                _ => {}
            }
        }
        resp.to_vec()
            .map(Some)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Default)]
struct Queue {
    items: VecDeque<(Address, PacketBuf)>,
    waker: Option<Waker>,
    closed: bool,
}

impl Queue {
    fn push(&mut self, addr: Address, bytes: Vec<u8>) {
        if self.closed {
            return;
        }
        self.items.push_back((addr, PacketBuf::from_slice(&bytes)));
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

pub(crate) struct MagicDnsSession {
    magic_dns: Arc<MagicDns>,
    host_resolver: Arc<dyn HostResolver>,
    tasks: Tasks,
    queue: Arc<Mutex<Queue>>,
}

impl MagicDnsSession {
    pub(crate) fn new(
        magic_dns: Arc<MagicDns>,
        host_resolver: Arc<dyn HostResolver>,
        tasks: Tasks,
    ) -> Self {
        MagicDnsSession {
            magic_dns,
            host_resolver,
            tasks,
            queue: Arc::new(Mutex::new(Queue::default())),
        }
    }
}

impl PacketSession for MagicDnsSession {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let query = pkt.as_slice().to_vec();
        match self.magic_dns.answer_local(&query) {
            Ok(Some(reply)) => {
                lock(&self.queue).push(dst.clone(), reply);
                return Poll::Ready(Ok(()));
            }
            Err(err) => return Poll::Ready(Err(err)),
            Ok(None) => {}
        }

        let resolver = self.host_resolver.clone();
        let queue = self.queue.clone();
        let dst = dst.clone();
        let _ = self.tasks.spawn_detached(async move {
            let Ok(req) = Message::from_vec(&query) else {
                return;
            };
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.message_type = MessageType::Response;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            if let Some(q) = req.queries.first() {
                resp.queries.push(q.clone());
                let qname = normalize_dns_name(&q.name.to_string());
                if let Ok(ips) = resolver
                    .lookup(&qname, concord_common::IpVersion::Dual, Initiator::Other)
                    .await
                {
                    resp.metadata.response_code = ResponseCode::NoError;
                    for ip in ips.v4.into_iter().chain(ips.v6) {
                        match (q.query_type, ip) {
                            (RecordType::A, IpAddr::V4(v4)) => {
                                resp.answers.push(Record::from_rdata(
                                    q.name.clone(),
                                    MAGIC_DNS_TTL_SECS,
                                    RData::A(A::from(v4)),
                                ));
                            }
                            (RecordType::AAAA, IpAddr::V6(v6)) => {
                                resp.answers.push(Record::from_rdata(
                                    q.name.clone(),
                                    MAGIC_DNS_TTL_SECS,
                                    RData::AAAA(AAAA::from(v6)),
                                ));
                            }
                            _ => {}
                        }
                    }
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
            } else {
                resp.metadata.response_code = ResponseCode::FormErr;
            }
            if let Ok(bytes) = resp.to_vec() {
                lock(&queue).push(dst, bytes);
            }
        });
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        let mut q = lock(&self.queue);
        if let Some((addr, reply)) = q.items.pop_front() {
            *buf = reply;
            return Poll::Ready(Ok(addr));
        }
        if q.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        q.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn close(&self) {
        let mut q = lock(&self.queue);
        q.closed = true;
        if let Some(waker) = q.waker.take() {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    #[test]
    fn resolves_short_and_fqdn_magic_dns_and_builds_udp_reply() {
        let mdns = MagicDns::new();
        let peer = NodeMsg {
            id: 2,
            name: "homeserver.tail1234.ts.net.".into(),
            key: String::new(),
            disco_key: String::new(),
            addresses: vec!["100.64.0.10/32".into()],
            allowed_ips: None,
            endpoints: Vec::new(),
            home_derp: 1,
            legacy_derp: String::new(),
            primary_routes: Vec::new(),
        };
        mdns.update(None, &[peer], None, "tail1234.ts.net");
        assert_eq!(
            mdns.lookup("homeserver"),
            Some(vec![IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 10))])
        );
        assert_eq!(
            mdns.lookup("homeserver.tail1234.ts.net."),
            Some(vec![IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 10))])
        );

        let mut req = Message::query();
        req.add_query(Query::query(
            Name::from_str("homeserver.").unwrap(),
            RecordType::A,
        ));
        let query_bytes = req.to_vec().unwrap();
        let reply = mdns.answer_local(&query_bytes).unwrap().unwrap();
        let parsed = Message::from_vec(&reply).unwrap();
        assert_eq!(parsed.answers.len(), 1);
    }
}
