#![allow(
    clippy::indexing_slicing,
    reason = "Fixed-size MAC and LPM byte buffers verified against ABI constants"
)]

use std::ffi::CString;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aya::maps::{Array, HashMap, MapData, SockMap};
use aya::programs::tc::{self, NlOptions, SchedClassifier, TcAttach, TcAttachType, TcHandle};
use aya::{Ebpf, EbpfLoader};
use concord_common::RawSocket;
use concord_common::sync::lock;
use ipnetwork::IpNetwork;

use super::abi::{
    DEFAULT_TC_ROUTING_MARK, SELF_BYPASS_CAP, SO_COOKIE_OPT, SOCKET_METADATA_SELF_BYPASS,
    TC_ASSIGNMENT_CAP_ANDROID, TC_ASSIGNMENT_CAP_LINUX, TC_FLAG_IPV4, TC_FLAG_LOCAL_BYPASS_IPV4,
    TC_FLAG_LOCAL_BYPASS_IPV6, TC_FLAG_LOCAL_BYPASS_PORT, TC_FLAG_LOCAL_IPV6, TC_FLAG_SHARED_IPV6,
    TC_FLAG_TCP, TC_FLAG_UDP, TC_NETWORK_GEN_MASK, TcAssignKey, TcAssignValue, TcControl,
    TcReturnValue, split_cidrs,
};
use super::policy::{
    map_err, populate_static_policies, replace_ports, sync_lpm4_gate, sync_lpm6_gate,
};
use super::{EbpfConfig, EbpfPortRange, validate_iface_name};
use crate::Platform;

#[cfg(target_endian = "little")]
const TC_BPF_ELF: &[u8] = include_bytes!("../../assets/ebpf/tc_bpfel.o");

const IDLE_FLOW_TIMEOUT_NS: u64 = 120_000_000_000;
const MONOTONIC_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

pub struct SelfBypassHandle {
    sockets: Mutex<HashMap<MapData, u64, u32>>,
}

impl SelfBypassHandle {
    pub fn register_socket(&self, raw: RawSocket) {
        let Ok(fd) = libc::c_int::try_from(raw.0) else {
            return;
        };
        if fd < 0 {
            return;
        }
        let mut cookie: u64 = 0;
        let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
        // SAFETY: `cookie` is a stack-allocated u64 and `len` equals its size; `fd` is an open socket.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_COOKIE_OPT,
                std::ptr::from_mut(&mut cookie).cast(),
                &mut len,
            )
        };
        if rc == 0 && cookie != 0 {
            let mut map = lock(&self.sockets);
            let _ = map.insert(&cookie, &SOCKET_METADATA_SELF_BYPASS, 0);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcAttachSpec {
    pub iface: String,
    pub ifindex: u32,
    pub egress: bool,
    pub prog_name: String,
    pub priority: u16,
}

pub struct TcAttachment {
    spec: TcAttachSpec,
}

impl Drop for TcAttachment {
    fn drop(&mut self) {
        let Ok(c_iface) = CString::new(self.spec.iface.as_str()) else {
            return;
        };
        let parent = if self.spec.egress {
            TcAttachType::Egress.into()
        } else {
            TcAttachType::Ingress.into()
        };
        let _ = tc::qdisc_detach_program(c_iface.as_c_str(), parent, &self.spec.prog_name);
    }
}

pub struct TcBackend {
    bpf: Mutex<Ebpf>,
    self_bypass: Arc<SelfBypassHandle>,
    control: Mutex<TcControl>,
    base_local_bypass_ports: Vec<EbpfPortRange>,
    base_local_bypass_cidrs: Vec<IpNetwork>,
    vpn_bypass_ports: Vec<EbpfPortRange>,
    vpn_bypass_cidrs: Vec<IpNetwork>,
    enable_tcp: bool,
    enable_udp: bool,
    vpn_ready: Mutex<bool>,
    legacy_tcp: bool,
}

impl TcBackend {
    pub fn load(config: &EbpfConfig, platform: &dyn Platform) -> io::Result<Self> {
        let assign_cap = if cfg!(target_os = "android") {
            TC_ASSIGNMENT_CAP_ANDROID
        } else {
            TC_ASSIGNMENT_CAP_LINUX
        };
        let mut bpf = EbpfLoader::new()
            .map_max_entries("tc_assignment", assign_cap)
            .map_max_entries("tc_assignment_claim", assign_cap)
            .map_max_entries("tc_self_sockets", SELF_BYPASS_CAP)
            .map_max_entries("tc_return", assign_cap)
            .map_max_entries("tc_return_frag", assign_cap.min(1024))
            .load(TC_BPF_ELF)
            .map_err(|err| io::Error::other(format!("load tc eBPF object: {err}")))?;

        let self_map = bpf
            .take_map("tc_self_sockets")
            .ok_or_else(|| io::Error::other("missing tc_self_sockets map"))?;
        let self_hash = HashMap::<MapData, u64, u32>::try_from(self_map)
            .map_err(|err| io::Error::other(format!("wrap tc_self_sockets: {err}")))?;

        let mut flags = 0u32;
        if config.local.enable || config.shared.enable {
            flags |= TC_FLAG_IPV4;
        }
        if config.local.ipv6 {
            flags |= TC_FLAG_LOCAL_IPV6;
        }
        if config.shared.ipv6 {
            flags |= TC_FLAG_SHARED_IPV6;
        }
        if config.local.enable_tcp || config.shared.enable {
            flags |= TC_FLAG_TCP;
        }
        if config.local.enable_udp || config.shared.enable {
            flags |= TC_FLAG_UDP;
        }

        let control = TcControl {
            enabled: 0,
            flags,
            delivery_ifindex: 0,
            routing_mark: DEFAULT_TC_ROUTING_MARK,
            listener_port: 0,
            reserved_policy: 0,
            network_generation: 1,
            delivery_mac: [0; 6],
            reserved: 0,
        };

        let mut backend = TcBackend {
            bpf: Mutex::new(bpf),
            self_bypass: Arc::new(SelfBypassHandle {
                sockets: Mutex::new(self_hash),
            }),
            control: Mutex::new(control),
            base_local_bypass_ports: config.local.bypass_ports.clone(),
            base_local_bypass_cidrs: config.local.bypass_cidrs.clone(),
            vpn_bypass_ports: config.local.vpn_server_bypass.ports.clone(),
            vpn_bypass_cidrs: config.local.vpn_server_bypass.cidrs.clone(),
            enable_tcp: config.local.enable_tcp || !config.local.enable,
            enable_udp: config.local.enable_udp || !config.local.enable,
            vpn_ready: Mutex::new(false),
            legacy_tcp: false,
        };
        let extra = populate_static_policies(
            &mut lock(&backend.bpf),
            config,
            platform,
            backend.enable_tcp,
            backend.enable_udp,
        )?;
        lock(&backend.control).flags |= extra;
        backend.load_programs()?;
        backend.write_control()?;
        Ok(backend)
    }

    pub fn self_bypass(&self) -> Arc<SelfBypassHandle> {
        Arc::clone(&self.self_bypass)
    }

    fn load_programs(&mut self) -> io::Result<()> {
        let mut bpf = lock(&self.bpf);
        let names = [
            "sing_ebpf_tc_local_ethernet_isolated",
            "sing_ebpf_tc_local_raw_isolated",
            "sing_ebpf_tc_shared_ethernet_isolated",
            "sing_ebpf_tc_shared_raw_isolated",
            "sing_ebpf_tc_isolated_return",
        ];
        for name in names {
            let prog: &mut SchedClassifier = bpf
                .program_mut(name)
                .ok_or_else(|| io::Error::other(format!("missing BPF program {name}")))?
                .try_into()
                .map_err(|err| io::Error::other(format!("program {name} type error: {err}")))?;
            prog.load()
                .map_err(|err| io::Error::other(format!("verify BPF program {name}: {err}")))?;
        }
        let delivery_result = {
            let prog: &mut SchedClassifier = bpf
                .program_mut("sing_ebpf_tc_isolated_delivery")
                .ok_or_else(|| io::Error::other("missing isolated_delivery"))?
                .try_into()
                .map_err(|err| io::Error::other(format!("isolated_delivery type error: {err}")))?;
            prog.load()
        };
        if delivery_result.is_err() {
            self.legacy_tcp = true;
            let prog: &mut SchedClassifier = bpf
                .program_mut("sing_ebpf_tc_isolated_delivery_legacy")
                .ok_or_else(|| io::Error::other("missing isolated_delivery_legacy"))?
                .try_into()
                .map_err(|err| io::Error::other(format!("legacy delivery type error: {err}")))?;
            prog.load()
                .map_err(|err| io::Error::other(format!("verify legacy delivery: {err}")))?;
        }
        Ok(())
    }

    pub fn set_listener_port(&self, port: u16) -> io::Result<()> {
        lock(&self.control).listener_port = port;
        self.write_control()
    }

    pub fn set_delivery_target(&self, ifindex: u32, mac: [u8; 6]) -> io::Result<()> {
        {
            let mut ctl = lock(&self.control);
            ctl.delivery_ifindex = ifindex;
            ctl.delivery_mac = mac;
        }
        self.write_control()
    }

    pub fn enable(&self) -> io::Result<()> {
        lock(&self.control).enabled = 1;
        self.write_control()
    }

    pub fn disable(&self) -> io::Result<()> {
        lock(&self.control).enabled = 0;
        self.write_control()
    }

    pub fn register_tcp_listener(
        &self,
        is_v6: bool,
        listener: &std::net::TcpListener,
    ) -> io::Result<()> {
        if self.legacy_tcp {
            return Ok(());
        }
        let mut bpf = lock(&self.bpf);
        let Some(map) = bpf.map_mut("tc_listener_sockets") else {
            return Ok(());
        };
        let mut sock_map = SockMap::try_from(map).map_err(map_err)?;
        let key = u32::from(is_v6);
        let _ = sock_map.set(key, listener, 0);
        Ok(())
    }

    pub fn attach_delivery_in_current_ns(&self, ifname: &str, priority: u16) -> io::Result<()> {
        validate_iface_name(ifname)?;
        let prog_name = if self.legacy_tcp {
            "sing_ebpf_tc_isolated_delivery_legacy"
        } else {
            "sing_ebpf_tc_isolated_delivery"
        };
        let spec = TcAttachSpec {
            iface: ifname.to_string(),
            ifindex: read_iface_index(ifname),
            egress: false,
            prog_name: prog_name.to_string(),
            priority,
        };
        let mut bpf = lock(&self.bpf);
        let attachment = attach_tc_prog(&mut bpf, &spec)?;
        // Private namespace owns and reclaims the veth on worker shutdown.
        std::mem::forget(attachment);
        Ok(())
    }

    pub fn set_vpn_ready(&self, ready: bool) -> io::Result<()> {
        let mut prev = lock(&self.vpn_ready);
        if *prev == ready {
            return Ok(());
        }
        let mut bpf = lock(&self.bpf);
        let (v4_all, v6_all) = if ready {
            let mut merged = self.base_local_bypass_cidrs.clone();
            merged.extend(self.vpn_bypass_cidrs.iter().copied());
            split_cidrs(&merged)
        } else {
            split_cidrs(&self.base_local_bypass_cidrs)
        };
        let mut ports = self.base_local_bypass_ports.clone();
        if ready {
            ports.extend(self.vpn_bypass_ports.iter().copied());
        }
        replace_ports(
            bpf.map_mut("tc_local_bypass_port"),
            &self.vpn_bypass_ports,
            &self.base_local_bypass_ports,
            ready,
            self.enable_tcp,
            self.enable_udp,
        )?;
        let (vp4, vp6) = split_cidrs(&self.vpn_bypass_cidrs);
        sync_lpm4_gate(bpf.map_mut("tc_local_bypass_ipv4"), &vp4, &v4_all, ready)?;
        sync_lpm6_gate(bpf.map_mut("tc_local_bypass_ipv6"), &vp6, &v6_all, ready)?;
        {
            let mut ctl = lock(&self.control);
            set_flag_bit(&mut ctl.flags, TC_FLAG_LOCAL_BYPASS_PORT, !ports.is_empty());
            set_flag_bit(
                &mut ctl.flags,
                TC_FLAG_LOCAL_BYPASS_IPV4,
                !v4_all.is_empty(),
            );
            set_flag_bit(
                &mut ctl.flags,
                TC_FLAG_LOCAL_BYPASS_IPV6,
                !v6_all.is_empty(),
            );
        }
        drop(bpf);
        self.write_control()?;
        *prev = ready;
        Ok(())
    }

    pub fn build_host_attach_specs(
        local_if: Option<&str>,
        shared_ifs: &[String],
        return_if: Option<&str>,
        priority: u16,
    ) -> io::Result<Vec<TcAttachSpec>> {
        let mut specs = Vec::new();
        if let Some(iface) = local_if
            && !iface.is_empty()
        {
            validate_iface_name(iface)?;
            let prog_name = if interface_has_ethernet(iface) {
                "sing_ebpf_tc_local_ethernet_isolated"
            } else {
                "sing_ebpf_tc_local_raw_isolated"
            };
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex: read_iface_index(iface),
                egress: true,
                prog_name: prog_name.to_string(),
                priority,
            });
        }
        for iface in shared_ifs {
            if iface.is_empty() {
                continue;
            }
            validate_iface_name(iface)?;
            let prog_name = if interface_has_ethernet(iface) {
                "sing_ebpf_tc_shared_ethernet_isolated"
            } else {
                "sing_ebpf_tc_shared_raw_isolated"
            };
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex: read_iface_index(iface),
                egress: false,
                prog_name: prog_name.to_string(),
                priority,
            });
        }
        if let Some(iface) = return_if
            && !iface.is_empty()
        {
            validate_iface_name(iface)?;
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex: read_iface_index(iface),
                egress: false,
                prog_name: "sing_ebpf_tc_isolated_return".to_string(),
                priority,
            });
        }
        Ok(specs)
    }

    pub fn reconcile_attachments(
        &self,
        current: &mut Vec<TcAttachment>,
        desired: &[TcAttachSpec],
    ) -> io::Result<()> {
        // Drop removed or recreated attachments first so qdisc slots are freed before re-attaching,
        // while keeping unchanged interfaces attached with zero traffic gap.
        current.retain(|att| desired.iter().any(|spec| spec == &att.spec));
        let missing = plan_missing_attachments(current, desired);
        if missing.is_empty() {
            return Ok(());
        }
        let mut bpf = lock(&self.bpf);
        for spec in missing {
            let att = attach_tc_prog(&mut bpf, &spec)?;
            current.push(att);
        }
        Ok(())
    }

    pub fn lookup_assignment(
        &self,
        protocol: u8,
        src: SocketAddr,
        dst: SocketAddr,
        ifindex: u32,
        remove: bool,
    ) -> Option<TcAssignValue> {
        let key = TcAssignKey::from_addrs(protocol, src, dst, ifindex)?;
        let expected_gen = lock(&self.control).network_generation;
        let mut bpf = lock(&self.bpf);
        let map = bpf.map_mut("tc_assignment")?;
        let mut hash = HashMap::<_, TcAssignKey, TcAssignValue>::try_from(map).ok()?;
        let val = hash.get(&key, 0).ok()?;
        if val.network_generation != expected_gen {
            return None;
        }
        if remove {
            let _ = hash.remove(&key);
        }
        Some(val)
    }

    pub fn sweep_idle(&self) {
        let now_ns = monotonic_ns();
        let mut bpf = lock(&self.bpf);
        if let Some(map) = bpf.map_mut("tc_assignment")
            && let Ok(mut hash) = HashMap::<_, TcAssignKey, TcAssignValue>::try_from(map)
        {
            let stale: Vec<TcAssignKey> = hash
                .iter()
                .flatten()
                .filter(|(_, v)| now_ns.saturating_sub(v.last_seen_ns) > IDLE_FLOW_TIMEOUT_NS)
                .take(1024)
                .map(|(k, _)| k)
                .collect();
            for k in stale {
                let _ = hash.remove(&k);
            }
        }
        if let Some(map) = bpf.map_mut("tc_return")
            && let Ok(mut hash) = HashMap::<_, TcAssignKey, TcReturnValue>::try_from(map)
        {
            let stale: Vec<TcAssignKey> = hash
                .iter()
                .flatten()
                .filter(|(_, v)| {
                    (v.network_generation & TC_NETWORK_GEN_MASK) == 0
                        || now_ns.saturating_sub(v.last_seen_ns) > IDLE_FLOW_TIMEOUT_NS
                })
                .take(1024)
                .map(|(k, _)| k)
                .collect();
            for k in stale {
                let _ = hash.remove(&k);
            }
        }
    }

    fn write_control(&self) -> io::Result<()> {
        let val = *lock(&self.control);
        let mut bpf = lock(&self.bpf);
        let map = bpf
            .map_mut("tc_control")
            .ok_or_else(|| io::Error::other("missing tc_control map"))?;
        let mut array = Array::<_, TcControl>::try_from(map).map_err(map_err)?;
        array.set(0, &val, 0).map_err(map_err)
    }
}

fn plan_missing_attachments(
    current: &[TcAttachment],
    desired: &[TcAttachSpec],
) -> Vec<TcAttachSpec> {
    desired
        .iter()
        .filter(|spec| !current.iter().any(|att| &att.spec == *spec))
        .cloned()
        .collect()
}

fn attach_tc_prog(bpf: &mut Ebpf, spec: &TcAttachSpec) -> io::Result<TcAttachment> {
    let c_iface = CString::new(spec.iface.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let _ = tc::qdisc_add_clsact(c_iface.as_c_str());
    let attach_type = if spec.egress {
        TcAttachType::Egress
    } else {
        TcAttachType::Ingress
    };
    let handle = TcHandle::from(0x7000u32 + u32::from(spec.egress));
    let prog: &mut SchedClassifier = bpf
        .program_mut(&spec.prog_name)
        .ok_or_else(|| io::Error::other(format!("missing BPF program {}", spec.prog_name)))?
        .try_into()
        .map_err(|err| io::Error::other(format!("{err}")))?;
    let link_id = prog
        .attach(
            c_iface.as_c_str(),
            TcAttach::Netlink {
                parent: attach_type.into(),
                options: NlOptions {
                    priority: spec.priority,
                    handle,
                    classid: None,
                },
            },
        )
        .map_err(|err| {
            io::Error::other(format!(
                "attach tc {} on {}: {err}",
                spec.prog_name, spec.iface
            ))
        })?;
    // Detach immediately when TcAttachment drops; prevent Aya's internal ProgramData drop from double-detaching.
    if let Ok(link) = prog.take_link(link_id) {
        std::mem::forget(link);
    }
    Ok(TcAttachment { spec: spec.clone() })
}

fn read_iface_index(iface: &str) -> u32 {
    if validate_iface_name(iface).is_err() {
        return 0;
    }
    std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn is_ethernet_arphrd(arphrd: u32) -> bool {
    arphrd == 1
}

fn interface_has_ethernet(iface: &str) -> bool {
    let path = format!("/sys/class/net/{iface}/type");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(is_ethernet_arphrd)
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is valid writable storage for clock_gettime.
    if unsafe { libc::clock_gettime(MONOTONIC_CLOCK, &mut ts) } != 0 {
        return 0;
    }
    u64::try_from(ts.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(ts.tv_nsec).unwrap_or(0))
}

fn set_flag_bit(flags: &mut u32, bit: u32, enabled: bool) {
    if enabled {
        *flags |= bit;
    } else {
        *flags &= !bit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethernet_framing_requires_arphrd_ether() {
        assert!(is_ethernet_arphrd(1));
        assert!(!is_ethernet_arphrd(519));
        assert!(!is_ethernet_arphrd(65534));
        assert!(!is_ethernet_arphrd(772));
    }

    #[test]
    fn host_attach_specs_keep_unchanged_and_replace_recreated_ifaces() {
        let specs = TcBackend::build_host_attach_specs(
            Some("wlan0"),
            &["rndis0".to_string()],
            Some("sbts0"),
            2,
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert!(specs[0].egress);
        assert!(!specs[1].egress);
        assert_eq!(specs[2].prog_name, "sing_ebpf_tc_isolated_return");
    }
}
