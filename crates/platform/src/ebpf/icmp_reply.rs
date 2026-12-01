use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya::Ebpf;
use aya::maps::{Array, LpmTrie, lpm_trie::Key as LpmKey};
use aya::programs::SchedClassifier;
use ipnetwork::IpNetwork;

use super::abi::{
    ICMP_FLAG_ENABLED, ICMP_FLAG_IPV4, ICMP_FLAG_LOCAL_IPV6, ICMP_FLAG_SHARED_IPV6,
    IcmpEchoReplyControl, split_cidrs,
};
use super::assets::{BpfObject, load_bpf_bytes};
use super::backend::{
    TcAttachSpec, TcAttachment, interface_has_ethernet, read_iface_index, reconcile_tc_with_bpf,
};
use super::policy::map_err;
use super::{EbpfConfig, validate_iface_name};

pub(crate) const ICMP_LOCAL_HANDLE: u32 = 0x5347;
pub(crate) const ICMP_SHARED_TC_HANDLE: u32 = 0x5348;
pub(crate) const ICMP_SHARED_REWRITE_HANDLE: u32 = 0x5349;

pub(crate) struct IcmpEchoResponder {
    bpf: std::sync::Mutex<Ebpf>,
    local_ipv4: bool,
    local_ipv6: bool,
    shared_ipv4: bool,
    shared_ipv6: bool,
    shared_handle: u32,
}

impl IcmpEchoResponder {
    pub(crate) fn load(config: &EbpfConfig, shared_handle: u32) -> io::Result<Option<Self>> {
        let local_prefixes = collect_scope_prefixes(
            config.fake_ip_v4,
            config.fake_ip_v6,
            &config.local.bypass_exclude_cidrs,
        );
        let shared_prefixes = collect_scope_prefixes(
            config.fake_ip_v4,
            config.fake_ip_v6,
            &config.shared.bypass_exclude_cidrs,
        );

        let use_local = config.local.enable
            && config.local.data_plane == super::EbpfLocalDataPlane::SocketAssign;
        let use_shared = config.shared.enable;

        let (l4, l6) = if use_local {
            split_cidrs(&local_prefixes)
        } else {
            (Vec::new(), Vec::new())
        };
        let (s4, s6) = if use_shared {
            split_cidrs(&shared_prefixes)
        } else {
            (Vec::new(), Vec::new())
        };

        if l4.is_empty() && l6.is_empty() && s4.is_empty() && s6.is_empty() {
            return Ok(None);
        }

        let elf = load_bpf_bytes(BpfObject::IcmpEchoReply)?;
        let mut bpf = Ebpf::load(&elf)
            .map_err(|err| io::Error::other(format!("load icmp_echo_reply eBPF object: {err}")))?;

        let local_ipv6 = use_local && config.local.ipv6 && !l6.is_empty();
        let shared_ipv6 = use_shared && config.shared.ipv6 && !s6.is_empty();
        let ipv4_enabled = !l4.is_empty() || !s4.is_empty();

        populate_force4(bpf.map_mut("icmp_local_force4"), &l4)?;
        populate_force6(bpf.map_mut("icmp_local_force6"), &l6)?;
        populate_force4(bpf.map_mut("icmp_shared_force4"), &s4)?;
        populate_force6(bpf.map_mut("icmp_shared_force6"), &s6)?;

        let mut flags = ICMP_FLAG_ENABLED;
        if ipv4_enabled {
            flags |= ICMP_FLAG_IPV4;
        }
        if local_ipv6 {
            flags |= ICMP_FLAG_LOCAL_IPV6;
        }
        if shared_ipv6 {
            flags |= ICMP_FLAG_SHARED_IPV6;
        }

        let ctl = IcmpEchoReplyControl { flags };
        let ctl_map = bpf
            .map_mut("icmp_echo_reply_control")
            .ok_or_else(|| io::Error::other("missing icmp_echo_reply_control map"))?;
        let mut ctl_arr = Array::<_, IcmpEchoReplyControl>::try_from(ctl_map).map_err(map_err)?;
        ctl_arr.set(0, &ctl, 0).map_err(map_err)?;

        for prog_name in [
            "sing_ebpf_icmp_echo_reply_local_reply_ethernet",
            "sing_ebpf_icmp_echo_reply_local_reply_raw_ip",
            "sing_ebpf_icmp_echo_reply_shared_reply_ethernet",
            "sing_ebpf_icmp_echo_reply_shared_reply_raw_ip",
        ] {
            let prog: &mut SchedClassifier = bpf
                .program_mut(prog_name)
                .ok_or_else(|| io::Error::other(format!("missing ICMP program {prog_name}")))?
                .try_into()
                .map_err(map_err)?;
            prog.load().map_err(|err| {
                io::Error::other(format!("verify ICMP program {prog_name}: {err}"))
            })?;
        }

        warn_if_fakeip_v6_unroutable(config.fake_ip_v6, local_ipv6 || shared_ipv6);

        Ok(Some(IcmpEchoResponder {
            bpf: std::sync::Mutex::new(bpf),
            local_ipv4: use_local && !l4.is_empty(),
            local_ipv6,
            shared_ipv4: use_shared && !s4.is_empty(),
            shared_ipv6,
            shared_handle,
        }))
    }

    pub(crate) fn build_attach_specs(
        &self,
        local_if: Option<&str>,
        shared_ifs: &[String],
        priority: u16,
    ) -> io::Result<Vec<TcAttachSpec>> {
        let mut specs = Vec::new();
        if (self.local_ipv4 || self.local_ipv6)
            && let Some(iface) = local_if
            && !iface.is_empty()
        {
            validate_iface_name(iface)?;
            let prog_name = if interface_has_ethernet(iface) {
                "sing_ebpf_icmp_echo_reply_local_reply_ethernet"
            } else {
                "sing_ebpf_icmp_echo_reply_local_reply_raw_ip"
            };
            specs.push(TcAttachSpec {
                iface: iface.to_string(),
                ifindex: read_iface_index(iface),
                egress: true,
                handle: ICMP_LOCAL_HANDLE,
                prog_name: prog_name.to_string(),
                priority,
            });
        }
        if self.shared_ipv4 || self.shared_ipv6 {
            for iface in shared_ifs {
                if iface.is_empty() {
                    continue;
                }
                validate_iface_name(iface)?;
                let prog_name = if interface_has_ethernet(iface) {
                    "sing_ebpf_icmp_echo_reply_shared_reply_ethernet"
                } else {
                    "sing_ebpf_icmp_echo_reply_shared_reply_raw_ip"
                };
                specs.push(TcAttachSpec {
                    iface: iface.to_string(),
                    ifindex: read_iface_index(iface),
                    egress: false,
                    handle: self.shared_handle,
                    prog_name: prog_name.to_string(),
                    priority,
                });
            }
        }
        Ok(specs)
    }

    pub(crate) fn reconcile_attachments(
        &self,
        current: &mut Vec<TcAttachment>,
        desired: &[TcAttachSpec],
    ) -> io::Result<()> {
        let mut bpf = concord_common::sync::lock(&self.bpf);
        reconcile_tc_with_bpf(&mut bpf, current, desired)
    }
}

fn collect_scope_prefixes(
    fake_v4: Option<IpNetwork>,
    fake_v6: Option<IpNetwork>,
    force_exclude: &[IpNetwork],
) -> Vec<IpNetwork> {
    let mut out = Vec::new();
    if let Some(v4) = fake_v4 {
        out.push(v4);
    }
    if let Some(v6) = fake_v6 {
        out.push(v6);
    }
    if out.is_empty() {
        out.extend(force_exclude.iter().copied());
    }
    out
}

fn populate_force4(map: Option<&mut aya::maps::Map>, cidrs: &[(Ipv4Addr, u8)]) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(map).map_err(map_err)?;
    for (ip, prefix) in cidrs {
        trie.insert(&LpmKey::new(u32::from(*prefix), ip.octets()), &1, 0)
            .map_err(map_err)?;
    }
    Ok(())
}

fn populate_force6(map: Option<&mut aya::maps::Map>, cidrs: &[(Ipv6Addr, u8)]) -> io::Result<()> {
    let Some(map) = map else {
        return Ok(());
    };
    let mut trie = LpmTrie::<_, [u8; 16], u8>::try_from(map).map_err(map_err)?;
    for (ip, prefix) in cidrs {
        trie.insert(&LpmKey::new(u32::from(*prefix), ip.octets()), &1, 0)
            .map_err(map_err)?;
    }
    Ok(())
}

pub(crate) fn warn_if_fakeip_v6_unroutable(fake_v6: Option<IpNetwork>, ipv6_enabled: bool) {
    let Some(IpNetwork::V6(net)) = fake_v6 else {
        return;
    };
    if !ipv6_enabled {
        return;
    }
    let Ok(proc_routes) = fs::read_to_string("/proc/net/ipv6_route") else {
        return;
    };
    if !ipv6_prefix_has_route(&proc_routes, net.network()) {
        tracing::warn!(
            "fakeip-icmp=reply is enabled with IPv6 FakeIP prefix {net}, but no non-reject IPv6 route covers {}; local IPv6 echo probes may fail with ENETUNREACH before reaching eBPF",
            IpAddr::V6(net.network())
        );
    }
}

pub(crate) fn ipv6_prefix_has_route(proc_ipv6_route: &str, target: Ipv6Addr) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;
    let target_bits = u128::from(target);
    for line in proc_ipv6_route.lines() {
        let mut fields = line.split_whitespace();
        let (Some(dst_hex), Some(plen_hex)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some(_src_hex) = fields.next() else {
            continue;
        };
        let Some(_splen) = fields.next() else {
            continue;
        };
        let Some(_gw_hex) = fields.next() else {
            continue;
        };
        let Some(_metric) = fields.next() else {
            continue;
        };
        let Some(_refcnt) = fields.next() else {
            continue;
        };
        let Some(_use) = fields.next() else { continue };
        let Some(flags_hex) = fields.next() else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 {
            continue;
        }
        let Ok(plen) = u32::from_str_radix(plen_hex, 16) else {
            continue;
        };
        if plen > 128 || dst_hex.len() != 32 {
            continue;
        }
        let Ok(dst_bits) = u128::from_str_radix(dst_hex, 16) else {
            continue;
        };
        let mask = if plen == 0 {
            0u128
        } else {
            u128::MAX << (128 - plen)
        };
        if (target_bits & mask) == (dst_bits & mask) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_route_check_ignores_reject_and_matches_default() {
        let sample = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200201       lo\n";
        assert!(!ipv6_prefix_has_route(sample, "fc00::1".parse().unwrap()));

        let with_default = format!(
            "{sample}00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003    wlan0\n"
        );
        assert!(ipv6_prefix_has_route(
            &with_default,
            "fc00::1".parse().unwrap()
        ));
    }
}
