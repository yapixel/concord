use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use concord_common::sync::lock;

use super::android_uid::{apply_resolved_to_local, resolve_local_uid_policy};
use super::{EbpfLocalConfig, EbpfVpnServerBypassConfig, validate_iface_name};
use crate::netinfo;

const ANDROID_USER_RANGE: u32 = 100_000;
const ANDROID_FIRST_APP_UID: u32 = 10_000;
const ANDROID_EXPLICIT_NET_MARK: &str = "0x10000/0x10000";

pub(super) const IPV4_UNROUTED: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

pub(super) const IPV6_UNROUTED: &[&str] = &["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

struct GuardState {
    applied: String,
    installed: bool,
}

/// Fail-closed Android `OUTPUT` egress guard preventing app traffic from escaping unproxied
/// interfaces while `local.data_plane = socket_assign` is active.
pub struct AndroidEgressGuard {
    chain: String,
    ipv6: bool,
    state: Mutex<GuardState>,
}

impl AndroidEgressGuard {
    pub fn new(tag: String, ipv6: bool) -> Self {
        let hash = fnv32a(tag.as_bytes());
        AndroidEgressGuard {
            chain: format!("sb_ebpf_guard_{hash:x}"),
            ipv6,
            state: Mutex::new(GuardState {
                applied: String::new(),
                installed: false,
            }),
        }
    }

    pub fn sync(&self, local_iface: &str, local: &EbpfLocalConfig) -> io::Result<()> {
        if !cfg!(target_os = "android") || !local.enable {
            return Ok(());
        }
        if !local_iface.is_empty() {
            validate_iface_name(local_iface)?;
        }
        let effective_local = resolve_local_uid_policy(local)
            .map(|r| apply_resolved_to_local(local, &r))
            .unwrap_or_else(|_| local.clone());
        let app_uids = android_app_uid_ranges();
        let v4_rules = self.build_rules(local_iface, IPV4_UNROUTED, &app_uids, &effective_local);
        let v6_rules = if self.ipv6 {
            self.build_rules(local_iface, IPV6_UNROUTED, &app_uids, &effective_local)
        } else {
            String::new()
        };
        let combined = format!("{v4_rules}\n{v6_rules}");

        let mut guard = lock(&self.state);
        if guard.applied == combined {
            return Ok(());
        }
        guard.installed = true;
        apply_xtables("iptables", &self.chain, &v4_rules)?;
        if self.ipv6 {
            apply_xtables("ip6tables", &self.chain, &v6_rules)?;
        } else {
            remove_xtables_family("ip6tables", &self.chain);
        }
        guard.applied = combined;
        Ok(())
    }

    pub fn remove(&self, stale: bool) {
        if !cfg!(target_os = "android") {
            return;
        }
        let mut guard = lock(&self.state);
        if !stale && !guard.installed {
            return;
        }
        remove_xtables_family("iptables", &self.chain);
        remove_xtables_family("ip6tables", &self.chain);
        guard.applied.clear();
        guard.installed = false;
    }

    fn build_rules(
        &self,
        local_iface: &str,
        unrouted: &[&str],
        app_uids: &[(u32, u32)],
        local: &EbpfLocalConfig,
    ) -> String {
        let mut out = format!("*filter\n:{} - [0:0]\n-F {}\n", self.chain, self.chain);
        let mut add = |rule: &str| {
            out.push_str("-A ");
            out.push_str(&self.chain);
            out.push(' ');
            out.push_str(rule);
            out.push('\n');
        };
        add("-o lo -j RETURN");
        if !local_iface.is_empty() {
            add(&format!("-o {local_iface} -j RETURN"));
            let clat = format!("v4-{local_iface}");
            if clat.len() <= 15 && validate_iface_name(&clat).is_ok() {
                add(&format!("-o {clat} -j RETURN"));
            }
        }
        add("-o tun+ -j RETURN");
        add("-o ipsec+ -j RETURN");
        add(&format!(
            "-m mark --mark {ANDROID_EXPLICIT_NET_MARK} -j RETURN"
        ));
        for prefix in unrouted {
            add(&format!("-d {prefix} -j RETURN"));
        }
        // SAFETY: getuid() is always valid on Unix.
        let self_uid = unsafe { libc::getuid() };
        add(&uid_owner_rule(self_uid, self_uid, "RETURN"));

        if !local.include_uid.is_empty() {
            for r in &local.include_uid {
                for &(start, end) in app_uids {
                    let s = r.start.max(start);
                    let e = r.end.min(end);
                    if s <= e {
                        add(&uid_owner_rule(s, e, "REJECT"));
                    }
                }
            }
        } else {
            for r in &local.exclude_uid {
                add(&uid_owner_rule(r.start, r.end, "RETURN"));
            }
            for &(start, end) in app_uids {
                add(&uid_owner_rule(start, end, "REJECT"));
            }
        }
        out.push_str("COMMIT\n");
        out
    }
}

fn uid_owner_rule(start: u32, end: u32, target: &str) -> String {
    format!("-m owner --uid-owner {start}-{end} -j {target}")
}

fn apply_xtables(cmd: &str, chain: &str, rules: &str) -> io::Result<()> {
    let restore = format!("{cmd}-restore");
    run_xtables(&restore, Some(rules), &["-w", "--noflush"])?;
    if run_xtables(cmd, None, &["-w", "-C", "OUTPUT", "-j", chain]).is_ok() {
        return Ok(());
    }
    run_xtables(cmd, None, &["-w", "-I", "OUTPUT", "1", "-j", chain])
}

fn remove_xtables_family(cmd: &str, chain: &str) {
    for _ in 0..8 {
        if run_xtables(cmd, None, &["-w", "-D", "OUTPUT", "-j", chain]).is_err() {
            break;
        }
    }
    let _ = run_xtables(cmd, None, &["-w", "-F", chain]);
    let _ = run_xtables(cmd, None, &["-w", "-X", chain]);
}

fn run_xtables(name: &str, stdin_text: Option<&str>, args: &[&str]) -> io::Result<()> {
    let bin = if std::path::Path::new(&format!("/system/bin/{name}")).exists() {
        format!("/system/bin/{name}")
    } else {
        name.to_string()
    };
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_text.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_text
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(io::Error::other(if msg.is_empty() {
            format!("{name} failed with {}", out.status)
        } else {
            msg
        }))
    }
}

fn android_app_uid_ranges() -> Vec<(u32, u32)> {
    let mut users = Vec::new();
    if let Ok(entries) = fs::read_dir("/data/user") {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string()
                && let Ok(user) = name.parse::<u32>()
                && user < 2147
            {
                users.push(user);
            }
        }
    }
    if users.is_empty() {
        users.push(0);
    }
    users.sort_unstable();
    users
        .into_iter()
        .map(|u| {
            let base = u.saturating_mul(ANDROID_USER_RANGE);
            (base + ANDROID_FIRST_APP_UID, base + ANDROID_USER_RANGE - 1)
        })
        .collect()
}

fn fnv32a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Tracks active `tun*` / `ipsec*` host VPN interfaces outside Concord's excluded interfaces
/// so VPN server bypass ports (`500`/`4500`/`2408`) are only unlocked once the tunnel passes traffic.
pub struct VpnReadinessMonitor {
    policy: EbpfVpnServerBypassConfig,
    prev_packets: HashMap<String, (u64, u64, bool)>,
}

impl VpnReadinessMonitor {
    pub fn new(policy: EbpfVpnServerBypassConfig) -> Self {
        VpnReadinessMonitor {
            policy,
            prev_packets: HashMap::new(),
        }
    }

    pub fn sample(&mut self, excluded: &[String]) -> bool {
        if !self.policy.enable {
            return false;
        }
        let Ok(entries) = fs::read_dir("/sys/class/net") else {
            return false;
        };
        let mut any_ready = false;
        let mut seen = Vec::new();
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !(lower.starts_with("tun") || lower.starts_with("ipsec")) {
                continue;
            }
            if excluded.iter().any(|ex| ex == &name) {
                continue;
            }
            let addrs = netinfo::interface_addrs_of(&name);
            if !addrs.iter().any(|ip| self.addr_eligible(*ip)) {
                continue;
            }
            let (rx, tx) = read_sysfs_packets(&name);
            let prev = self.prev_packets.get(&name).copied();
            let active = monitor_packet_progress(prev, rx, tx, lower.starts_with("ipsec"));
            self.prev_packets.insert(name.clone(), (rx, tx, active));
            seen.push(name);
            if active {
                any_ready = true;
            }
        }
        self.prev_packets.retain(|k, _| seen.contains(k));
        any_ready
    }

    fn addr_eligible(&self, ip: IpAddr) -> bool {
        if !crate::is_global_unicast(ip) {
            return false;
        }
        if self.policy.vpn_interface_address.is_empty() {
            return true;
        }
        self.policy
            .vpn_interface_address
            .iter()
            .any(|cidr| cidr.contains(ip))
    }
}

fn monitor_packet_progress(
    prev: Option<(u64, u64, bool)>,
    rx: u64,
    tx: u64,
    is_ipsec: bool,
) -> bool {
    match prev {
        Some((prx, ptx, was_ready)) => was_ready || (rx > prx && tx > ptx) || (is_ipsec && tx > 0),
        None => is_ipsec && tx > 0,
    }
}

fn read_sysfs_packets(iface: &str) -> (u64, u64) {
    if validate_iface_name(iface).is_err() {
        return (0, 0);
    }
    let rx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/rx_packets"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/tx_packets"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (rx, tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::EbpfUidRange;

    #[test]
    fn rejects_malformed_interface_names() {
        for bad in ["", "too_long_interface_name", "eth0;rm", "../net", "wlan 0"] {
            assert!(
                validate_iface_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        assert!(validate_iface_name("wlan0").is_ok());
        assert!(validate_iface_name("v4-rmnet_data0").is_ok());
    }

    #[test]
    fn android_egress_guard_fails_closed_with_expected_exemptions() {
        let guard = AndroidEgressGuard::new("ebpf-in".into(), false);
        let local = EbpfLocalConfig {
            enable: true,
            exclude_uid: vec![EbpfUidRange {
                start: 10123,
                end: 10123,
            }],
            ..EbpfLocalConfig::default()
        };
        let rules = guard.build_rules("wlan0", IPV4_UNROUTED, &[(10000, 99999)], &local);
        assert!(rules.contains("-o wlan0 -j RETURN"));
        assert!(rules.contains("-o v4-wlan0 -j RETURN"));
        assert!(rules.contains("-o tun+ -j RETURN"));
        assert!(rules.contains("-o ipsec+ -j RETURN"));
        assert!(rules.contains("-m mark --mark 0x10000/0x10000 -j RETURN"));
        assert!(rules.contains("-m owner --uid-owner 10123-10123 -j RETURN"));
        assert!(rules.contains("-m owner --uid-owner 10000-99999 -j REJECT"));
        assert!(rules.ends_with("COMMIT\n"));
    }

    #[test]
    fn android_egress_guard_include_uid_intersects_app_range() {
        let guard = AndroidEgressGuard::new("ebpf-in".into(), true);
        let local = EbpfLocalConfig {
            enable: true,
            include_uid: vec![EbpfUidRange {
                start: 0,
                end: 10500,
            }],
            ..EbpfLocalConfig::default()
        };
        let rules = guard.build_rules("rmnet_data0", IPV6_UNROUTED, &[(10000, 99999)], &local);
        assert!(rules.contains("-m owner --uid-owner 10000-10500 -j REJECT"));
        assert!(!rules.contains("10000-99999 -j REJECT"));
    }

    #[test]
    fn vpn_readiness_monitor_tracks_traffic_and_address_filter() {
        assert!(!monitor_packet_progress(None, 0, 0, false));
        assert!(monitor_packet_progress(None, 0, 1, true));
        assert!(monitor_packet_progress(Some((5, 5, false)), 6, 6, false));
        assert!(monitor_packet_progress(Some((6, 6, true)), 6, 6, false));

        let monitor = VpnReadinessMonitor::new(EbpfVpnServerBypassConfig {
            enable: true,
            vpn_interface_address: vec!["10.66.0.0/16".parse().unwrap()],
            ..Default::default()
        });
        assert!(!monitor.addr_eligible("192.168.1.2".parse().unwrap()));
        assert!(monitor.addr_eligible("10.66.0.2".parse().unwrap()));
        assert!(!monitor.addr_eligible("127.0.0.1".parse().unwrap()));
    }
}
