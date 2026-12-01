use std::collections::HashSet;

use serde_json::Value;

use crate::Map;
use crate::dns::{DnsConfig, EnhancedMode};
use crate::error::{ConfigError, Result};
use crate::lenient::{self, Fields};
use crate::net::{IpCidr, parse_cidr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfDnsMode {
    Hijack,
    #[default]
    RespectPolicy,
    Off,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfLocalDataPlane {
    #[default]
    Cgroup,
    SocketAssign,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfSharedDataPlane {
    #[default]
    PacketRewrite,
    SocketAssign,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfFakeIpIcmp {
    #[default]
    Off,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfPortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EbpfUidRange {
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbpfVpnServerBypassConfig {
    pub enable: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub vpn_interface_address: Vec<IpCidr>,
    pub ports: Vec<EbpfPortRange>,
    pub cidrs: Vec<IpCidr>,
}

impl Default for EbpfVpnServerBypassConfig {
    fn default() -> Self {
        EbpfVpnServerBypassConfig {
            enable: false,
            enable_tcp: true,
            enable_udp: true,
            vpn_interface_address: Vec::new(),
            ports: Vec::new(),
            cidrs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbpfLocalConfig {
    pub enable: bool,
    pub data_plane: EbpfLocalDataPlane,
    pub cgroup_path: String,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub bypass_private_address: bool,
    pub bypass_rule_set: Vec<String>,
    pub include_uid: Vec<EbpfUidRange>,
    pub exclude_uid: Vec<EbpfUidRange>,
    pub include_android_user: Vec<u32>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpCidr>,
    pub bypass_exclude_cidrs: Vec<IpCidr>,
    pub vpn_server_bypass: EbpfVpnServerBypassConfig,
}

impl Default for EbpfLocalConfig {
    fn default() -> Self {
        EbpfLocalConfig {
            enable: false,
            data_plane: EbpfLocalDataPlane::Cgroup,
            cgroup_path: String::new(),
            dns_mode: EbpfDnsMode::RespectPolicy,
            ipv6: false,
            enable_tcp: true,
            enable_udp: true,
            bypass_private_address: true,
            bypass_rule_set: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            bypass_ports: Vec::new(),
            bypass_cidrs: Vec::new(),
            bypass_exclude_cidrs: Vec::new(),
            vpn_server_bypass: EbpfVpnServerBypassConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbpfSharedConfig {
    pub enable: bool,
    pub data_plane: EbpfSharedDataPlane,
    pub interfaces: Vec<String>,
    pub default_interface: bool,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub bypass_rule_set: Vec<String>,
    pub include_source_cidr: Vec<IpCidr>,
    pub exclude_source_cidr: Vec<IpCidr>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpCidr>,
    pub bypass_exclude_cidrs: Vec<IpCidr>,
}

impl Default for EbpfSharedConfig {
    fn default() -> Self {
        EbpfSharedConfig {
            enable: false,
            data_plane: EbpfSharedDataPlane::PacketRewrite,
            interfaces: Vec::new(),
            default_interface: false,
            dns_mode: EbpfDnsMode::RespectPolicy,
            ipv6: false,
            bypass_private_address: true,
            bypass_rule_set: Vec::new(),
            include_source_cidr: Vec::new(),
            exclude_source_cidr: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            bypass_ports: Vec::new(),
            bypass_cidrs: Vec::new(),
            bypass_exclude_cidrs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfConfig {
    pub enable: bool,
    pub tag: String,
    pub tc_priority: u16,
    pub udp_timeout_secs: u64,
    pub udp_fragment: bool,
    pub fakeip_icmp: EbpfFakeIpIcmp,
    pub local: EbpfLocalConfig,
    pub shared: EbpfSharedConfig,
}

const ANDROID_USER_RANGE: u64 = 100_000;
const MAX_ANDROID_USER_ID: u64 =
    ((u32::MAX as u64 - 1) - (ANDROID_USER_RANGE - 1)) / ANDROID_USER_RANGE;

impl EbpfConfig {
    pub fn from_map(map: &Map) -> Result<EbpfConfig> {
        if map.is_empty() {
            return Ok(EbpfConfig::default());
        }
        let mut f = Fields::new(map, "ebpf", false);
        let top_enable = f.opt_bool("enable")?;
        let tag = {
            let t = f.string("tag")?;
            if t.is_empty() { "ebpf".to_string() } else { t }
        };
        let tc_priority = first_u16(map, &["tc-priority", "tc_priority"])?;
        let udp_timeout_secs = first_u64(map, &["udp-timeout", "udp_timeout"])?;
        let udp_fragment = first_bool(map, &["udp-fragment", "udp_fragment"])?.unwrap_or(false);
        let fakeip_icmp = parse_fakeip_icmp(&first_string(map, &["fakeip-icmp", "fakeip_icmp"])?)?;

        let local_map = sub_map(map, "local")?;
        let shared_map = sub_map(map, "shared")?;
        let mut local = parse_local(&local_map)?;
        let shared = parse_shared(&shared_map)?;

        let enable = match top_enable {
            Some(flag) => {
                flag && (local.enable
                    || shared.enable
                    || (local_map.is_empty() && shared_map.is_empty()))
            }
            None => local.enable || shared.enable,
        };
        if enable && !local.enable && !shared.enable {
            local.enable = true;
            local.enable_tcp = true;
            local.enable_udp = true;
        }
        if enable && fakeip_icmp == EbpfFakeIpIcmp::Reply {
            let has_local_tc = local.enable && local.data_plane == EbpfLocalDataPlane::SocketAssign;
            if !has_local_tc && !shared.enable {
                return Err(ConfigError::new(
                    "ebpf.fakeip-icmp=reply requires local.data-plane=socket_assign or shared interception enabled",
                ));
            }
        }
        Ok(EbpfConfig {
            enable,
            tag,
            tc_priority,
            udp_timeout_secs,
            udp_fragment,
            fakeip_icmp,
            local,
            shared,
        })
    }
}

fn parse_local(map: &Map) -> Result<EbpfLocalConfig> {
    if map.is_empty() {
        return Ok(EbpfLocalConfig::default());
    }
    let enable = first_bool(map, &["enable", "enabled"])?.unwrap_or(false);
    let data_plane = parse_local_data_plane(&first_string(map, &["data-plane", "data_plane"])?)?;
    let cgroup_path = normalize_cgroup_path(
        &first_string(map, &["cgroup-path", "cgroup_path"])?,
        data_plane,
    )?;
    let dns_mode = parse_dns_mode(&first_string(map, &["dns-mode", "dns_mode"])?)?;
    let ipv6 = first_bool(map, &["ipv6"])?.unwrap_or(false);
    let enable_tcp = first_bool(map, &["tcp"])?.unwrap_or(true);
    let enable_udp = first_bool(map, &["udp"])?.unwrap_or(true);
    let bypass_private_address =
        first_bool(map, &["bypass-private-address", "bypass_private_address"])?.unwrap_or(true);
    let bypass_rule_set = parse_string_list(map, &["bypass-rule-set", "bypass_rule_set"])?;

    let mut include_uid = parse_uid_ints(map, &["include-uid", "include_uid"])?;
    include_uid.extend(parse_uid_ranges(
        map,
        &["include-uid-range", "include_uid_range"],
    )?);
    let mut exclude_uid = parse_uid_ints(map, &["exclude-uid", "exclude_uid"])?;
    exclude_uid.extend(parse_uid_ranges(
        map,
        &["exclude-uid-range", "exclude_uid_range"],
    )?);
    let include_android_user =
        parse_android_users(map, &["include-android-user", "include_android_user"])?;
    let include_package = parse_string_list(map, &["include-package", "include_package"])?;
    let exclude_package = parse_string_list(map, &["exclude-package", "exclude_package"])?;

    let bypass_ports = parse_port_spec(
        map,
        &["bypass-port", "bypass_port"],
        &["bypass-port-range", "bypass_port_range"],
    )?;
    let bypass_cidrs = parse_cidr_list(map, &["bypass-cidr", "bypass-cidrs", "bypass_cidr"])?;
    let bypass_exclude_cidrs = parse_cidr_list(map, &["bypass-exclude", "bypass_exclude"])?;

    let vpn_map = sub_map_any(map, &["vpn-server-bypass", "vpn_server_bypass"])?;
    let vpn_server_bypass = parse_vpn_bypass(&vpn_map, enable_tcp, enable_udp)?;
    if vpn_server_bypass.enable && data_plane != EbpfLocalDataPlane::SocketAssign {
        return Err(ConfigError::new(
            "ebpf.local.vpn-server-bypass requires local.data-plane=socket_assign",
        ));
    }

    Ok(EbpfLocalConfig {
        enable,
        data_plane,
        cgroup_path,
        dns_mode,
        ipv6,
        enable_tcp,
        enable_udp,
        bypass_private_address,
        bypass_rule_set,
        include_uid,
        exclude_uid,
        include_android_user,
        include_package,
        exclude_package,
        bypass_ports,
        bypass_cidrs,
        bypass_exclude_cidrs,
        vpn_server_bypass,
    })
}

fn parse_vpn_bypass(
    map: &Map,
    local_tcp: bool,
    local_udp: bool,
) -> Result<EbpfVpnServerBypassConfig> {
    if map.is_empty() {
        return Ok(EbpfVpnServerBypassConfig {
            enable_tcp: local_tcp,
            enable_udp: local_udp,
            ..Default::default()
        });
    }
    let enable = first_bool(map, &["enable", "enabled"])?.unwrap_or(false);
    let (enable_tcp, enable_udp) = parse_vpn_network(map, local_tcp, local_udp)?;
    let vpn_interface_address =
        parse_cidr_list(map, &["vpn-interface-address", "vpn_interface_address"])?;
    let ports = parse_port_spec(map, &["port"], &["port-range", "port_range"])?;
    let cidrs = parse_cidr_list(map, &["ip-cidr", "ip_cidr", "cidr"])?;
    if cidrs.iter().any(|c| c.prefix == 0) {
        return Err(ConfigError::new(
            "ebpf.local.vpn-server-bypass.ip-cidr must not contain a default route",
        ));
    }
    Ok(EbpfVpnServerBypassConfig {
        enable,
        enable_tcp,
        enable_udp,
        vpn_interface_address,
        ports,
        cidrs,
    })
}

fn parse_shared(map: &Map) -> Result<EbpfSharedConfig> {
    if map.is_empty() {
        return Ok(EbpfSharedConfig::default());
    }
    let enable = first_bool(map, &["enable", "enabled"])?.unwrap_or(false);
    let data_plane = parse_shared_data_plane(&first_string(map, &["data-plane", "data_plane"])?)?;
    let interfaces = parse_string_list(map, &["interface"])?;
    let default_interface =
        first_bool(map, &["default-interface", "default_interface"])?.unwrap_or(false);
    let dns_mode = parse_dns_mode(&first_string(map, &["dns-mode", "dns_mode"])?)?;
    let ipv6 = first_bool(map, &["ipv6"])?.unwrap_or(false);
    let bypass_private_address =
        first_bool(map, &["bypass-private-address", "bypass_private_address"])?.unwrap_or(true);
    let bypass_rule_set = parse_string_list(map, &["bypass-rule-set", "bypass_rule_set"])?;
    let include_source_cidr =
        parse_cidr_list(map, &["include-source-cidr", "include_source_cidr"])?;
    let exclude_source_cidr =
        parse_cidr_list(map, &["exclude-source-cidr", "exclude_source_cidr"])?;
    let include_mac_address = parse_mac_list(map, &["include-mac-address", "include_mac_address"])?;
    let exclude_mac_address = parse_mac_list(map, &["exclude-mac-address", "exclude_mac_address"])?;
    let bypass_ports = parse_port_spec(
        map,
        &["bypass-port", "bypass_port"],
        &["bypass-port-range", "bypass_port_range"],
    )?;
    let bypass_cidrs = parse_cidr_list(map, &["bypass-cidr", "bypass-cidrs", "bypass_cidr"])?;
    let bypass_exclude_cidrs = parse_cidr_list(map, &["bypass-exclude", "bypass_exclude"])?;

    Ok(EbpfSharedConfig {
        enable,
        data_plane,
        interfaces,
        default_interface,
        dns_mode,
        ipv6,
        bypass_private_address,
        bypass_rule_set,
        include_source_cidr,
        exclude_source_cidr,
        include_mac_address,
        exclude_mac_address,
        bypass_ports,
        bypass_cidrs,
        bypass_exclude_cidrs,
    })
}

fn parse_dns_mode(val: &str) -> Result<EbpfDnsMode> {
    match val {
        "" | "respect-policy" | "respect_policy" => Ok(EbpfDnsMode::RespectPolicy),
        "hijack" => Ok(EbpfDnsMode::Hijack),
        "off" => Ok(EbpfDnsMode::Off),
        other => Err(ConfigError::new(format!("unknown ebpf dns-mode '{other}'"))),
    }
}

fn parse_local_data_plane(val: &str) -> Result<EbpfLocalDataPlane> {
    match val {
        "" | "cgroup" => Ok(EbpfLocalDataPlane::Cgroup),
        "socket_assign" | "socket-assign" => Ok(EbpfLocalDataPlane::SocketAssign),
        other => Err(ConfigError::new(format!(
            "unknown ebpf.local.data-plane '{other}'"
        ))),
    }
}

fn parse_shared_data_plane(val: &str) -> Result<EbpfSharedDataPlane> {
    match val {
        "" | "packet_rewrite" | "packet-rewrite" => Ok(EbpfSharedDataPlane::PacketRewrite),
        "socket_assign" | "socket-assign" => Ok(EbpfSharedDataPlane::SocketAssign),
        other => Err(ConfigError::new(format!(
            "unknown ebpf.shared.data-plane '{other}'"
        ))),
    }
}

fn parse_fakeip_icmp(val: &str) -> Result<EbpfFakeIpIcmp> {
    match val {
        "" | "off" => Ok(EbpfFakeIpIcmp::Off),
        "reply" => Ok(EbpfFakeIpIcmp::Reply),
        other => Err(ConfigError::new(format!(
            "unknown ebpf.fakeip-icmp '{other}'"
        ))),
    }
}

fn normalize_cgroup_path(raw: &str, dp: EbpfLocalDataPlane) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if dp != EbpfLocalDataPlane::Cgroup {
        return Err(ConfigError::new(
            "ebpf.local.cgroup-path requires local.data-plane=cgroup",
        ));
    }
    if !raw.starts_with('/') {
        return Err(ConfigError::new("ebpf.local.cgroup-path must be absolute"));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    Ok(if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    })
}

fn parse_vpn_network(map: &Map, local_tcp: bool, local_udp: bool) -> Result<(bool, bool)> {
    let items = parse_string_list(map, &["network"])?;
    if items.is_empty() {
        return Ok((local_tcp, local_udp));
    }
    let (mut tcp, mut udp) = (false, false);
    for item in items {
        match item.as_str() {
            "tcp" => {
                if !local_tcp {
                    return Err(ConfigError::new(
                        "ebpf.local.vpn-server-bypass.network 'tcp' is not enabled by local",
                    ));
                }
                tcp = true;
            }
            "udp" => {
                if !local_udp {
                    return Err(ConfigError::new(
                        "ebpf.local.vpn-server-bypass.network 'udp' is not enabled by local",
                    ));
                }
                udp = true;
            }
            other => {
                return Err(ConfigError::new(format!(
                    "unknown ebpf.local.vpn-server-bypass.network '{other}'"
                )));
            }
        }
    }
    Ok((tcp, udp))
}

fn parse_android_users(map: &Map, keys: &[&str]) -> Result<Vec<u32>> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            let Value::Array(items) = val else {
                return Err(ConfigError::new(format!("ebpf.{key}: expected array")));
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let n = lenient::to_i128(item)
                    .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected user id")))?;
                let uid = u32::try_from(n)
                    .ok()
                    .filter(|v| u64::from(*v) <= MAX_ANDROID_USER_ID)
                    .ok_or_else(|| {
                        ConfigError::new(format!("invalid ebpf.local.include-android-user: {n}"))
                    })?;
                out.push(uid);
            }
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

fn sub_map(map: &Map, key: &str) -> Result<Map> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(obj)) => Ok(obj.clone()),
        Some(_) => Err(ConfigError::new(format!("ebpf.{key}: expected mapping"))),
    }
}

fn sub_map_any(map: &Map, keys: &[&str]) -> Result<Map> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            return match val {
                Value::Null => Ok(Map::new()),
                Value::Object(obj) => Ok(obj.clone()),
                _ => Err(ConfigError::new(format!("ebpf.{key}: expected mapping"))),
            };
        }
    }
    Ok(Map::new())
}

fn first_bool(map: &Map, keys: &[&str]) -> Result<Option<bool>> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            return lenient::to_bool(val)
                .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected bool")))
                .map(Some);
        }
    }
    Ok(None)
}

fn first_u16(map: &Map, keys: &[&str]) -> Result<u16> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            let n = lenient::to_i128(val)
                .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected integer")))?;
            return u16::try_from(n)
                .map_err(|_| ConfigError::new(format!("ebpf.{key}: out of u16 range")));
        }
    }
    Ok(0)
}

fn first_u64(map: &Map, keys: &[&str]) -> Result<u64> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            let n = lenient::to_i128(val)
                .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected integer")))?;
            return u64::try_from(n)
                .map_err(|_| ConfigError::new(format!("ebpf.{key}: out of u64 range")));
        }
    }
    Ok(0)
}

fn first_string(map: &Map, keys: &[&str]) -> Result<String> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            return lenient::scalar_text(val)
                .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected string")));
        }
    }
    Ok(String::new())
}

fn parse_string_list(map: &Map, keys: &[&str]) -> Result<Vec<String>> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            return match val {
                Value::Array(items) => items
                    .iter()
                    .map(|v| {
                        lenient::scalar_text(v).ok_or_else(|| {
                            ConfigError::new(format!("ebpf.{key}: expected string item"))
                        })
                    })
                    .collect(),
                _ => lenient::scalar_text(val)
                    .map(|s| vec![s])
                    .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected list"))),
            };
        }
    }
    Ok(Vec::new())
}

fn parse_cidr_list(map: &Map, keys: &[&str]) -> Result<Vec<IpCidr>> {
    let items = parse_string_list(map, keys)?;
    items
        .iter()
        .map(|s| parse_cidr(s).map_err(|err| err.prefixed("ebpf CIDR: ")))
        .collect()
}

fn parse_uid_ints(map: &Map, keys: &[&str]) -> Result<Vec<EbpfUidRange>> {
    for key in keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            let Value::Array(items) = val else {
                return Err(ConfigError::new(format!("ebpf.{key}: expected array")));
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let n = lenient::to_i128(item)
                    .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected uid")))?;
                let uid = u32::try_from(n)
                    .map_err(|_| ConfigError::new(format!("ebpf.{key}: uid out of range")))?;
                out.push(EbpfUidRange {
                    start: uid,
                    end: uid,
                });
            }
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

fn parse_uid_ranges(map: &Map, keys: &[&str]) -> Result<Vec<EbpfUidRange>> {
    let items = parse_string_list(map, keys)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some((s, e)) = item.split_once(':') else {
            return Err(ConfigError::new(format!("ebpf invalid uid range '{item}'")));
        };
        let start = s
            .parse::<u32>()
            .map_err(|_| ConfigError::new(format!("ebpf invalid uid start '{item}'")))?;
        let end = e
            .parse::<u32>()
            .map_err(|_| ConfigError::new(format!("ebpf invalid uid end '{item}'")))?;
        if start > end {
            return Err(ConfigError::new(format!(
                "ebpf uid range start > end in '{item}'"
            )));
        }
        out.push(EbpfUidRange { start, end });
    }
    Ok(out)
}

fn parse_port_spec(
    map: &Map,
    port_keys: &[&str],
    range_keys: &[&str],
) -> Result<Vec<EbpfPortRange>> {
    let mut out = Vec::new();
    for key in port_keys {
        if let Some(val) = map.get(*key)
            && !val.is_null()
        {
            let Value::Array(items) = val else {
                return Err(ConfigError::new(format!("ebpf.{key}: expected array")));
            };
            for item in items {
                let n = lenient::to_i128(item)
                    .ok_or_else(|| ConfigError::new(format!("ebpf.{key}: expected port")))?;
                let port = u16::try_from(n)
                    .map_err(|_| ConfigError::new(format!("ebpf.{key}: port out of range")))?;
                if port == 0 {
                    return Err(ConfigError::new("ebpf port 0 is invalid"));
                }
                out.push(EbpfPortRange {
                    start: port,
                    end: port,
                });
            }
            break;
        }
    }
    for item in parse_string_list(map, range_keys)? {
        let Some((s, e)) = item.split_once(':') else {
            return Err(ConfigError::new(format!(
                "ebpf invalid port range '{item}'"
            )));
        };
        let start = s
            .parse::<u16>()
            .map_err(|_| ConfigError::new(format!("ebpf invalid port start '{item}'")))?;
        let end = e
            .parse::<u16>()
            .map_err(|_| ConfigError::new(format!("ebpf invalid port end '{item}'")))?;
        if start == 0 || start > end {
            return Err(ConfigError::new(format!(
                "ebpf invalid port range '{item}'"
            )));
        }
        out.push(EbpfPortRange { start, end });
    }
    Ok(out)
}

fn parse_mac_list(map: &Map, keys: &[&str]) -> Result<Vec<[u8; 6]>> {
    let items = parse_string_list(map, keys)?;
    items.iter().map(|s| parse_mac(s)).collect()
}

fn parse_mac(text: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 {
        return Err(ConfigError::new(format!("invalid MAC address '{text}'")));
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16)
            .map_err(|_| ConfigError::new(format!("invalid MAC address '{text}'")))?;
    }
    Ok(mac)
}

pub(crate) fn check_ebpf_profile(
    ebpf: &EbpfConfig,
    dns: &DnsConfig,
    provider_names: &HashSet<&str>,
) -> Result<()> {
    if !ebpf.enable {
        return Ok(());
    }
    for (scope, list) in [
        ("local", &ebpf.local.bypass_rule_set),
        ("shared", &ebpf.shared.bypass_rule_set),
    ] {
        if let Some(missing) = list
            .iter()
            .find(|name| !provider_names.contains(name.as_str()))
        {
            return Err(ConfigError::new(format!(
                "ebpf.{scope}.bypass-rule-set: rule-set '{missing}' not found"
            )));
        }
    }
    if ebpf.fakeip_icmp == EbpfFakeIpIcmp::Reply {
        let has_fakeip = dns.enhanced_mode == EnhancedMode::FakeIp
            && (dns.fake_ip_range.is_some() || dns.fake_ip_range6.is_some());
        if !has_fakeip {
            return Err(ConfigError::new(
                "ebpf.fakeip-icmp=reply requires dns.enhanced-mode=fake-ip with fake-ip-range",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "ebpf_tests.rs"]
mod tests;
