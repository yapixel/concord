use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::{self, Fields};
use crate::net::{IpCidr, parse_cidr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EbpfDnsMode {
    #[default]
    Hijack,
    RespectPolicy,
    Off,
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfVpnServerBypassConfig {
    pub enable: bool,
    pub vpn_interface_address: Vec<IpCidr>,
    pub ports: Vec<EbpfPortRange>,
    pub cidrs: Vec<IpCidr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfLocalConfig {
    pub enable: bool,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub include_uid: Vec<EbpfUidRange>,
    pub exclude_uid: Vec<EbpfUidRange>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpCidr>,
    pub bypass_exclude_cidrs: Vec<IpCidr>,
    pub vpn_server_bypass: EbpfVpnServerBypassConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfSharedConfig {
    pub enable: bool,
    pub interfaces: Vec<String>,
    pub default_interface: bool,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub include_source_cidr: Vec<IpCidr>,
    pub exclude_source_cidr: Vec<IpCidr>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpCidr>,
    pub bypass_exclude_cidrs: Vec<IpCidr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfConfig {
    pub enable: bool,
    pub tag: String,
    pub tc_priority: u16,
    pub udp_timeout_secs: u64,
    pub local: EbpfLocalConfig,
    pub shared: EbpfSharedConfig,
}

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

        let local_map = sub_map(map, "local")?;
        let shared_map = sub_map(map, "shared")?;
        let local = parse_local(&local_map)?;
        let shared = parse_shared(&shared_map)?;

        let enable = match top_enable {
            Some(flag) => {
                flag && (local.enable
                    || shared.enable
                    || (local_map.is_empty() && shared_map.is_empty()))
            }
            None => local.enable || shared.enable,
        };
        let mut out = EbpfConfig {
            enable,
            tag,
            tc_priority,
            udp_timeout_secs,
            local,
            shared,
        };
        if out.enable && !out.local.enable && !out.shared.enable {
            out.local.enable = true;
            out.local.enable_tcp = true;
            out.local.enable_udp = true;
        }
        Ok(out)
    }
}

fn parse_local(map: &Map) -> Result<EbpfLocalConfig> {
    if map.is_empty() {
        return Ok(EbpfLocalConfig {
            enable_tcp: true,
            enable_udp: true,
            ..Default::default()
        });
    }
    let enable = first_bool(map, &["enable", "enabled"])?.unwrap_or(false);
    let dp = first_string(map, &["data-plane", "data_plane"])?;
    if !dp.is_empty() && dp != "socket_assign" {
        return Err(ConfigError::new(format!(
            "ebpf.local.data-plane '{dp}': only 'socket_assign' is supported"
        )));
    }
    let dns_mode = parse_dns_mode(&first_string(map, &["dns-mode", "dns_mode"])?)?;
    let ipv6 = first_bool(map, &["ipv6"])?.unwrap_or(false);
    let enable_tcp = first_bool(map, &["tcp"])?.unwrap_or(true);
    let enable_udp = first_bool(map, &["udp"])?.unwrap_or(true);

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

    let bypass_ports = parse_port_spec(
        map,
        &["bypass-port", "bypass_port"],
        &["bypass-port-range", "bypass_port_range"],
    )?;
    let bypass_cidrs = parse_cidr_list(map, &["bypass-cidr", "bypass-cidrs", "bypass_cidr"])?;
    let bypass_exclude_cidrs = parse_cidr_list(map, &["bypass-exclude", "bypass_exclude"])?;

    let vpn_map = sub_map_any(map, &["vpn-server-bypass", "vpn_server_bypass"])?;
    let vpn_server_bypass = parse_vpn_bypass(&vpn_map)?;

    Ok(EbpfLocalConfig {
        enable,
        dns_mode,
        ipv6,
        enable_tcp,
        enable_udp,
        include_uid,
        exclude_uid,
        bypass_ports,
        bypass_cidrs,
        bypass_exclude_cidrs,
        vpn_server_bypass,
    })
}

fn parse_vpn_bypass(map: &Map) -> Result<EbpfVpnServerBypassConfig> {
    if map.is_empty() {
        return Ok(EbpfVpnServerBypassConfig::default());
    }
    let enable = first_bool(map, &["enable", "enabled"])?.unwrap_or(false);
    let vpn_interface_address =
        parse_cidr_list(map, &["vpn-interface-address", "vpn_interface_address"])?;
    let ports = parse_port_spec(map, &["port"], &["port-range", "port_range"])?;
    let cidrs = parse_cidr_list(map, &["ip-cidr", "ip_cidr", "cidr"])?;
    Ok(EbpfVpnServerBypassConfig {
        enable,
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
    let dp = first_string(map, &["data-plane", "data_plane"])?;
    if !dp.is_empty() && dp != "socket_assign" {
        return Err(ConfigError::new(format!(
            "ebpf.shared.data-plane '{dp}': only 'socket_assign' is supported"
        )));
    }
    let interfaces = parse_string_list(map, &["interface"])?;
    let default_interface =
        first_bool(map, &["default-interface", "default_interface"])?.unwrap_or(false);
    let dns_mode = parse_dns_mode(&first_string(map, &["dns-mode", "dns_mode"])?)?;
    let ipv6 = first_bool(map, &["ipv6"])?.unwrap_or(false);
    let bypass_private_address =
        first_bool(map, &["bypass-private-address", "bypass_private_address"])?.unwrap_or(true);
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
        interfaces,
        default_interface,
        dns_mode,
        ipv6,
        bypass_private_address,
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
        "" | "hijack" => Ok(EbpfDnsMode::Hijack),
        "respect-policy" | "respect_policy" => Ok(EbpfDnsMode::RespectPolicy),
        "off" => Ok(EbpfDnsMode::Off),
        other => Err(ConfigError::new(format!("unknown ebpf dns-mode '{other}'"))),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_local_socket_assign_and_vpn_bypass() {
        let map: Map = serde_json::from_value(json!({
            "enable": true,
            "local": {
                "enable": true,
                "data-plane": "socket_assign",
                "ipv6": false,
                "vpn-server-bypass": {
                    "enable": true,
                    "port": [500, 4500, 2408],
                    "ip-cidr": ["162.159.192.0/24"]
                }
            }
        }))
        .unwrap();
        let cfg = EbpfConfig::from_map(&map).unwrap();
        assert!(cfg.enable);
        assert!(cfg.local.enable);
        assert!(cfg.local.vpn_server_bypass.enable);
        assert_eq!(cfg.local.vpn_server_bypass.ports.len(), 3);
        assert_eq!(cfg.local.vpn_server_bypass.cidrs.len(), 1);
    }

    #[test]
    fn profile_loads_top_level_ebpf_section() {
        let yaml = r#"
mode: rule
ebpf:
  enable: true
  tag: ebpf-main
  local:
    enable: true
    data-plane: socket_assign
    dns-mode: respect-policy
    ipv6: true
    vpn-server-bypass:
      enable: true
      port:
        - 500
      port-range:
        - "4500:4501"
  shared:
    enable: true
    interface:
      - wlan0
    default-interface: false
rules:
  - MATCH,DIRECT
"#;
        let loaded = crate::load_str(yaml, &crate::LoadOptions::default()).unwrap();
        assert!(loaded.ebpf.enable);
        assert_eq!(loaded.ebpf.tag, "ebpf-main");
        assert!(loaded.ebpf.local.enable);
        assert_eq!(loaded.ebpf.local.dns_mode, EbpfDnsMode::RespectPolicy);
        assert!(loaded.ebpf.local.vpn_server_bypass.enable);
        assert_eq!(loaded.ebpf.local.vpn_server_bypass.ports.len(), 2);
        assert!(loaded.ebpf.shared.enable);
        assert_eq!(loaded.ebpf.shared.interfaces, vec!["wlan0"]);
    }

    #[test]
    fn bypass_exclude_parses_into_force_intercept_not_bypass_cidrs() {
        let map: Map = serde_json::from_value(json!({
            "enable": true,
            "local": {
                "enable": true,
                "bypass-cidr": ["10.0.0.0/8"],
                "bypass-exclude": ["10.88.0.0/16"]
            },
            "shared": {
                "enable": true,
                "bypass-private-address": false,
                "bypass-cidr": ["192.168.0.0/16"],
                "bypass-exclude": ["192.168.50.1/32"]
            }
        }))
        .unwrap();
        let cfg = EbpfConfig::from_map(&map).unwrap();
        assert_eq!(cfg.local.bypass_cidrs.len(), 1);
        assert_eq!(cfg.local.bypass_exclude_cidrs.len(), 1);
        assert_eq!(
            cfg.local.bypass_exclude_cidrs[0].to_string(),
            "10.88.0.0/16"
        );
        assert_eq!(cfg.shared.bypass_cidrs.len(), 1);
        assert_eq!(cfg.shared.bypass_exclude_cidrs.len(), 1);
        assert_eq!(
            cfg.shared.bypass_exclude_cidrs[0].to_string(),
            "192.168.50.1/32"
        );
        assert!(!cfg.shared.bypass_private_address);
    }
}
