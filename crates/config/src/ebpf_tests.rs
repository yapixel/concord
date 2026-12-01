use serde_json::json;

use super::*;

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
    assert_eq!(cfg.local.data_plane, EbpfLocalDataPlane::SocketAssign);
    assert_eq!(cfg.local.dns_mode, EbpfDnsMode::RespectPolicy);
    assert!(cfg.local.bypass_private_address);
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
      network: [udp]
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
    assert!(!loaded.ebpf.local.vpn_server_bypass.enable_tcp);
    assert!(loaded.ebpf.local.vpn_server_bypass.enable_udp);
    assert_eq!(loaded.ebpf.local.vpn_server_bypass.ports.len(), 2);
    assert!(loaded.ebpf.shared.enable);
    assert_eq!(
        loaded.ebpf.shared.data_plane,
        EbpfSharedDataPlane::PacketRewrite
    );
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
    assert_eq!(cfg.local.data_plane, EbpfLocalDataPlane::Cgroup);
    assert!(cfg.local.bypass_private_address);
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

#[test]
fn parses_sing_box_advanced_ebpf_options_and_validates_constraints() {
    let yaml = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
rule-providers:
  cn-ip:
    type: inline
    behavior: ipcidr
    payload: ["223.5.5.0/24"]
ebpf:
  enable: true
  udp-fragment: true
  fakeip-icmp: reply
  local:
    enable: true
    data-plane: socket_assign
    bypass-private-address: false
    bypass-rule-set: [cn-ip]
    include-android-user: [0, 10]
    include-package: [com.example.a]
    exclude-package: [com.example.b]
  shared:
    enable: true
    data-plane: packet_rewrite
    interface: [wlan0]
    bypass-rule-set: [cn-ip]
rules:
  - MATCH,DIRECT
"#;
    let loaded = crate::load_str(yaml, &crate::LoadOptions::default()).unwrap();
    assert!(loaded.ebpf.udp_fragment);
    assert_eq!(loaded.ebpf.fakeip_icmp, EbpfFakeIpIcmp::Reply);
    assert!(!loaded.ebpf.local.bypass_private_address);
    assert_eq!(loaded.ebpf.local.include_android_user, vec![0, 10]);
    assert_eq!(loaded.ebpf.local.include_package, vec!["com.example.a"]);
    assert_eq!(loaded.ebpf.local.exclude_package, vec!["com.example.b"]);
    assert_eq!(loaded.ebpf.local.bypass_rule_set, vec!["cn-ip"]);
    assert_eq!(loaded.ebpf.shared.bypass_rule_set, vec!["cn-ip"]);

    let bad_cgroup: Map = serde_json::from_value(json!({
        "enable": true,
        "local": {
            "enable": true,
            "data-plane": "socket_assign",
            "cgroup-path": "/sys/fs/cgroup"
        }
    }))
    .unwrap();
    assert!(EbpfConfig::from_map(&bad_cgroup).is_err());

    let bad_vpn_dp: Map = serde_json::from_value(json!({
        "enable": true,
        "local": {
            "enable": true,
            "vpn-server-bypass": { "enable": true, "port": [500] }
        }
    }))
    .unwrap();
    assert!(EbpfConfig::from_map(&bad_vpn_dp).is_err());

    let bad_fakeip: Map = serde_json::from_value(json!({
        "enable": true,
        "fakeip-icmp": "reply",
        "local": { "enable": true, "data-plane": "cgroup" }
    }))
    .unwrap();
    assert!(EbpfConfig::from_map(&bad_fakeip).is_err());
}
