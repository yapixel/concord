use ipnetwork::IpNetwork;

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
    pub vpn_interface_address: Vec<IpNetwork>,
    pub ports: Vec<EbpfPortRange>,
    pub cidrs: Vec<IpNetwork>,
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
    pub bypass_cidrs: Vec<IpNetwork>,
    pub bypass_exclude_cidrs: Vec<IpNetwork>,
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
    pub include_source_cidr: Vec<IpNetwork>,
    pub exclude_source_cidr: Vec<IpNetwork>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_ports: Vec<EbpfPortRange>,
    pub bypass_cidrs: Vec<IpNetwork>,
    pub bypass_exclude_cidrs: Vec<IpNetwork>,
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
    pub fake_ip_v4: Option<IpNetwork>,
    pub fake_ip_v6: Option<IpNetwork>,
    pub local_bypass_rule_set_cidrs: Vec<IpNetwork>,
    pub shared_bypass_rule_set_cidrs: Vec<IpNetwork>,
    pub local: EbpfLocalConfig,
    pub shared: EbpfSharedConfig,
}

#[derive(Clone, Debug)]
pub struct EbpfFlowMeta {
    pub socket_cookie: u64,
    pub interface_index: u32,
    pub shared: bool,
    pub source_mac: Option<[u8; 6]>,
}

pub struct EbpfSocketBundle {
    pub listener_port: u16,
    pub tcp_v4: std::net::TcpListener,
    pub tcp_v6: Option<std::net::TcpListener>,
    pub udp_v4: std::net::UdpSocket,
    pub udp_v6: Option<std::net::UdpSocket>,
}

pub struct EbpfBundles {
    pub netns: Option<EbpfSocketBundle>,
    pub host: Option<EbpfSocketBundle>,
}
