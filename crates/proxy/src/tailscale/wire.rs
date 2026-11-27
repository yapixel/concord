use std::collections::HashMap;
use std::net::SocketAddr;

use ipnetwork::IpNetwork;
use serde::{Deserialize, Deserializer, Serialize};

fn null_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
pub(crate) struct KeyResponse {
    #[serde(rename = "publicKey", default)]
    pub(crate) public_key: String,
    #[serde(rename = "legacyPublicKey", default)]
    pub(crate) _legacy_public_key: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct RegisterRequest {
    #[serde(rename = "Version")]
    pub(crate) version: u16,
    #[serde(rename = "NodeKey")]
    pub(crate) node_key: String,
    #[serde(rename = "OldNodeKey", skip_serializing_if = "String::is_empty")]
    pub(crate) old_node_key: String,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub(crate) auth: Option<RegisterAuth>,
    #[serde(rename = "Hostinfo")]
    pub(crate) hostinfo: Hostinfo,
    #[serde(rename = "Ephemeral", skip_serializing_if = "std::ops::Not::not")]
    pub(crate) ephemeral: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct RegisterAuth {
    #[serde(rename = "AuthKey", skip_serializing_if = "String::is_empty")]
    pub(crate) auth_key: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterResponse {
    #[serde(rename = "NodeKeyExpired", default)]
    pub(crate) node_key_expired: bool,
    #[serde(rename = "MachineAuthorized", default)]
    pub(crate) machine_authorized: bool,
    #[serde(rename = "AuthURL", default)]
    pub(crate) auth_url: String,
    #[serde(rename = "Error", default)]
    pub(crate) error: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Hostinfo {
    #[serde(rename = "IPNVersion")]
    pub(crate) ipn_version: String,
    #[serde(rename = "OS")]
    pub(crate) os: String,
    #[serde(rename = "Hostname")]
    pub(crate) hostname: String,
    #[serde(rename = "Userspace", skip_serializing_if = "std::ops::Not::not")]
    pub(crate) userspace: bool,
    #[serde(rename = "RoutableIPs", skip_serializing_if = "Vec::is_empty")]
    pub(crate) routable_ips: Vec<String>,
    #[serde(rename = "RequestTags", skip_serializing_if = "Vec::is_empty")]
    pub(crate) request_tags: Vec<String>,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none")]
    pub(crate) net_info: Option<NetInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct NetInfo {
    #[serde(rename = "PreferredDERP", skip_serializing_if = "is_zero_u16")]
    pub(crate) preferred_derp: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Debug, Serialize)]
pub(crate) struct MapRequest {
    #[serde(rename = "Version")]
    pub(crate) version: u16,
    #[serde(rename = "Compress", skip_serializing_if = "String::is_empty")]
    pub(crate) compress: String,
    #[serde(rename = "KeepAlive")]
    pub(crate) keep_alive: bool,
    #[serde(rename = "NodeKey")]
    pub(crate) node_key: String,
    #[serde(rename = "DiscoKey")]
    pub(crate) disco_key: String,
    #[serde(rename = "Endpoints", skip_serializing_if = "Vec::is_empty")]
    pub(crate) endpoints: Vec<String>,
    #[serde(rename = "EndpointTypes", skip_serializing_if = "Vec::is_empty")]
    pub(crate) endpoint_types: Vec<u8>,
    #[serde(rename = "Stream")]
    pub(crate) stream: bool,
    #[serde(rename = "OmitPeers", skip_serializing_if = "std::ops::Not::not")]
    pub(crate) omit_peers: bool,
    #[serde(rename = "Hostinfo")]
    pub(crate) hostinfo: Hostinfo,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub(crate) keep_alive: bool,
    #[serde(rename = "Node", default)]
    pub(crate) node: Option<NodeMsg>,
    #[serde(rename = "DERPMap", default)]
    pub(crate) derp_map: Option<DERPMapMsg>,
    #[serde(rename = "Peers", default, deserialize_with = "null_default")]
    pub(crate) peers: Vec<NodeMsg>,
    #[serde(rename = "PeersChanged", default, deserialize_with = "null_default")]
    pub(crate) peers_changed: Vec<NodeMsg>,
    #[serde(rename = "PeersRemoved", default, deserialize_with = "null_default")]
    pub(crate) peers_removed: Vec<u64>,
    #[serde(
        rename = "PeersChangedPatch",
        default,
        deserialize_with = "null_default"
    )]
    pub(crate) peers_changed_patch: Vec<PeerChangeMsg>,
    #[serde(rename = "DNSConfig", default)]
    pub(crate) dns_config: Option<DNSConfigMsg>,
    #[serde(rename = "Domain", default)]
    pub(crate) domain: String,
    #[serde(rename = "PopBrowserURL", default)]
    pub(crate) pop_browser_url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct NodeMsg {
    #[serde(rename = "ID", default)]
    pub(crate) id: u64,
    #[serde(rename = "Name", default)]
    pub(crate) name: String,
    #[serde(rename = "Key", default)]
    pub(crate) key: String,
    #[serde(rename = "DiscoKey", default)]
    pub(crate) disco_key: String,
    #[serde(rename = "Addresses", default, deserialize_with = "null_default")]
    pub(crate) addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    pub(crate) allowed_ips: Option<Vec<String>>,
    #[serde(rename = "Endpoints", default, deserialize_with = "null_default")]
    pub(crate) endpoints: Vec<String>,
    #[serde(rename = "HomeDERP", default)]
    pub(crate) home_derp: u16,
    #[serde(rename = "DERP", default)]
    pub(crate) legacy_derp: String,
    #[serde(rename = "PrimaryRoutes", default, deserialize_with = "null_default")]
    pub(crate) primary_routes: Vec<String>,
}

impl NodeMsg {
    pub(crate) fn home_derp_id(&self) -> u16 {
        if self.home_derp != 0 {
            return self.home_derp;
        }
        self.legacy_derp
            .parse::<SocketAddr>()
            .ok()
            .map(|addr| addr.port())
            .unwrap_or(0)
    }

    pub(crate) fn effective_allowed_ips(&self) -> &[String] {
        match &self.allowed_ips {
            Some(ips) => ips.as_slice(),
            None => self.addresses.as_slice(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct PeerChangeMsg {
    #[serde(rename = "NodeID", default)]
    pub(crate) node_id: u64,
    #[serde(rename = "Key", default)]
    pub(crate) key: String,
    #[serde(rename = "DiscoKey", default)]
    pub(crate) disco_key: String,
    #[serde(rename = "DERPRegion", default)]
    pub(crate) derp_region: Option<u16>,
    #[serde(rename = "Endpoints", default)]
    pub(crate) endpoints: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DERPMapMsg {
    #[serde(rename = "Regions", default, deserialize_with = "null_default")]
    pub(crate) regions: HashMap<String, Option<DERPRegionMsg>>,
}

#[expect(
    dead_code,
    reason = "Tailscale control plane JSON schema fields parsed from MapResponse"
)]
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DERPRegionMsg {
    #[serde(rename = "RegionID", default)]
    pub(crate) region_id: u16,
    #[serde(rename = "RegionCode", default)]
    pub(crate) region_code: String,
    #[serde(rename = "Avoid", default)]
    pub(crate) avoid: bool,
    #[serde(rename = "Nodes", default, deserialize_with = "null_default")]
    pub(crate) nodes: Vec<DERPNodeMsg>,
}

#[expect(
    dead_code,
    reason = "Tailscale control plane JSON schema fields parsed from MapResponse"
)]
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DERPNodeMsg {
    #[serde(rename = "Name", default)]
    pub(crate) name: String,
    #[serde(rename = "HostName", default)]
    pub(crate) host_name: String,
    #[serde(rename = "IPv4", default)]
    pub(crate) ipv4: String,
    #[serde(rename = "IPv6", default)]
    pub(crate) ipv6: String,
    #[serde(rename = "STUNPort", default)]
    pub(crate) stun_port: u16,
    #[serde(rename = "STUNOnly", default)]
    pub(crate) stun_only: bool,
    #[serde(rename = "DERPPort", default)]
    pub(crate) derp_port: u16,
    #[serde(rename = "InsecureForTests", default)]
    pub(crate) insecure_for_tests: bool,
}

#[expect(
    dead_code,
    reason = "Tailscale control plane JSON schema fields parsed from MapResponse"
)]
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct DNSConfigMsg {
    #[serde(rename = "Resolvers", default, deserialize_with = "null_default")]
    pub(crate) resolvers: Vec<DNSResolverMsg>,
    #[serde(rename = "Routes", default, deserialize_with = "null_default")]
    pub(crate) routes: HashMap<String, Vec<DNSResolverMsg>>,
    #[serde(
        rename = "FallbackResolvers",
        default,
        deserialize_with = "null_default"
    )]
    pub(crate) fallback_resolvers: Vec<DNSResolverMsg>,
    #[serde(rename = "Domains", default, deserialize_with = "null_default")]
    pub(crate) domains: Vec<String>,
    #[serde(rename = "ExtraRecords", default, deserialize_with = "null_default")]
    pub(crate) extra_records: Vec<DNSRecordMsg>,
}

#[expect(
    dead_code,
    reason = "Tailscale control plane JSON schema fields parsed from MapResponse"
)]
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DNSResolverMsg {
    #[serde(rename = "Addr", default)]
    pub(crate) addr: String,
}

#[expect(
    dead_code,
    reason = "Tailscale control plane JSON schema fields parsed from MapResponse"
)]
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DNSRecordMsg {
    #[serde(rename = "Name", default)]
    pub(crate) name: String,
    #[serde(rename = "Type", default)]
    pub(crate) record_type: String,
    #[serde(rename = "Value", default)]
    pub(crate) value: String,
}

pub(crate) fn matches_exit_node(peer: &NodeMsg, target: &str) -> bool {
    let t = target.trim().trim_end_matches('.');
    let fqdn = peer.name.trim().trim_end_matches('.');
    if fqdn.eq_ignore_ascii_case(t) {
        return true;
    }
    if let Some((short, _)) = fqdn.split_once('.')
        && short.eq_ignore_ascii_case(t)
    {
        return true;
    }
    peer.addresses
        .iter()
        .filter_map(|c| c.split('/').next())
        .any(|ip| ip == t)
}

pub(crate) fn collect_allowed_ips(
    peer: &NodeMsg,
    accept_routes: bool,
    is_exit: bool,
) -> Vec<IpNetwork> {
    let mut out = Vec::new();
    let iter = peer.effective_allowed_ips().iter().chain(
        accept_routes
            .then_some(peer.primary_routes.iter())
            .into_iter()
            .flatten(),
    );
    for cidr in iter {
        let Ok(net) = cidr.parse::<IpNetwork>() else {
            continue;
        };
        if (is_exit || accept_routes || is_tailscale_address_cidr(&net)) && !out.contains(&net) {
            out.push(net);
        }
    }
    if is_exit {
        if let Ok(all4) = "0.0.0.0/0".parse::<IpNetwork>()
            && !out.contains(&all4)
        {
            out.push(all4);
        }
        if let Ok(all6) = "::/0".parse::<IpNetwork>()
            && !out.contains(&all6)
        {
            out.push(all6);
        }
    }
    out
}

fn is_tailscale_address_cidr(net: &IpNetwork) -> bool {
    match net {
        IpNetwork::V4(v4) => {
            let oct = v4.ip().octets();
            oct[0] == 100 && (oct[1] & 0b1100_0000) == 64 && v4.prefix() == 32
        }
        IpNetwork::V6(v6) => v6.ip().segments()[0] == 0xfd7a && v6.prefix() == 128,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_headscale_null_slices_and_legacy_derp() {
        let raw = r#"{
            "Node": {
                "ID": 1,
                "Name": "pixel.example.ts.net.",
                "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000001",
                "Addresses": ["100.64.0.1/32"],
                "AllowedIPs": null,
                "DERP": "127.3.3.40:9",
                "Endpoints": null
            },
            "Peers": null,
            "DNSConfig": {"Domains": ["example.ts.net"], "Resolvers": null, "Routes": null}
        }"#;
        let msg: MapResponse = serde_json::from_str(raw).unwrap();
        let node = msg.node.unwrap();
        assert_eq!(node.home_derp_id(), 9);
        assert_eq!(node.effective_allowed_ips(), ["100.64.0.1/32"]);
        assert!(msg.peers.is_empty());
    }
}
