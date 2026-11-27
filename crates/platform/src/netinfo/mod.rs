mod resolv;
mod select;
mod tables;
mod watch;
mod wifi;

#[cfg(unix)]
mod ifaces;
#[cfg(target_os = "macos")]
mod route_macos;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod route_proc;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod sockaddr;
#[cfg(windows)]
mod win;

use std::net::{IpAddr, SocketAddr};

use crate::InterfaceInfo;

pub use resolv::parse_resolv_conf;
pub use tables::{Cache, Tables, wildcard_match};
pub use wifi::current_ssid;

#[cfg(unix)]
pub use ifaces::addrs_of as interface_addrs_of;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "android", test))]
pub use ifaces::name_of as interface_name_of;

/// Every address on the host's interfaces, as Go's `net.InterfaceAddrs`.
#[cfg(unix)]
pub fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    ifaces::walk(|_, _, addr, _| out.push(addr));
    out
}

#[cfg(windows)]
pub fn interface_addrs() -> Vec<IpAddr> {
    win::local_addrs()
}

#[cfg(unix)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    if name.contains(['*', '?']) {
        let mut matched: Option<String> = None;
        ifaces::walk(|iface, flags, _, _| {
            if (flags & libc::IFF_UP as u32) == 0 {
                return;
            }
            let Ok(text) = iface.to_str() else {
                return;
            };
            if wildcard_match(name, text)
                && matched
                    .as_deref()
                    .is_none_or(|best| text < best)
            {
                matched = Some(text.to_string());
            }
        });
        return matched.and_then(|found| ifaces::by_name(&found));
    }
    ifaces::by_name(name)
}

#[cfg(windows)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    let adapters = win::adapters();
    if name.contains(['*', '?']) {
        return adapters
            .into_iter()
            .filter(|adapter| adapter.up && wildcard_match(name, &adapter.info.name))
            .map(|adapter| adapter.info)
            .min_by(|a, b| a.name.cmp(&b.name));
    }
    adapters
        .into_iter()
        .map(|adapter| adapter.info)
        .find(|info| info.name.as_ref() == name)
}

#[cfg(unix)]
pub fn system_dns() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn system_dns() -> Vec<SocketAddr> {
    win::system_dns()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    let name = route_proc::default_interface_name(excluded)?;
    ifaces::by_name(&name)
}

#[cfg(target_os = "macos")]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    route_macos::default_interface(excluded)
}

#[cfg(windows)]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    win::default_interface(excluded)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn default_interface(_excluded: &[String]) -> Option<InterfaceInfo> {
    None
}
