#[cfg(any(target_os = "android", test))]
pub mod android_pkg;
#[cfg(target_os = "macos")]
mod darwin;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod mib;
pub mod procnet;
#[cfg(windows)]
mod windows;

use std::net::SocketAddr;

use concord_common::{Network, ProcessInfo};

/// Whether an owner comes with the uid of its socket; mihomo refuses UID rules elsewhere
/// (`rules/common/uid.go::NewUid`).
pub const READS_UID: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// Blocking table scan.
pub fn find_owner_blocking(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
    #[cfg(target_os = "macos")]
    return darwin::find(network, src);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::find(network, src);
    #[cfg(windows)]
    return windows::find(network, src);
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    {
        let _ = (network, src);
        None
    }
}
