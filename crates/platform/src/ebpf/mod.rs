#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod abi;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod abi_dataplane;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod android_uid;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod assets;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod backend;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod cgroup;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod elf_patch;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod guard;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod icmp_reply;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netns;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod policy;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod probe;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod rule_set_sync;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod shared_rewrite;
mod types;

use std::io;

pub use types::{
    EbpfBundles, EbpfConfig, EbpfDnsMode, EbpfFakeIpIcmp, EbpfFlowMeta, EbpfLocalConfig,
    EbpfLocalDataPlane, EbpfPortRange, EbpfSharedConfig, EbpfSharedDataPlane, EbpfSocketBundle,
    EbpfUidRange, EbpfVpnServerBypassConfig,
};

/// Validates a Linux network interface name against the strict kernel IFNAMSIZ whitelist.
pub fn validate_iface_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 15 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name length: {name}"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid characters in interface name: {name}"),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use backend::SelfBypassHandle;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use guard::AndroidEgressGuard;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use runtime::EbpfRuntime;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod fallback;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use fallback::{AndroidEgressGuard, EbpfRuntime};
