use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::crypto::{
    DISCOKEY_PREFIX, MKEY_PREFIX, NODEKEY_PREFIX, PRIVKEY_PREFIX, curve25519_public,
    format_prefixed_key, parse_prefixed_key, random_curve25519_key,
};
use super::wire::{Hostinfo, NetInfo};
use crate::ctx::{BuildCtx, BuildError};

const STATE_FILE_NAME: &str = "tailscaled.state.json";
const DEFAULT_STATE_DIR: &str = "tailscale";
const CONCORD_TS_VERSION: &str = concat!("1.106.1-0-(concord ", env!("CARGO_PKG_VERSION"), ")");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedKeys {
    machine_key: String,
    node_key: String,
    disco_key: String,
}

#[derive(Clone)]
pub(crate) struct IdentityKeys {
    pub(crate) machine_priv: [u8; 32],
    pub(crate) node_priv: [u8; 32],
    pub(crate) disco_priv: [u8; 32],
    state_path: Option<PathBuf>,
}

impl IdentityKeys {
    pub(crate) fn load_or_create(
        name: &str,
        state_directory: &str,
        ephemeral: bool,
        ctx: &BuildCtx,
    ) -> Result<Self, BuildError> {
        let state_path = if ephemeral {
            None
        } else {
            let base = if state_directory.is_empty() {
                format!("{DEFAULT_STATE_DIR}/{name}")
            } else {
                state_directory.to_string()
            };
            ctx.home
                .as_ref()
                .map(|_| ctx.resolve_file(&format!("{base}/{STATE_FILE_NAME}")))
                .transpose()?
        };

        if let Some(path) = &state_path
            && let Ok(bytes) = fs::read(path)
            && let Ok(saved) = serde_json::from_slice::<PersistedKeys>(&bytes)
            && let (Ok(machine_priv), Ok(node_priv), Ok(disco_priv)) = (
                parse_prefixed_key(&saved.machine_key, PRIVKEY_PREFIX),
                parse_prefixed_key(&saved.node_key, PRIVKEY_PREFIX),
                parse_prefixed_key(&saved.disco_key, PRIVKEY_PREFIX),
            )
        {
            return Ok(IdentityKeys {
                machine_priv,
                node_priv,
                disco_priv,
                state_path,
            });
        }

        let keys = IdentityKeys {
            machine_priv: random_curve25519_key(),
            node_priv: random_curve25519_key(),
            disco_priv: random_curve25519_key(),
            state_path,
        };
        let _ = keys.save();
        Ok(keys)
    }

    pub(crate) fn rotate_node_key(&mut self) {
        self.node_priv = random_curve25519_key();
        let _ = self.save();
    }

    pub(crate) fn save(&self) -> io::Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let persisted = PersistedKeys {
            machine_key: format_prefixed_key(&self.machine_priv, PRIVKEY_PREFIX),
            node_key: format_prefixed_key(&self.node_priv, PRIVKEY_PREFIX),
            disco_key: format_prefixed_key(&self.disco_priv, PRIVKEY_PREFIX),
        };
        let json = serde_json::to_vec_pretty(&persisted).map_err(io::Error::other)?;
        fs::write(path, json)
    }

    pub(crate) fn node_public_bytes(&self) -> [u8; 32] {
        curve25519_public(&self.node_priv)
    }

    pub(crate) fn node_public_str(&self) -> String {
        format_prefixed_key(&self.node_public_bytes(), NODEKEY_PREFIX)
    }

    pub(crate) fn disco_public_bytes(&self) -> [u8; 32] {
        curve25519_public(&self.disco_priv)
    }

    pub(crate) fn disco_public_str(&self) -> String {
        format_prefixed_key(&self.disco_public_bytes(), DISCOKEY_PREFIX)
    }

    pub(crate) fn _machine_public_str(&self) -> String {
        format_prefixed_key(&curve25519_public(&self.machine_priv), MKEY_PREFIX)
    }

    #[cfg(test)]
    pub(crate) fn dummy_for_test() -> Self {
        IdentityKeys {
            machine_priv: [1u8; 32],
            node_priv: [2u8; 32],
            disco_priv: [3u8; 32],
            state_path: None,
        }
    }
}

pub(crate) fn os_name() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        std::env::consts::OS
    }
}

pub(crate) fn default_hostname(configured: &str, name: &str) -> String {
    let trimmed = configured.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    if let Ok(env_host) = std::env::var("HOSTNAME")
        && !env_host.trim().is_empty()
    {
        return env_host.trim().to_string();
    }
    if let Ok(bytes) = fs::read_to_string("/proc/sys/kernel/hostname")
        && !bytes.trim().is_empty()
    {
        return bytes.trim().to_string();
    }
    if !name.is_empty() {
        return name.to_string();
    }
    "concord".to_string()
}

pub(crate) fn build_hostinfo(
    hostname: &str,
    advertise_routes: &[String],
    advertise_exit_node: bool,
    advertise_tags: &[String],
    preferred_derp: u16,
) -> Hostinfo {
    let mut routable_ips = advertise_routes.to_vec();
    if advertise_exit_node {
        routable_ips.push("0.0.0.0/0".to_string());
        routable_ips.push("::/0".to_string());
    }
    Hostinfo {
        ipn_version: CONCORD_TS_VERSION.to_string(),
        os: os_name().to_string(),
        hostname: hostname.to_string(),
        userspace: true,
        routable_ips,
        request_tags: advertise_tags.to_vec(),
        net_info: (preferred_derp != 0).then_some(NetInfo { preferred_derp }),
    }
}
