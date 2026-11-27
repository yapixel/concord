use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::Fields;

use super::parse::{Capabilities, Fail, R, common_opts, parse_typed};
use super::types::{ProxyDef, ProxyKind, ProxyParse, TailscaleOpts};

pub fn parse_endpoint(map: &Map, caps: &Capabilities) -> Result<ProxyParse> {
    let Some(serde_json::Value::String(type_name)) = map.get("type") else {
        return Err(ConfigError::new("missing type"));
    };
    let mut f = Fields::new(map, "", true);
    let name = if map.contains_key("name") {
        f.req_string("name")?
    } else {
        f.req_string("tag")?
    };
    let parsed: R<_> = match type_name.as_str() {
        "tailscale" => (|| {
            let mut common = common_opts(&mut f)?;
            if common.dialer_proxy.is_empty() {
                common.dialer_proxy = f.string("detour")?;
            }
            let kind = ProxyKind::Tailscale(Box::new(parse_tailscale(&mut f)?));
            Ok((kind, common, None))
        })(),
        "wireguard" => parse_typed(&mut f, "wireguard", caps),
        _ => Err(Fail::Quarantine(format!(
            "endpoint type '{type_name}' is not supported by this core"
        ))),
    };
    match parsed {
        Ok((kind, common, smux)) => {
            let ignored = f.take_ignored().iter().map(ToString::to_string).collect();
            f.finish()?;
            Ok(ProxyParse::Ok(Box::new(ProxyDef {
                name,
                common,
                kind,
                smux,
                ignored,
            })))
        }
        Err(Fail::Quarantine(reason)) => Ok(ProxyParse::Quarantined {
            name,
            kind: type_name.clone(),
            reason,
        }),
        Err(Fail::Hard(err)) => Err(err),
    }
}

fn parse_tailscale(f: &mut Fields<'_>) -> R<TailscaleOpts> {
    let opts = TailscaleOpts {
        state_directory: f.string("state-directory")?,
        auth_key: f.string("auth-key")?,
        control_url: f.string("control-url")?,
        ephemeral: f.boolean("ephemeral")?,
        hostname: f.string("hostname")?,
        accept_routes: f.boolean("accept-routes")?,
        exit_node: f.string("exit-node")?,
        exit_node_allow_lan_access: f.boolean("exit-node-allow-lan-access")?,
        advertise_routes: f.strings("advertise-routes")?,
        advertise_exit_node: f.boolean("advertise-exit-node")?,
        advertise_tags: f.strings("advertise-tags")?,
        listen_port: f.u16("listen-port")?,
        udp_timeout: f.loose("udp-timeout", 0)?,
    };
    if opts.advertise_exit_node && !opts.exit_node.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "tailscale: cannot set advertise-exit-node and exit-node at the same time",
        )));
    }
    Ok(opts)
}
