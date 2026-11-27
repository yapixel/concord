use concord_proto::types::{ConfigPatchParams, TunPatch};
use serde_json::{Map, Value};

pub(crate) enum Refusal {
    Invalid,
    Unsupported(Vec<String>),
}

/// Keys of mihomo's `configSchema` that Concord does not change live.
const FIXED_KEYS: [&str; 11] = [
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "tuic-server",
    "ss-config",
    "vmess-config",
    "tcptun-config",
    "udptun-config",
    "skip-auth-prefixes",
    "interface-name",
];

const TUN_KEYS: [&str; 4] = ["enable", "device", "stack", "auto-route"];

/// mihomo's `PATCH /configs` over the fields Concord can change. Nothing is
/// applied when a field is out of reach, so a dashboard never sees a change
/// reported that did not happen.
pub(crate) fn patch_params(
    body: &Map<String, Value>,
    host_owned: bool,
    custom_modes: &[String],
) -> Result<ConfigPatchParams, Refusal> {
    let present = |key: &str| body.get(key).is_some_and(|value| !value.is_null());
    let mut refused: Vec<String> = FIXED_KEYS
        .iter()
        .filter(|key| present(key))
        .map(|key| (*key).to_string())
        .collect();
    if present("sniffing") {
        refused.push("sniffing".to_string());
    }
    let mut params = ConfigPatchParams::default();
    if let Some(tun) = body.get("tun").filter(|tun| !tun.is_null()) {
        let Value::Object(tun) = tun else {
            return Err(Refusal::Invalid);
        };
        if host_owned {
            refused.push("tun".to_string());
        } else {
            refused.extend(
                tun.iter()
                    .filter(|(key, value)| !value.is_null() && !TUN_KEYS.contains(&key.as_str()))
                    .map(|(key, _)| format!("tun.{key}")),
            );
            params.tun = Some(TunPatch {
                enable: tun.get("enable").and_then(Value::as_bool).unwrap_or(false),
                device: tun
                    .get("device")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                auto_route: tun.get("auto-route").and_then(Value::as_bool),
            });
        }
    }
    if !refused.is_empty() {
        return Err(Refusal::Unsupported(refused));
    }
    let flag = |key: &str| -> Result<Option<bool>, Refusal> {
        match body.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(value)) => Ok(Some(*value)),
            Some(_) => Err(Refusal::Invalid),
        }
    };
    let word = |key: &str, allowed: &[&str]| -> Result<Option<String>, Refusal> {
        match body.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => {
                let lower = text.to_ascii_lowercase();
                if allowed.contains(&lower.as_str()) {
                    Ok(Some(lower))
                } else {
                    Err(Refusal::Invalid)
                }
            }
            Some(_) => Err(Refusal::Invalid),
        }
    };
    params.mode = match body.get("mode") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if let Some(builtin) = ["rule", "global", "direct"]
                .into_iter()
                .find(|candidate| candidate.eq_ignore_ascii_case(trimmed))
            {
                Some(builtin.to_string())
            } else if let Some(custom) = custom_modes
                .iter()
                .find(|candidate| candidate.eq_ignore_ascii_case(trimmed))
            {
                Some(custom.clone())
            } else {
                return Err(Refusal::Invalid);
            }
        }
        Some(_) => return Err(Refusal::Invalid),
    };
    params.find_process_mode = word("find-process-mode", &["always", "strict", "off"])?;
    params.log_level = match word(
        "log-level",
        &["debug", "info", "warning", "error", "silent"],
    )? {
        Some(level) => crate::shapes::parse_level(&level),
        None => None,
    };
    params.allow_lan = flag("allow-lan")?;
    params.bind_address = match body.get("bind-address") {
        None | Some(Value::Null) => None,
        Some(Value::String(host)) => Some(host.clone()),
        Some(_) => return Err(Refusal::Invalid),
    };
    params.lan_allowed_ips = prefix_list(body, "lan-allowed-ips")?;
    params.lan_disallowed_ips = prefix_list(body, "lan-disallowed-ips")?;
    params.ipv6 = flag("ipv6")?;
    params.tcp_concurrent = flag("tcp-concurrent")?;
    params.mixed_port = match body.get("mixed-port") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or(Refusal::Invalid)?,
        ),
    };
    Ok(params)
}

/// Checked as prefixes by the core, which refuses the whole patch on a bad one.
fn prefix_list(body: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, Refusal> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or(Refusal::Invalid))
            .collect::<Result<_, _>>()
            .map(Some),
        Some(_) => Err(Refusal::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use concord_proto::types::LogLevel;
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_patch_maps_what_concord_changes_live() {
        let body = object(json!({
            "mode": "Global",
            "log-level": "warning",
            "allow-lan": true,
            "mixed-port": 7891,
            "unknown-key": 1,
        }));
        let params = patch_params(&body, true, &[]).ok().unwrap();
        assert_eq!(params.mode.as_deref(), Some("global"));
        assert_eq!(params.log_level, Some(LogLevel::Warning));
        assert_eq!(params.allow_lan, Some(true));
        assert_eq!(params.mixed_port, Some(7891));
    }

    #[test]
    fn a_patch_carries_the_lan_keys() {
        let body = object(json!({
            "bind-address": "192.168.1.2",
            "lan-allowed-ips": ["192.168.0.0/16"],
            "lan-disallowed-ips": [],
        }));
        let params = patch_params(&body, true, &[]).ok().unwrap();
        assert_eq!(params.bind_address.as_deref(), Some("192.168.1.2"));
        assert_eq!(
            params.lan_allowed_ips,
            Some(vec!["192.168.0.0/16".to_string()])
        );
        assert_eq!(params.lan_disallowed_ips, Some(Vec::new()));
        let body = object(json!({ "lan-allowed-ips": "192.168.0.0/16" }));
        assert!(matches!(
            patch_params(&body, true, &[]),
            Err(Refusal::Invalid)
        ));
    }

    #[test]
    fn a_patch_with_a_field_out_of_reach_changes_nothing() {
        let body = object(json!({ "mode": "rule", "port": 7890, "sniffing": true }));
        match patch_params(&body, false, &[]) {
            Err(Refusal::Unsupported(keys)) => assert_eq!(keys, ["port", "sniffing"]),
            _ => panic!("the patch must be refused"),
        }
    }

    #[test]
    fn tun_is_the_hosts_when_a_host_owns_the_core() {
        let body = object(json!({ "tun": { "enable": true } }));
        assert!(matches!(
            patch_params(&body, true, &[]),
            Err(Refusal::Unsupported(keys)) if keys == ["tun"]
        ));
        let params = patch_params(&body, false, &[]).ok().unwrap();
        assert_eq!(params.tun.map(|tun| tun.enable), Some(true));
    }

    #[test]
    fn a_tun_stack_patches_nothing() {
        let without = patch_params(&object(json!({ "tun": { "enable": true } })), false, &[]).ok();
        for stack in [
            json!("System"),
            json!("bogus"),
            json!(""),
            json!(1),
            json!({}),
        ] {
            let body = object(json!({ "tun": { "enable": true, "stack": stack } }));
            assert_eq!(patch_params(&body, false, &[]).ok(), without, "{stack}");
        }
    }

    #[test]
    fn a_bad_value_is_a_bad_body() {
        for body in [
            json!({ "mode": "everything" }),
            json!({ "ipv6": "yes" }),
            json!({ "mixed-port": 70000 }),
        ] {
            assert!(matches!(
                patch_params(&object(body), false, &[]),
                Err(Refusal::Invalid)
            ));
        }
    }
}
