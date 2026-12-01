use std::collections::HashMap;
use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";
const ANDROID_PER_USER_RANGE: u32 = 100_000;

#[derive(Default)]
struct Cache {
    stamp: Option<(Option<SystemTime>, u64)>,
    by_app_id: HashMap<u32, Vec<String>>,
}

static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

pub(crate) fn parse_packages_list(text: &str) -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pkg), Some(uid_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        let app_id = uid % ANDROID_PER_USER_RANGE;
        let list = map.entry(app_id).or_default();
        if !list.iter().any(|existing| existing == pkg) {
            list.push(pkg.to_string());
        }
    }
    map
}

pub(crate) fn load_packages_by_app_id() -> std::io::Result<HashMap<u32, Vec<String>>> {
    let meta = fs::metadata(PACKAGES_LIST_PATH)?;
    let stamp = (meta.modified().ok(), meta.len());
    let cache = CACHE.get_or_init(|| Mutex::new(Cache::default()));
    let mut guard = concord_common::sync::lock(cache);
    if guard.stamp.as_ref() != Some(&stamp) {
        let text = fs::read_to_string(PACKAGES_LIST_PATH)?;
        guard.by_app_id = parse_packages_list(&text);
        guard.stamp = Some(stamp);
    }
    Ok(guard.by_app_id.clone())
}

pub fn packages_for_uid(uid: u32) -> Vec<String> {
    let Ok(by_app_id) = load_packages_by_app_id() else {
        return Vec::new();
    };
    let app_id = uid % ANDROID_PER_USER_RANGE;
    by_app_id.get(&app_id).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pixel_packages_list_and_multiuser_uids() {
        let sample = "\
com.google.android.uvexposurereporter 10210 0 /data/user/0/com.google.android.uvexposurereporter default:privapp 0 36 1 @system
com.anthropic.claude 10312 0 /data/user/0/com.anthropic.claude default 0 35 1 @data
com.shared.a 10400 0 /data/user/0/com.shared.a default 0 35 1 @data
com.shared.b 110400 0 /data/user/10/com.shared.b default 0 35 1 @data
";
        let map = parse_packages_list(sample);
        assert_eq!(
            map.get(&10210).unwrap(),
            &["com.google.android.uvexposurereporter"]
        );
        assert_eq!(map.get(&10312).unwrap(), &["com.anthropic.claude"]);
        assert_eq!(map.get(&10400).unwrap(), &["com.shared.a", "com.shared.b"]);
    }
}
