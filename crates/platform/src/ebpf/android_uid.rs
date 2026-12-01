use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;

use super::{EbpfLocalConfig, EbpfUidRange};

const ANDROID_USER_RANGE: u32 = 100_000;
const ANDROID_UID_MAX: u32 = u32::MAX - 1;

#[cfg(target_os = "android")]
fn read_packages_table() -> io::Result<HashMap<u32, Vec<String>>> {
    crate::owner::android_pkg::load_packages_by_app_id().map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("Android /data/system/packages.list is unavailable: {err}"),
        )
    })
}

#[cfg(not(target_os = "android"))]
fn read_packages_table() -> io::Result<HashMap<u32, Vec<String>>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Android packages.list is unavailable on this host",
    ))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedUidPolicy {
    pub include_configured: bool,
    pub include_uid: Vec<EbpfUidRange>,
    pub exclude_uid: Vec<EbpfUidRange>,
}

pub(crate) fn resolve_local_uid_policy(local: &EbpfLocalConfig) -> io::Result<ResolvedUidPolicy> {
    let has_android_opts = !local.include_android_user.is_empty()
        || !local.include_package.is_empty()
        || !local.exclude_package.is_empty();
    if !has_android_opts {
        return Ok(finalize_uid_ranges(
            !local.include_uid.is_empty(),
            local.include_uid.clone(),
            local.exclude_uid.clone(),
        ));
    }
    if !cfg!(target_os = "android") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "include_android_user, include_package, and exclude_package are only supported on Android",
        ));
    }
    let table = if !local.include_package.is_empty() || !local.exclude_package.is_empty() {
        read_packages_table()?
    } else {
        HashMap::new()
    };
    let detected_users = read_active_android_users();
    let (resolved, warnings) = resolve_from_table(local, &table, &detected_users);
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    Ok(resolved)
}

pub(crate) fn apply_resolved_to_local(
    local: &EbpfLocalConfig,
    resolved: &ResolvedUidPolicy,
) -> EbpfLocalConfig {
    let mut out = local.clone();
    out.include_uid = resolved.include_uid.clone();
    out.exclude_uid = resolved.exclude_uid.clone();
    out
}

fn read_active_android_users() -> Vec<u32> {
    let mut users = Vec::new();
    if let Ok(entries) = fs::read_dir("/data/user") {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string()
                && let Ok(user) = name.parse::<u32>()
            {
                users.push(user);
            }
        }
    }
    users.sort_unstable();
    users.dedup();
    users
}

pub(crate) fn resolve_from_table(
    local: &EbpfLocalConfig,
    by_app_id: &HashMap<u32, Vec<String>>,
    detected_users: &[u32],
) -> (ResolvedUidPolicy, Vec<String>) {
    let mut pkg_to_app: HashMap<&str, u32> = HashMap::new();
    for (&app_id, pkgs) in by_app_id {
        for pkg in pkgs {
            pkg_to_app.entry(pkg.as_str()).or_insert(app_id);
        }
    }

    let mut include_uid = local.include_uid.clone();
    let mut exclude_uid = local.exclude_uid.clone();
    let include_configured = !local.include_uid.is_empty() || !local.include_package.is_empty();
    let mut warnings = Vec::new();
    let mut warned_shared: HashSet<u32> = HashSet::new();

    let mut users: Vec<u32> = local.include_android_user.clone();
    users.sort_unstable();
    users.dedup();
    if !users.is_empty() {
        let user_ranges: Vec<EbpfUidRange> = users
            .iter()
            .filter_map(|&u| {
                let start = u.checked_mul(ANDROID_USER_RANGE)?;
                let end = start.saturating_add(ANDROID_USER_RANGE - 1);
                Some(EbpfUidRange { start, end })
            })
            .collect();
        exclude_uid.extend(invert_ranges(0, ANDROID_UID_MAX, &user_ranges));
    } else if !detected_users.is_empty() {
        users = detected_users.to_vec();
    } else {
        users = vec![0];
    }

    let mut map_packages = |packages: &[String], mode: &str, dest: &mut Vec<EbpfUidRange>| {
        let mut seen = HashSet::new();
        for pkg in packages {
            if !seen.insert(pkg.as_str()) {
                continue;
            }
            let Some(&app_id) = pkg_to_app.get(pkg.as_str()) else {
                warnings.push(format!(
                    "{mode}_package not found at startup: {pkg}; restart Concord after the package is installed or its UID changes"
                ));
                continue;
            };
            if let Some(shared) = by_app_id.get(&app_id)
                && shared.len() >= 2
                && warned_shared.insert(app_id)
            {
                warnings.push(format!(
                    "Android packages [{}] share app UID {app_id}; eBPF UID policy applies to all of them",
                    shared.join(", ")
                ));
            }
            for &user in &users {
                if let Some(uid) = user
                    .checked_mul(ANDROID_USER_RANGE)
                    .and_then(|base| base.checked_add(app_id))
                {
                    dest.push(EbpfUidRange {
                        start: uid,
                        end: uid,
                    });
                }
            }
        }
    };

    map_packages(&local.include_package, "include", &mut include_uid);
    map_packages(&local.exclude_package, "exclude", &mut exclude_uid);

    (
        finalize_uid_ranges(include_configured, include_uid, exclude_uid),
        warnings,
    )
}

fn finalize_uid_ranges(
    include_configured: bool,
    include_uid: Vec<EbpfUidRange>,
    exclude_uid: Vec<EbpfUidRange>,
) -> ResolvedUidPolicy {
    if include_configured {
        let effective = subtract_ranges(&include_uid, &exclude_uid);
        return ResolvedUidPolicy {
            include_configured: true,
            include_uid: effective,
            exclude_uid: Vec::new(),
        };
    }
    ResolvedUidPolicy {
        include_configured: false,
        include_uid: Vec::new(),
        exclude_uid: normalize_ranges(&exclude_uid),
    }
}

pub(crate) fn normalize_ranges(ranges: &[EbpfUidRange]) -> Vec<EbpfUidRange> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable_by_key(|r| (r.start, r.end));
    let mut out: Vec<EbpfUidRange> = Vec::with_capacity(sorted.len());
    for cur in sorted {
        if let Some(last) = out.last_mut()
            && (cur.start <= last.end || last.end.checked_add(1) == Some(cur.start))
        {
            if cur.end > last.end {
                last.end = cur.end;
            }
            continue;
        }
        out.push(cur);
    }
    out
}

fn subtract_ranges(include: &[EbpfUidRange], exclude: &[EbpfUidRange]) -> Vec<EbpfUidRange> {
    let inc = normalize_ranges(include);
    let exc = normalize_ranges(exclude);
    let mut out = Vec::with_capacity(inc.len());
    let mut ei = 0usize;
    for r in inc {
        let mut start = u64::from(r.start);
        let end = u64::from(r.end);
        while let Some(ex) = exc.get(ei)
            && u64::from(ex.end) < start
        {
            ei += 1;
        }
        for ex in exc.get(ei..).unwrap_or(&[]) {
            if u64::from(ex.start) > end {
                break;
            }
            if u64::from(ex.start) > start {
                let end_uid = ex.start.saturating_sub(1);
                out.push(EbpfUidRange {
                    start: u32::try_from(start).unwrap_or(u32::MAX),
                    end: end_uid,
                });
            }
            if u64::from(ex.end) >= end {
                start = end + 1;
                break;
            }
            start = u64::from(ex.end) + 1;
        }
        if start <= end {
            out.push(EbpfUidRange {
                start: u32::try_from(start).unwrap_or(u32::MAX),
                end: u32::try_from(end).unwrap_or(u32::MAX),
            });
        }
    }
    out
}

fn invert_ranges(min: u32, max: u32, ranges: &[EbpfUidRange]) -> Vec<EbpfUidRange> {
    let norm = normalize_ranges(ranges);
    let mut out = Vec::new();
    let mut cur = u64::from(min);
    let bound = u64::from(max);
    for r in norm {
        let rs = u64::from(r.start);
        let re = u64::from(r.end);
        if rs > bound {
            break;
        }
        if rs > cur {
            out.push(EbpfUidRange {
                start: u32::try_from(cur).unwrap_or(max),
                end: u32::try_from((rs - 1).min(bound)).unwrap_or(max),
            });
        }
        cur = cur.max(re.saturating_add(1));
        if cur > bound {
            break;
        }
    }
    if cur <= bound {
        out.push(EbpfUidRange {
            start: u32::try_from(cur).unwrap_or(max),
            end: max,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::android_pkg::parse_packages_list;

    #[test]
    fn resolves_packages_users_and_shared_uid_warnings() {
        let table = parse_packages_list(
            "\
com.example.a 10200 0 /data/user/0/com.example.a default 0 35 1 @data
com.example.b 10200 0 /data/user/0/com.example.b default 0 35 1 @data
com.example.c 10300 0 /data/user/0/com.example.c default 0 35 1 @data
",
        );
        let local = EbpfLocalConfig {
            include_android_user: vec![0, 10],
            include_package: vec!["com.example.a".into(), "com.example.missing".into()],
            exclude_package: vec!["com.example.c".into()],
            ..Default::default()
        };
        let (resolved, warnings) = resolve_from_table(&local, &table, &[0, 10]);
        assert!(resolved.include_configured);
        assert_eq!(
            resolved.include_uid,
            vec![
                EbpfUidRange {
                    start: 10200,
                    end: 10200
                },
                EbpfUidRange {
                    start: 1_010_200,
                    end: 1_010_200
                }
            ]
        );
        assert!(resolved.exclude_uid.is_empty());
        assert_eq!(warnings.len(), 2);
    }

    #[test]
    fn include_android_user_alone_excludes_other_users() {
        let local = EbpfLocalConfig {
            include_android_user: vec![0],
            exclude_uid: vec![EbpfUidRange {
                start: 10300,
                end: 10300,
            }],
            ..Default::default()
        };
        let (resolved, _) = resolve_from_table(&local, &HashMap::new(), &[0, 10]);
        assert!(!resolved.include_configured);
        assert_eq!(
            resolved.exclude_uid,
            vec![
                EbpfUidRange {
                    start: 10300,
                    end: 10300
                },
                EbpfUidRange {
                    start: 100_000,
                    end: ANDROID_UID_MAX
                }
            ]
        );
    }
}
