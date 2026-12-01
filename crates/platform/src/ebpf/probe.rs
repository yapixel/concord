use std::fs;
use std::io;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cgroup2Mount {
    pub root: String,
    pub path: String,
}

pub(crate) fn detect_cgroup2_root() -> io::Result<PathBuf> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    detect_cgroup2_mount_from(&mountinfo)
        .map(|m| PathBuf::from(m.path))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cgroup2 mountpoint not found"))
}

pub(crate) fn detect_process_cgroup2_path() -> io::Result<PathBuf> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let proc_cg = fs::read_to_string("/proc/self/cgroup")?;
    resolve_process_cgroup2(&mountinfo, &proc_cg)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "process cgroup2 path not found"))
}

pub(crate) fn resolve_process_cgroup2(mountinfo: &str, proc_cgroup: &str) -> Option<PathBuf> {
    let mount = detect_cgroup2_mount_from(mountinfo)?;
    let unified = proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    if mount.root == "/" {
        let rel = unified.trim_start_matches('/');
        if rel.is_empty() {
            Some(PathBuf::from(&mount.path))
        } else {
            Some(PathBuf::from(&mount.path).join(rel))
        }
    } else if unified == mount.root {
        Some(PathBuf::from(&mount.path))
    } else if let Some(rest) = unified.strip_prefix(&mount.root) {
        let rel = rest.trim_start_matches('/');
        if rel.is_empty() {
            Some(PathBuf::from(&mount.path))
        } else {
            Some(PathBuf::from(&mount.path).join(rel))
        }
    } else {
        Some(PathBuf::from(&mount.path))
    }
}

pub(crate) fn detect_cgroup2_mount_from(mountinfo: &str) -> Option<Cgroup2Mount> {
    let mut best: Option<Cgroup2Mount> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.is_empty() || right_fields[0] != "cgroup2" {
            continue;
        }
        let root = unescape_mount_field(left_fields[3]);
        let path = unescape_mount_field(left_fields[4]);
        let replace = match &best {
            None => true,
            Some(cur) => {
                (root == "/" && cur.root != "/")
                    || ((root == "/") == (cur.root == "/") && path.len() < cur.path.len())
            }
        };
        if replace {
            best = Some(Cgroup2Mount { root, path });
        }
    }
    best
}

fn unescape_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

pub(crate) fn self_tgid() -> Option<u32> {
    if let Ok(status) = fs::read_to_string("/proc/self/status")
        && let Some(tgid) = parse_nspid_tgid(&status)
    {
        return Some(tgid);
    }
    let pid = std::process::id();
    (pid > 0).then_some(pid)
}

pub(crate) fn parse_nspid_tgid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("NSpid:")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(tgid) = first.parse::<u32>()
            && tgid > 0
        {
            return Some(tgid);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CgroupVariant {
    pub tgid: bool,
    pub storage: bool,
    pub coarse: bool,
}

/// Ordered candidate variants from fastest/newest kernel features down to broad compatibility.
pub(crate) fn cgroup_variant_candidates(
    has_tgid: bool,
    try_storage: bool,
    try_coarse: bool,
) -> Vec<CgroupVariant> {
    let mut out = Vec::new();
    let tgid_opts: &[bool] = if has_tgid { &[true, false] } else { &[false] };
    let storage_opts: &[bool] = if try_storage {
        &[true, false]
    } else {
        &[false]
    };
    let coarse_opts: &[bool] = if try_coarse { &[true, false] } else { &[false] };
    for &tgid in tgid_opts {
        for &storage in storage_opts {
            for &coarse in coarse_opts {
                out.push(CgroupVariant {
                    tgid,
                    storage,
                    coarse,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_root_cgroup2_mount_over_submounts() {
        let mountinfo = "\
22 1 0:21 /sub /sys/fs/cgroup/sub rw,nosuid - cgroup2 cgroup2 rw\n\
21 1 0:20 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n";
        let resolved = resolve_process_cgroup2(mountinfo, "0::/user.slice/app.scope\n").unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("/sys/fs/cgroup/user.slice/app.scope")
        );
    }

    #[test]
    fn parses_nspid_and_orders_cgroup_candidates() {
        let status = "Name:\tconcord\nPid:\t4242\nNSpid:\t4242\t12\n";
        assert_eq!(parse_nspid_tgid(status), Some(4242));

        let cands = cgroup_variant_candidates(true, true, true);
        assert_eq!(cands.len(), 8);
        assert_eq!(
            cands[0],
            CgroupVariant {
                tgid: true,
                storage: true,
                coarse: true,
            }
        );
        assert_eq!(
            cands[7],
            CgroupVariant {
                tgid: false,
                storage: false,
                coarse: false,
            }
        );
    }
}
