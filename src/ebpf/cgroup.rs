//! Per-process policy for host-originated traffic (cgroup v2):
//! `ebpf.bypass-cgroup` (never captured) and `ebpf.cgroup-proxy` (public
//! destinations forced through an outbound). The kernel walks the socket's
//! cgroup ancestry (`bpf_skb_ancestor_cgroup_id`), so a rule covers the whole
//! subtree and the deepest match wins.
//!
//! A cgroup v2 id is the inode number of its directory. Services start, stop
//! and get re-created (new inode) at any time, so the paths are re-resolved
//! every [`REFRESH`] and the kernel table is brought up to date by difference.

use crate::ebpf::common::{CGROUP_MODE_BYPASS, CGROUP_MODE_FORCE_BASE};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const REFRESH: Duration = Duration::from_secs(10);

/// Configured rules: (normalized path, kernel mode).
pub struct Rules {
    root: Option<PathBuf>,
    paths: Vec<(String, u8)>,
}

/// Mount point of the cgroup2 hierarchy, from /proc/mounts.
fn cgroup2_root() -> Option<PathBuf> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    mounts.lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.len() >= 3 && f[2] == "cgroup2").then(|| PathBuf::from(f[1]))
    })
}

/// `foo` -> `system.slice/foo.service`; anything with a `/` (or an explicit
/// unit suffix) is taken as written, relative to the cgroup2 root.
fn normalize(spec: &str) -> String {
    let s = spec.trim().trim_matches('/');
    if s.contains('/') || s.ends_with(".service") || s.ends_with(".slice") || s.ends_with(".scope") {
        s.to_string()
    } else {
        format!("system.slice/{s}.service")
    }
}

impl Rules {
    /// `forced[i]` is the path list of the i-th `cgroup-proxy` outbound.
    pub fn new(bypass: &[String], forced: &[Vec<String>]) -> Self {
        let mut paths: Vec<(String, u8)> = bypass.iter().map(|s| (normalize(s), CGROUP_MODE_BYPASS)).collect();
        for (i, list) in forced.iter().enumerate() {
            for s in list {
                paths.push((normalize(s), CGROUP_MODE_FORCE_BASE + i as u8));
            }
        }
        let root = if paths.is_empty() { None } else { cgroup2_root() };
        if !paths.is_empty() && root.is_none() {
            tracing::warn!("ebpf: cgroup rules are set but no cgroup2 mount was found; ignored");
        }
        Self { root, paths }
    }

    /// Any rule configured (sets `Param::cgroup_rules`).
    pub fn configured(&self) -> bool {
        self.root.is_some()
    }

    /// cgroup id -> mode for every path that exists right now.
    pub fn resolve(&self) -> HashMap<u64, u8> {
        let mut out = HashMap::new();
        let Some(root) = &self.root else { return out };
        for (rel, mode) in &self.paths {
            let path: PathBuf = Path::new(root).join(rel);
            if let Ok(m) = std::fs::metadata(&path) {
                if m.is_dir() {
                    out.insert(m.ino(), *mode);
                }
            }
        }
        out
    }

    /// Paths that do not exist (for a one-time startup hint).
    pub fn missing(&self) -> Vec<&str> {
        let Some(root) = &self.root else { return Vec::new() };
        self.paths
            .iter()
            .filter(|(rel, _)| !Path::new(root).join(rel).is_dir())
            .map(|(rel, _)| rel.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn bare_name_is_a_system_service() {
        assert_eq!(normalize("sshd"), "system.slice/sshd.service");
        assert_eq!(normalize("/user.slice/user-1000.slice"), "user.slice/user-1000.slice");
        assert_eq!(normalize("docker.service"), "docker.service");
    }
}
