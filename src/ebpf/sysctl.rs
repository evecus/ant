//! Host sysctls changed by the eBPF datapath, restored on shutdown.
//!
//! silk wrote them and never looked back; ant restores the original values
//! (same contract as `ip_auto_route::sysctl`). Keys are given as path
//! components so interface names containing dots (`eth0.2`) stay intact.

use std::sync::Mutex;

static SAVED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn path_of(parts: &[&str]) -> String {
    format!("/proc/sys/{}", parts.join("/"))
}

/// Set `parts` (e.g. `["net", "ipv4", "conf", "all", "rp_filter"]`) to
/// `value`, remembering the previous value the first time it is changed.
/// Best-effort: a missing key (interface without IPv4, old kernel) is logged.
pub fn set(parts: &[&str], value: &str) {
    let path = path_of(parts);
    let old = match std::fs::read_to_string(&path) {
        Ok(v) => v.trim().to_string(),
        Err(e) => {
            tracing::debug!(%path, error = %e, "sysctl not readable; skipped");
            return;
        }
    };
    if old == value {
        return;
    }
    if let Err(e) = std::fs::write(&path, value) {
        tracing::warn!(%path, error = %e, "sysctl write failed");
        return;
    }
    let mut saved = SAVED.lock().unwrap_or_else(|e| e.into_inner());
    if !saved.iter().any(|(p, _)| *p == path) {
        saved.push((path, old));
    }
}

/// Restore every value changed by [`set`], newest first.
pub fn restore() {
    let mut saved = SAVED.lock().unwrap_or_else(|e| e.into_inner());
    while let Some((path, old)) = saved.pop() {
        if let Err(e) = std::fs::write(&path, &old) {
            tracing::debug!(%path, error = %e, "sysctl restore failed");
        }
    }
}
