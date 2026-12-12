//! Per-user policy by socket owner uid: `ebpf.bypass-user` (never captured)
//! and `ebpf.user-proxy` (public destinations forced through an outbound).
//!
//! The kernel asks `bpf_get_socket_uid()` for the uid that owns the packet's
//! socket, so only host-originated traffic is affected (forwarded packets
//! have no local socket). A cgroup rule that matches takes precedence. Uids do
//! not change at runtime, so the table is written once at startup. On Android
//! this is the per-app switch: every app has its own uid (`u0_aN` = 10000+N).

use crate::ebpf::common::{UID_MODE_BYPASS, UID_MODE_FORCE_BASE};
use std::collections::HashMap;

/// uid -> kernel mode. `forced[i]` is the uid list of the i-th `user-proxy`
/// outbound; its mode is numbered `first_index + i` so it follows the
/// `cgroup-proxy` outbounds in the TPROXY handlers' lookup table.
pub fn build(bypass: &[u32], forced: &[Vec<u32>], first_index: usize) -> HashMap<u32, u8> {
    let mut m = HashMap::new();
    for uid in bypass {
        m.insert(*uid, UID_MODE_BYPASS);
    }
    for (i, list) in forced.iter().enumerate() {
        for uid in list {
            m.insert(*uid, UID_MODE_FORCE_BASE + (first_index + i) as u8);
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_modes_follow_cgroup_proxy_outbounds() {
        let t = build(&[0], &[vec![1000, 1001], vec![2000]], 3);
        assert_eq!(t[&0], UID_MODE_BYPASS);
        assert_eq!(t[&1000], UID_MODE_FORCE_BASE + 3);
        assert_eq!(t[&1001], UID_MODE_FORCE_BASE + 3);
        assert_eq!(t[&2000], UID_MODE_FORCE_BASE + 4);
    }
}
