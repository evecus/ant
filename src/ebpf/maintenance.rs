//! Flow-table janitor + per-CPU counter aggregation. Ported from silk
//! `maintenance.rs` (node stats dropped: the kernel has no node verdicts).
//!
//! Every 30 s, in `spawn_blocking`:
//!   1. walk FLOW_TRACK and remove idle entries — but never a TCP flow that
//!      ant still relays ([`LiveFlows`]). The kernel passes untracked non-SYN
//!      TCP to the host stack (dae semantics), so dropping the record of a
//!      live-but-quiet connection would cut it.
//!   2. sum DATAPATH_STATS across CPUs and log it.
//!
//! The clock must match `bpf_ktime_get_ns()`: CLOCK_MONOTONIC.

use super::maps::StaticMaps;
use crate::ebpf::common::{
    FlowKey, StatsCounters, DNS_PORT, DNS_TRACK_IDLE_NS, FLOW_TRACK_IDLE_NS, IPPROTO_TCP,
    IPPROTO_UDP, TCP_CLOSE_GRACE_NS, TCP_STATE_CLOSING,
};
use aya::maps::{MapData, PerCpuArray};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Keys per lock hold, so DNS publication (P3) is never starved by a sweep.
const SWEEP_BATCH: usize = 256;

/// TCP flows (`client -> original destination`) currently relayed by ant.
#[derive(Clone, Default)]
pub struct LiveFlows(Arc<Mutex<HashSet<FlowKey>>>);

impl LiveFlows {
    /// Register a flow; it stays live until the returned guard is dropped
    /// (handler finished, panicked or was aborted).
    pub fn enter(&self, key: FlowKey) -> LiveGuard {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(key);
        LiveGuard { set: self.clone(), key }
    }

    fn contains(&self, key: &FlowKey) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).contains(key)
    }
}

pub struct LiveGuard {
    set: LiveFlows,
    key: FlowKey,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.set.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
    }
}

pub fn spawn(
    maps: Arc<Mutex<StaticMaps>>,
    live: LiveFlows,
    stop: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.tick().await; // first tick is immediate
        let mut prev_fail = (0u64, 0u64, 0u64);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.notified() => break,
            }
            let (m, l) = (maps.clone(), live.clone());
            let r = match tokio::task::spawn_blocking(move || sweep(&m, &l)).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "ebpf janitor task failed");
                    continue;
                }
            };
            let s = &r.stats;
            let fail = (s.track_insert_failed, s.syn_track_full, s.l3_head_failed);
            if fail.0 > prev_fail.0 || fail.1 > prev_fail.1 || fail.2 > prev_fail.2 {
                tracing::warn!(
                    track_insert_failed = fail.0.saturating_sub(prev_fail.0),
                    syn_track_full = fail.1.saturating_sub(prev_fail.1),
                    l3_head_failed = fail.2.saturating_sub(prev_fail.2),
                    "ebpf: datapath failures since last sweep (flow table full / L3 header)"
                );
            }
            prev_fail = fail;
            tracing::debug!(
                removed = r.removed,
                removed_closing = r.removed_closing,
                removed_dns = r.removed_dns,
                kept_live = r.kept_live,
                alive = r.alive,
                direct_pkts = s.direct_pkts,
                direct_bytes = s.direct_bytes,
                proxy_pkts = s.proxy_pkts,
                proxy_bytes = s.proxy_bytes,
                reply_pkts = s.reply_pkts,
                reply_bytes = s.reply_bytes,
                block_pkts = s.block_pkts,
                frag_inherited = s.frag_inherited,
                new_flow_limited = s.new_flow_limited,
                tcp_syn_reset = s.tcp_syn_reset,
                tcp_closing = s.tcp_closing,
                dns_tcp_pkts = s.dns_tcp_pkts,
                tcp_pinned = s.tcp_pinned,
                tcp_untracked = s.tcp_untracked,
                udp_server_reply = s.udp_server_reply,
                block_tcp_userspace = s.block_tcp_userspace,
                src_rule_hit = s.src_rule_hit,
                lan_bypassed = s.lan_bypassed,
                cgroup_forced = s.cgroup_forced,
                vlan_passed = s.vlan_passed,
                "ebpf: flow janitor / datapath stats"
            );
        }
    })
}

/// CLOCK_MONOTONIC in ns, same base as `bpf_ktime_get_ns()`.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

struct SweepResult {
    removed: usize,
    removed_closing: usize,
    removed_dns: usize,
    kept_live: usize,
    alive: usize,
    stats: StatsCounters,
}

fn sweep(maps: &Arc<Mutex<StaticMaps>>, live: &LiveFlows) -> SweepResult {
    let lock = || maps.lock().unwrap_or_else(|e| e.into_inner());
    let now = monotonic_ns();
    let keys: Vec<FlowKey> = lock().flow_track.keys().filter_map(Result::ok).collect();
    let mut r = SweepResult {
        removed: 0,
        removed_closing: 0,
        removed_dns: 0,
        kept_live: 0,
        alive: 0,
        stats: StatsCounters::zeroed(),
    };
    if now != 0 {
        for batch in keys.chunks(SWEEP_BATCH) {
            let mut guard = lock();
            for key in batch {
                // KeyNotFound only means it vanished during the scan.
                let Ok(entry) = guard.flow_track.get(key, 0) else {
                    continue;
                };
                let closing = entry.tcp_state == TCP_STATE_CLOSING;
                // UDP/53: every query is a new source port; reclaim quickly so
                // DNS cannot fill the table.
                let dns_short = !closing
                    && key.proto == IPPROTO_UDP
                    && (key.sport == DNS_PORT || key.dport == DNS_PORT);
                let idle_ns = if closing {
                    TCP_CLOSE_GRACE_NS
                } else if dns_short {
                    DNS_TRACK_IDLE_NS
                } else {
                    FLOW_TRACK_IDLE_NS
                };
                if now.saturating_sub(entry.last_seen_ns) <= idle_ns {
                    continue;
                }
                if key.proto == IPPROTO_TCP && live.contains(key) {
                    r.kept_live += 1;
                    continue;
                }
                if guard.flow_track.remove(key).is_ok() {
                    r.removed += 1;
                    r.removed_closing += usize::from(closing);
                    r.removed_dns += usize::from(dns_short);
                }
            }
        }
    }
    r.alive = keys.len().saturating_sub(r.removed);
    r.stats = aggregate(&lock().datapath_stats);
    r
}

/// PerCpuArray entries are one copy per CPU; the sum is the global count.
pub fn aggregate(map: &PerCpuArray<MapData, StatsCounters>) -> StatsCounters {
    let mut sum = StatsCounters::zeroed();
    let Ok(values) = map.get(&0u32, 0) else {
        return sum;
    };
    for v in values.iter() {
        sum.direct_pkts += v.direct_pkts;
        sum.direct_bytes += v.direct_bytes;
        sum.proxy_pkts += v.proxy_pkts;
        sum.proxy_bytes += v.proxy_bytes;
        sum.reply_pkts += v.reply_pkts;
        sum.reply_bytes += v.reply_bytes;
        sum.block_pkts += v.block_pkts;
        sum.frag_inherited += v.frag_inherited;
        sum.new_flow_limited += v.new_flow_limited;
        sum.track_insert_failed += v.track_insert_failed;
        sum.tcp_syn_reset += v.tcp_syn_reset;
        sum.tcp_closing += v.tcp_closing;
        sum.dns_tcp_pkts += v.dns_tcp_pkts;
        sum.tcp_pinned += v.tcp_pinned;
        sum.syn_track_full += v.syn_track_full;
        sum.l3_head_failed += v.l3_head_failed;
        sum.vlan_passed += v.vlan_passed;
        sum.tcp_untracked += v.tcp_untracked;
        sum.udp_server_reply += v.udp_server_reply;
        sum.block_tcp_userspace += v.block_tcp_userspace;
        sum.src_rule_hit += v.src_rule_hit;
        sum.lan_bypassed += v.lan_bypassed;
        sum.cgroup_forced += v.cgroup_forced;
    }
    sum
}

/// Counters as JSON (API).
pub fn counters_json(s: &StatsCounters) -> serde_json::Value {
    serde_json::json!({
        "direct_pkts": s.direct_pkts,
        "direct_bytes": s.direct_bytes,
        "userspace_pkts": s.proxy_pkts,
        "userspace_bytes": s.proxy_bytes,
        "reply_pkts": s.reply_pkts,
        "reply_bytes": s.reply_bytes,
        "block_pkts": s.block_pkts,
        "block_tcp_userspace": s.block_tcp_userspace,
        "frag_inherited": s.frag_inherited,
        "new_flow_limited": s.new_flow_limited,
        "track_insert_failed": s.track_insert_failed,
        "syn_track_full": s.syn_track_full,
        "tcp_syn_reset": s.tcp_syn_reset,
        "tcp_closing": s.tcp_closing,
        "tcp_pinned": s.tcp_pinned,
        "tcp_untracked": s.tcp_untracked,
        "udp_server_reply": s.udp_server_reply,
        "dns_tcp_pkts": s.dns_tcp_pkts,
        "src_rule_hit": s.src_rule_hit,
        "lan_bypassed": s.lan_bypassed,
        "cgroup_forced": s.cgroup_forced,
        "l3_head_failed": s.l3_head_failed,
        "vlan_passed": s.vlan_passed,
    })
}
