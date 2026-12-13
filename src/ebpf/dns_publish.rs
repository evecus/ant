//! P3: DNS answers → per-IP kernel verdicts (DOMAIN_ROUTE), dae's trick.
//!
//! eBPF never sees domain names. Every answer ant's DNS module hands to a
//! client goes through [`Publisher::publish`] *before* the client gets it,
//! so the first packet to the answered address already finds its verdict:
//!
//! ```text
//! verdict(ip) = combine over every domain that resolved to ip of
//!               outbound_verdict(router.match_route(domain, ip))
//! ```
//!
//! `match_route(domain, ip)` is ant's full first-match over `route:` with
//! both the domain and the concrete address, so IP rules placed before a
//! domain rule still win — identical to what the Router decides for a
//! connection carrying that domain (sniffed or fake-ip mapped).
//!
//! Shared addresses (CDN fronts serving several domains) whose domains
//! disagree become USERSPACE: the Router then sniffs the real name. This is
//! sticky until the entry expires, so a proxied QUIC flow on a shared IP is
//! never flipped to DIRECT by an unrelated domain's answer (the bug silk
//! fixed with "node beats direct").

use super::compile::outbound_verdict;
use super::maps::StaticMaps;
use crate::app::router::Router;
use crate::ebpf::common::VERDICT_USERSPACE;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Domains remembered per address (for recomputation on rule reloads).
const MAX_DOMAINS: usize = 16;
/// Upper bound on tracked addresses (kernel DOMAIN_ROUTE holds 65536, LRU).
const MAX_ENTRIES: usize = 60_000;
/// An address is forgotten this long after its last answer. Clients and OS
/// resolvers may keep using an address well past its TTL; a stale entry is
/// almost always still right, a missing one sends the traffic to MATCH.
const RETAIN: Duration = Duration::from_secs(6 * 3600);
/// Re-write an unchanged entry at most this often (heals kernel LRU
/// evictions and failed writes).
const REWRITE: Duration = Duration::from_secs(60);
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

struct Entry {
    /// (domain, its verdict for this address under the current rules).
    domains: Vec<(String, u8)>,
    /// Verdict bits (1 << v) of domains dropped past MAX_DOMAINS.
    lossy_mask: u8,
    /// Verdict last written to the kernel (0 = never).
    written: u8,
    written_at: Option<Instant>,
    last_seen: Instant,
}

/// Single verdict when every input agrees, USERSPACE otherwise.
pub fn combine(verdicts: impl IntoIterator<Item = u8>, lossy_mask: u8) -> u8 {
    let mut mask = lossy_mask;
    for v in verdicts {
        mask |= 1u8 << (v & 7);
    }
    if mask.count_ones() == 1 {
        mask.trailing_zeros() as u8
    } else {
        VERDICT_USERSPACE
    }
}

impl Entry {
    fn effective(&self) -> u8 {
        combine(self.domains.iter().map(|(_, v)| *v), self.lossy_mask)
    }
}

pub struct Publisher {
    router: Arc<Router>,
    maps: Arc<Mutex<StaticMaps>>,
    ipv6: bool,
    active: AtomicBool,
    state: Mutex<HashMap<IpAddr, Entry>>,
}

impl Publisher {
    pub fn new(router: Arc<Router>, maps: Arc<Mutex<StaticMaps>>, ipv6: bool) -> Arc<Self> {
        Arc::new(Self {
            router,
            maps,
            ipv6,
            active: AtomicBool::new(true),
            state: Mutex::new(HashMap::new()),
        })
    }

    /// Stop publishing (shutdown). The hook may still fire once or twice.
    pub fn deactivate(&self) {
        self.active.store(false, Ordering::SeqCst);
    }

    fn verdict_for(&self, domain: &str, ip: IpAddr) -> u8 {
        outbound_verdict(&self.router.match_route(Some(domain), Some(ip), &[]).outbound)
    }

    /// Publish every A / AAAA address of one answer. Synchronous on purpose:
    /// the client must not get the answer before the kernel knows the verdict.
    pub fn publish(&self, domain: &str, resp: &[u8]) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let ips = answer_ips(resp);
        if ips.is_empty() {
            return;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut writes = Vec::new();
        let mut removes = Vec::new();
        let mut changed = false;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for ip in ips {
                if (ip.is_ipv6() && !self.ipv6) || self.router.is_fakeip(ip) {
                    continue;
                }
                let e = st.entry(ip).or_insert_with(|| Entry {
                    domains: Vec::new(),
                    lossy_mask: 0,
                    written: 0,
                    written_at: None,
                    last_seen: now,
                });
                e.last_seen = now;
                if !e.domains.iter().any(|(d, _)| *d == domain) {
                    let v = self.verdict_for(&domain, ip);
                    if e.domains.len() >= MAX_DOMAINS {
                        let (_, old) = e.domains.remove(0);
                        e.lossy_mask |= 1u8 << (old & 7);
                    }
                    e.domains.push((domain.clone(), v));
                }
                let v = e.effective();
                let stale = e.written_at.is_none_or(|t| now.duration_since(t) > REWRITE);
                if v != e.written || stale {
                    changed |= e.written != 0 && e.written != v;
                    e.written = v;
                    e.written_at = Some(now);
                    writes.push((ip, v));
                }
            }
            if st.len() > MAX_ENTRIES {
                // Compute first: `&mut st` (DerefMut on the guard) and
                // `st.len()` cannot overlap in one call.
                let excess = st.len() - MAX_ENTRIES * 9 / 10;
                removes = evict_oldest(&mut st, excess);
            }
        }
        self.apply(&writes, &removes, changed);
    }

    /// Recompute every address after the rules changed.
    pub fn recompute_all(&self) {
        let mut writes = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            for (ip, e) in st.iter_mut() {
                for i in 0..e.domains.len() {
                    let v = self.verdict_for(&e.domains[i].0, *ip);
                    e.domains[i].1 = v;
                }
                // Dropped domains are unknown under the new rules.
                if e.lossy_mask != 0 {
                    e.lossy_mask = 1u8 << VERDICT_USERSPACE;
                }
                let v = e.effective();
                if v != e.written {
                    e.written = v;
                    e.written_at = Some(now);
                    writes.push((*ip, v));
                }
            }
        }
        if !writes.is_empty() {
            tracing::debug!(changed = writes.len(), "ebpf: DNS-derived verdicts recomputed");
        }
        self.apply(&writes, &[], !writes.is_empty());
    }

    /// Forget addresses not answered for [`RETAIN`].
    pub fn sweep(&self) -> usize {
        let removes: Vec<IpAddr> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let old: Vec<IpAddr> = st
                .iter()
                .filter(|(_, e)| now.duration_since(e.last_seen) > RETAIN)
                .map(|(ip, _)| *ip)
                .collect();
            for ip in &old {
                st.remove(ip);
            }
            old
        };
        let n = removes.len();
        self.apply(&[], &removes, false);
        n
    }

    pub fn tracked(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn apply(&self, writes: &[(IpAddr, u8)], removes: &[IpAddr], changed: bool) {
        if writes.is_empty() && removes.is_empty() {
            return;
        }
        let mut m = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        for (ip, v) in writes {
            if let Err(e) = m.set_domain_route(*ip, *v) {
                tracing::debug!(error = %format!("{e:#}"), "ebpf: DOMAIN_ROUTE write failed");
            }
        }
        for ip in removes {
            m.del_domain_route(*ip);
        }
        // A verdict changed: cached per-flow decisions must be re-evaluated.
        // New addresses need no bump (no flow can have cached them yet).
        if changed {
            if let Err(e) = m.bump_generation() {
                tracing::debug!(error = %format!("{e:#}"), "ebpf: generation bump failed");
            }
        }
    }
}

fn evict_oldest(st: &mut HashMap<IpAddr, Entry>, n: usize) -> Vec<IpAddr> {
    let mut by_age: Vec<(Instant, IpAddr)> = st.iter().map(|(ip, e)| (e.last_seen, *ip)).collect();
    by_age.sort_unstable();
    let out: Vec<IpAddr> = by_age.into_iter().take(n).map(|(_, ip)| ip).collect();
    for ip in &out {
        st.remove(ip);
    }
    out
}

fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return (i + 2 <= m.len()).then_some(i + 2);
        }
        if l & 0xC0 != 0 {
            return None;
        }
        i += 1 + l;
    }
}

/// A / AAAA addresses in the answer section of a NOERROR response. Records
/// of the CNAME chain are skipped; every address answers the query name.
pub fn answer_ips(m: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if m.len() < 12 || m[3] & 0x0F != 0 {
        return out;
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        let Some(j) = skip_name(m, i) else { return out };
        i = j + 4;
    }
    for _ in 0..an {
        let Some(j) = skip_name(m, i) else { return out };
        if j + 10 > m.len() {
            return out;
        }
        let ty = u16::from_be_bytes([m[j], m[j + 1]]);
        let rdlen = u16::from_be_bytes([m[j + 8], m[j + 9]]) as usize;
        let rd = j + 10;
        if rd + rdlen > m.len() {
            return out;
        }
        match (ty, rdlen) {
            (1, 4) => out.push(IpAddr::from([m[rd], m[rd + 1], m[rd + 2], m[rd + 3]])),
            (28, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&m[rd..rd + 16]);
                out.push(IpAddr::from(b));
            }
            _ => {}
        }
        i = rd + rdlen;
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::common::{VERDICT_BLOCK, VERDICT_DIRECT};

    fn msg(answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0];
        m.extend_from_slice(&[3, b'w', b'w', b'w', 1, b'a', 0, 0, 1, 0, 1]);
        for (ty, rd) in answers {
            m.extend_from_slice(&[0xC0, 0x0C]);
            m.extend_from_slice(&ty.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            m.extend_from_slice(rd);
        }
        m
    }

    #[test]
    fn parses_a_aaaa_and_skips_cname() {
        let cname = vec![3, b'c', b'd', b'n', 0xC0, 0x10];
        let v6: Vec<u8> = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec();
        let m = msg(&[(5, cname), (1, vec![1, 2, 3, 4]), (28, v6), (1, vec![1, 2, 3, 4])]);
        let ips = answer_ips(&m);
        assert_eq!(ips, vec!["1.2.3.4".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
    }

    #[test]
    fn nxdomain_and_truncated_yield_nothing() {
        let mut m = msg(&[(1, vec![1, 2, 3, 4])]);
        m[3] = 0x83;
        assert!(answer_ips(&m).is_empty());
        let m = msg(&[(1, vec![1, 2, 3, 4])]);
        assert!(answer_ips(&m[..m.len() - 2]).is_empty());
    }

    #[test]
    fn combine_agrees_or_falls_back_to_userspace() {
        assert_eq!(combine([VERDICT_DIRECT, VERDICT_DIRECT], 0), VERDICT_DIRECT);
        assert_eq!(combine([VERDICT_DIRECT, VERDICT_USERSPACE], 0), VERDICT_USERSPACE);
        assert_eq!(combine([VERDICT_BLOCK], 1 << VERDICT_DIRECT), VERDICT_USERSPACE);
        assert_eq!(combine([], 0), VERDICT_USERSPACE);
    }
}
