//! Userspace handles of the kernel maps and the writers for the static
//! (address-only) surfaces. Ported from silk `rules.rs::StaticMaps`, minus
//! everything node-related: the kernel only knows DIRECT / BLOCK / USERSPACE.

use super::compile::{Compiled, K4, K6, CIDR_CAPACITY, SRC_CAPACITY};
use anyhow::{Context, Result};
use crate::ebpf::common::{
    DomainRouteEntry, FlowKey, RouteEntry, StatsCounters, TrackEntry, IPPROTO_TCP, IPPROTO_UDP,
    VERDICT_USERSPACE,
};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{HashMap, MapData, PerCpuArray};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

pub struct StaticMaps {
    /// Per-IP verdicts published from DNS answers (see `dns_publish`).
    pub domain_route: HashMap<MapData, [u8; 16], DomainRouteEntry>,
    /// cgroup v2 id -> CGROUP_MODE_*.
    pub cgroup_rules: HashMap<MapData, u64, u8>,
    pub lan_bypass_v4: LpmTrie<MapData, [u8; 4], u8>,
    pub lan_bypass_v6: LpmTrie<MapData, [u8; 16], u8>,
    pub lan_bypass_mac: HashMap<MapData, [u8; 6], u8>,
    /// socket owner uid -> UID_MODE_* (written once at startup).
    pub uid_rules: HashMap<MapData, u32, u8>,
    pub uids_installed: usize,
    /// What is in CGROUP_RULES right now.
    pub cgroups_installed: std::collections::HashMap<u64, u8>,
    /// Capture-time flow records (reply framing); swept by the janitor.
    pub flow_track: HashMap<MapData, FlowKey, TrackEntry>,
    pub cidr_v4: LpmTrie<MapData, [u8; 4], RouteEntry>,
    pub cidr_v6: LpmTrie<MapData, [u8; 16], RouteEntry>,
    pub src_v4: LpmTrie<MapData, [u8; 4], RouteEntry>,
    pub src_v6: LpmTrie<MapData, [u8; 16], RouteEntry>,
    /// Bumped after every rule commit: invalidates FLOW_DECISION.
    pub route_generation: HashMap<MapData, u32, u32>,
    /// Per-CPU datapath counters, aggregated by the janitor.
    pub datapath_stats: PerCpuArray<MapData, StatsCounters>,
    /// What is in the CIDR / SRC tables right now (diff base for commits).
    pub installed: Installed,
}

#[derive(Default)]
pub struct Installed {
    v4: BTreeMap<K4, RouteEntry>,
    v6: BTreeMap<K6, RouteEntry>,
    src_v4: BTreeSet<K4>,
    src_v6: BTreeSet<K6>,
}

#[derive(Debug, Default)]
pub struct CommitStats {
    pub written: usize,
    pub removed: usize,
    pub v4: usize,
    pub v6: usize,
    pub src: usize,
    pub generation: u32,
}

impl StaticMaps {
    /// Bring the kernel CIDR / SRC tables to `new` by difference, then bump
    /// the generation so cached per-flow verdicts are re-evaluated.
    ///
    /// Order matters for the transition: pinned entries first (infrastructure
    /// never loses), then other new / changed entries, then removals. Each
    /// intermediate state is a mix of the old and new rule sets — never an
    /// entry that hides a live shorter prefix (the problem with silk's
    /// two-generation scheme on LPM, see `RouteEntry`). `installed` follows
    /// every successful syscall, so a failure halfway leaves an exact diff base.
    pub fn commit(&mut self, new: &Compiled) -> Result<CommitStats> {
        if new.v4.len() > CIDR_CAPACITY || new.v6.len() > CIDR_CAPACITY {
            anyhow::bail!(
                "compiled rules exceed the kernel CIDR table ({} v4 / {} v6 entries, capacity {CIDR_CAPACITY})",
                new.v4.len(),
                new.v6.len()
            );
        }
        if new.src_v4.len() > SRC_CAPACITY || new.src_v6.len() > SRC_CAPACITY {
            anyhow::bail!("too many SRC-IP-CIDR networks (capacity {SRC_CAPACITY})");
        }
        let mut st = CommitStats::default();

        for pinned_pass in [true, false] {
            for (k, e) in &new.v4 {
                let pinned = e.flags & crate::ebpf::common::ROUTE_FLAG_PINNED != 0;
                if pinned == pinned_pass && self.installed.v4.get(k) != Some(e) {
                    self.cidr_v4.insert(&Key::new(k.0, k.1), *e, 0).context("CIDR_V4 insert")?;
                    self.installed.v4.insert(*k, *e);
                    st.written += 1;
                }
            }
            for (k, e) in &new.v6 {
                let pinned = e.flags & crate::ebpf::common::ROUTE_FLAG_PINNED != 0;
                if pinned == pinned_pass && self.installed.v6.get(k) != Some(e) {
                    self.cidr_v6.insert(&Key::new(k.0, k.1), *e, 0).context("CIDR_V6 insert")?;
                    self.installed.v6.insert(*k, *e);
                    st.written += 1;
                }
            }
        }
        let src_e = RouteEntry::new(VERDICT_USERSPACE, 0);
        for k in &new.src_v4 {
            if !self.installed.src_v4.contains(k) {
                self.src_v4.insert(&Key::new(k.0, k.1), src_e, 0).context("SRC_CIDR_V4 insert")?;
                self.installed.src_v4.insert(*k);
                st.written += 1;
            }
        }
        for k in &new.src_v6 {
            if !self.installed.src_v6.contains(k) {
                self.src_v6.insert(&Key::new(k.0, k.1), src_e, 0).context("SRC_CIDR_V6 insert")?;
                self.installed.src_v6.insert(*k);
                st.written += 1;
            }
        }

        let stale4: Vec<K4> = self.installed.v4.keys().filter(|k| !new.v4.contains_key(k)).copied().collect();
        for k in stale4 {
            self.cidr_v4.remove(&Key::new(k.0, k.1)).context("CIDR_V4 remove")?;
            self.installed.v4.remove(&k);
            st.removed += 1;
        }
        let stale6: Vec<K6> = self.installed.v6.keys().filter(|k| !new.v6.contains_key(k)).copied().collect();
        for k in stale6 {
            self.cidr_v6.remove(&Key::new(k.0, k.1)).context("CIDR_V6 remove")?;
            self.installed.v6.remove(&k);
            st.removed += 1;
        }
        let stale_s4: Vec<K4> = self.installed.src_v4.difference(&new.src_v4).copied().collect();
        for k in stale_s4 {
            self.src_v4.remove(&Key::new(k.0, k.1)).context("SRC_CIDR_V4 remove")?;
            self.installed.src_v4.remove(&k);
            st.removed += 1;
        }
        let stale_s6: Vec<K6> = self.installed.src_v6.difference(&new.src_v6).copied().collect();
        for k in stale_s6 {
            self.src_v6.remove(&Key::new(k.0, k.1)).context("SRC_CIDR_V6 remove")?;
            self.installed.src_v6.remove(&k);
            st.removed += 1;
        }

        st.generation = self.bump_generation()?;
        st.v4 = self.installed.v4.len();
        st.v6 = self.installed.v6.len();
        st.src = self.installed.src_v4.len() + self.installed.src_v6.len();
        Ok(st)
    }

    /// Write the static uid table (uids do not change at runtime).
    pub fn set_uids(&mut self, want: &std::collections::HashMap<u32, u8>) -> Result<()> {
        for (uid, mode) in want {
            self.uid_rules.insert(*uid, *mode, 0).with_context(|| format!("write uid rule {uid}"))?;
        }
        self.uids_installed = want.len();
        Ok(())
    }

    /// Bring CGROUP_RULES to `want`. Returns (written, removed).
    pub fn sync_cgroups(&mut self, want: &std::collections::HashMap<u64, u8>) -> (usize, usize) {
        let (mut w, mut r) = (0, 0);
        for (id, mode) in want {
            if self.cgroups_installed.get(id) != Some(mode) && self.cgroup_rules.insert(*id, *mode, 0).is_ok() {
                self.cgroups_installed.insert(*id, *mode);
                w += 1;
            }
        }
        let stale: Vec<u64> = self.cgroups_installed.keys().filter(|k| !want.contains_key(k)).copied().collect();
        for id in stale {
            let _ = self.cgroup_rules.remove(&id);
            self.cgroups_installed.remove(&id);
            r += 1;
        }
        (w, r)
    }

    /// Static LAN blacklist (written once at startup).
    pub fn set_lan_bypass(&mut self, nets: &[ipnet::IpNet], macs: &[[u8; 6]]) -> Result<()> {
        for n in nets {
            match n.trunc() {
                ipnet::IpNet::V4(n) => self
                    .lan_bypass_v4
                    .insert(&Key::new(n.prefix_len() as u32, n.network().octets()), 1, 0)
                    .context("LAN_BYPASS_V4")?,
                ipnet::IpNet::V6(n) => self
                    .lan_bypass_v6
                    .insert(&Key::new(n.prefix_len() as u32, n.network().octets()), 1, 0)
                    .context("LAN_BYPASS_V6")?,
            }
        }
        for m in macs {
            self.lan_bypass_mac.insert(*m, 1, 0).context("LAN_BYPASS_MAC")?;
        }
        Ok(())
    }

    /// `forced` index recorded by the kernel for `client -> orig` (0 = none).
    pub fn forced_of(&self, client: SocketAddr, orig: SocketAddr, udp: bool) -> u8 {
        self.flow_track
            .get(&flow_key(client, orig, udp), 0)
            .map(|e| e.forced)
            .unwrap_or(0)
    }

    /// Kernel verdict recorded for `client -> orig` when it was captured
    /// (0 = no record). `VERDICT_OUT_BASE + i` names the IP rule's outbound.
    pub fn verdict_of(&self, client: SocketAddr, orig: SocketAddr, udp: bool) -> u8 {
        self.flow_track
            .get(&flow_key(client, orig, udp), 0)
            .map(|e| e.verdict)
            .unwrap_or(0)
    }

    /// Sizes of the kernel tables (for the API).
    pub fn table_sizes(&self) -> serde_json::Value {
        serde_json::json!({
            "cidr_v4": self.installed.v4.len(),
            "cidr_v6": self.installed.v6.len(),
            "src": self.installed.src_v4.len() + self.installed.src_v6.len(),
            "cgroups": self.cgroups_installed.len(),
            "uids": self.uids_installed,
        })
    }

    /// Publish one DNS-derived verdict for `ip`.
    pub fn set_domain_route(&mut self, ip: IpAddr, verdict: u8) -> Result<()> {
        let e = DomainRouteEntry { verdict, _pad: [0; 7] };
        self.domain_route
            .insert(v6_mapped(ip), e, 0)
            .context("DOMAIN_ROUTE insert")?;
        Ok(())
    }

    /// Remove a DNS-derived verdict (missing entries are fine: kernel LRU).
    pub fn del_domain_route(&mut self, ip: IpAddr) {
        let _ = self.domain_route.remove(&v6_mapped(ip));
    }

    /// Current rule generation (0 before the first commit).
    fn generation(&self) -> u32 {
        self.route_generation.get(&0u32, 0).unwrap_or(0)
    }

    /// Increment the generation: every FLOW_DECISION entry becomes stale.
    /// Never wraps back to 0.
    pub fn bump_generation(&mut self) -> Result<u32> {
        let next = self.generation().wrapping_add(1).max(1);
        self.route_generation
            .insert(0u32, next, 0)
            .context("ROUTE_GENERATION")?;
        Ok(next)
    }
}

/// 16-byte address form used by the maps (IPv4 is v4-mapped).
pub fn v6_mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => FlowKey::to_v6_mapped(v4.octets()),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// FLOW_TRACK / FLOW_DECISION key for `client -> orig`. Must match the
/// kernel's `Pkt::flow_key()` byte for byte: ports are stored as their
/// numeric value (`SocketAddr::port()`), not `.to_be()` (silk's round-2 bug).
pub fn flow_key(client: SocketAddr, orig: SocketAddr, udp: bool) -> FlowKey {
    FlowKey {
        src_ip: v6_mapped(client.ip()),
        dst_ip: v6_mapped(orig.ip()),
        sport: client.port(),
        dport: orig.port(),
        proto: if udp { IPPROTO_UDP } else { IPPROTO_TCP },
        _pad: [0; 7],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_key_ports_are_numeric() {
        let k = flow_key(
            "192.0.2.1:40000".parse().unwrap(),
            "198.51.100.7:53".parse().unwrap(),
            true,
        );
        assert_eq!(k.sport, 40000);
        assert_eq!(k.dport, 53);
        assert_eq!(k.proto, IPPROTO_UDP);
        assert_eq!(&k.src_ip[10..16], &[0xff, 0xff, 192, 0, 2, 1]);
    }

    #[test]
    fn v6_flow_key_keeps_address() {
        let k = flow_key("[2001:db8::1]:1".parse().unwrap(), "[2001:db8::2]:443".parse().unwrap(), false);
        assert_eq!(k.dst_ip, "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(k.proto, IPPROTO_TCP);
    }
}
