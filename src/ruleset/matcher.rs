//! Match engine for rulesets (binary `.ars` or plaintext-compiled).

use super::compiler::domain_to_fst_key;
use super::loader::{ByteSource, LoadedRuleSet};
use aho_corasick::AhoCorasick;
use anyhow::{anyhow, Result};
use fst::Set;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

// ── Port BitSet ──────────────────────────────────────────────────────────────

/// 65536-bit BitSet stored as a 1024×u64 array. Fixed 8 KB memory, O(1) query.
struct PortBitSet(Box<[u64; 1024]>);

impl PortBitSet {
    fn new() -> Self {
        Self(Box::new([0u64; 1024]))
    }

    fn set_range(&mut self, start: u16, end: u16) {
        for p in start..=end {
            let idx = (p >> 6) as usize;
            self.0[idx] |= 1u64 << (p & 63);
        }
    }

    #[inline(always)]
    fn contains(&self, port: u16) -> bool {
        let idx = (port >> 6) as usize;
        (self.0[idx] & (1u64 << (port & 63))) != 0
    }
}

// ── IP ranges (sorted intervals + binary search) ─────────────────────────────

struct IpRanges<T: Copy + Ord> {
    ranges: Vec<(T, T)>,
}

impl<T: Copy + Ord> IpRanges<T> {
    fn build(cidrs: impl IntoIterator<Item = (T, T)>) -> Self {
        let mut ranges: Vec<(T, T)> = cidrs.into_iter().collect();
        ranges.sort_unstable_by_key(|&(lo, _)| lo);
        let ranges = merge_ranges(ranges);
        Self { ranges }
    }

    #[inline]
    fn contains(&self, addr: T) -> bool {
        if self.ranges.is_empty() {
            return false;
        }
        match self.ranges.partition_point(|&(lo, _)| lo <= addr) {
            0 => false,
            i => {
                let (_, hi) = self.ranges[i - 1];
                addr <= hi
            }
        }
    }
}

fn merge_ranges<T: Copy + Ord>(ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    out.push(ranges[0]);
    for (lo, hi) in ranges.into_iter().skip(1) {
        let last = out.last_mut().unwrap();
        if lo <= last.1 {
            if hi > last.1 {
                last.1 = hi;
            }
        } else {
            out.push((lo, hi));
        }
    }
    out
}

fn ipv4_cidr_to_range(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let base = u32::from(addr);
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = !0u32 << (32 - prefix);
    let lo = base & mask;
    let hi = lo | !mask;
    (lo, hi)
}

fn ipv6_cidr_to_range(addr: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let base = u128::from(addr);
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let mask = !0u128 << (128 - prefix);
    let lo = base & mask;
    let hi = lo | !mask;
    (lo, hi)
}

// ── Zero-allocation FST queries ──────────────────────────────────────────────

/// Exact match with a stack-built FST key (no heap allocation).
///
/// Domain "www.google.com" → key "com.google.www". Falls back to the
/// heap path (`domain_to_fst_key`) when the stack buffer overflows so
/// oversized input is never silently truncated (no false negatives).
fn fst_contains_exact(set: &Set<ByteSource>, domain: &str) -> bool {
    let bytes = domain.as_bytes();
    let n = bytes.len();
    if n == 0 {
        return set.contains(b"");
    }

    let mut buf = [0u8; 256];
    let mut out_len = 0usize;
    // scan right-to-left; on each '.' copy the current label to buf
    let mut label_end = n;
    let mut i = n;
    while i > 0 {
        i -= 1;
        if bytes[i] == b'.' {
            let label = &bytes[i + 1..label_end];
            if out_len + label.len() + 1 > buf.len() {
                // overflow → heap fallback, correctness first
                let key = domain_to_fst_key(domain);
                return set.contains(key.as_bytes());
            }
            buf[out_len..out_len + label.len()].copy_from_slice(label);
            out_len += label.len();
            buf[out_len] = b'.';
            out_len += 1;
            label_end = i;
        }
    }
    // leftmost label
    let label = &bytes[0..label_end];
    if out_len + label.len() > buf.len() {
        let key = domain_to_fst_key(domain);
        return set.contains(key.as_bytes());
    }
    buf[out_len..out_len + label.len()].copy_from_slice(label);
    out_len += label.len();
    set.contains(&buf[..out_len])
}

/// Suffix match with a stack-built FST key (no heap allocation).
///
/// "sub.google.com" produces the query sequence
///   "com." → "com.google." → "com.google.sub."
/// The previous label's trailing '.' becomes the next separator, so no extra
/// separator logic is needed. Falls back to a heap allocation when the key
/// exceeds the stack buffer — no silent truncation, no false negatives.
fn fst_contains_suffix(set: &Set<ByteSource>, domain: &str) -> bool {
    let bytes = domain.as_bytes();
    let n = bytes.len();
    if n == 0 {
        return set.contains(b".");
    }

    // collect label boundaries: label_ends[0] = n, then each '.' position
    // (max 127 labels per RFC)
    let mut label_ends = [0usize; 128];
    let mut nlabels = 0usize;
    label_ends[nlabels] = n;
    nlabels += 1;
    let mut i = n;
    while i > 0 && nlabels < 128 {
        i -= 1;
        if bytes[i] == b'.' {
            label_ends[nlabels] = i;
            nlabels += 1;
        }
    }

    // stack buffer: domain ≤ 253 bytes + one trailing '.' per label
    const STACK_BUF_LEN: usize = 260;
    let total_key_len = n + nlabels;
    if total_key_len <= STACK_BUF_LEN {
        let mut buf = [0u8; STACK_BUF_LEN];
        let mut buf_len = 0usize;

        for k in 0..nlabels {
            let label_start = if k + 1 < nlabels {
                label_ends[k + 1] + 1 // skip '.'
            } else {
                0 // leftmost label starts at 0
            };
            let label_end = label_ends[k];
            let label = &bytes[label_start..label_end];

            buf[buf_len..buf_len + label.len()].copy_from_slice(label);
            buf_len += label.len();
            buf[buf_len] = b'.';
            buf_len += 1;

            if set.contains(&buf[..buf_len]) {
                return true;
            }
        }
        false
    } else {
        // heap fallback path for oversized input: correctness first
        let mut buf: Vec<u8> = Vec::with_capacity(total_key_len);
        for k in 0..nlabels {
            let label_start = if k + 1 < nlabels {
                label_ends[k + 1] + 1
            } else {
                0
            };
            let label_end = label_ends[k];
            buf.extend_from_slice(&bytes[label_start..label_end]);
            buf.push(b'.');
            if set.contains(&buf) {
                return true;
            }
        }
        false
    }
}

// ── Match engine ─────────────────────────────────────────────────────────────

pub struct RuleSet {
    #[allow(dead_code)]
    pub name: String,
    /// Approximate number of rules loaded (domains + suffixes + keywords + regexes + CIDRs + ports).
    pub rule_count: usize,
    domain_exact: Option<Set<ByteSource>>,
    domain_suffix: Option<Set<ByteSource>>,
    /// Raw keyword strings. Kept only when the AC automaton is not built
    /// (≤ 1 keyword, where linear scan is faster than building AC).
    keywords: Vec<String>,
    /// Aho-Corasick automaton, built when there are ≥ 2 keywords:
    /// one scan over the domain matches all keywords.
    keyword_automaton: Option<AhoCorasick>,
    regexes: Option<regex::RegexSet>,
    /// Exclude (@@) exact / suffix FSTs.
    exclude_domain_exact: Option<Set<ByteSource>>,
    exclude_domain_suffix: Option<Set<ByteSource>>,
    /// Exclude (@@) domain regexes.
    exclude_regexes: Option<regex::RegexSet>,
    /// Precomputed: any domain matcher present (exact/suffix/keyword/regex)?
    has_domain_matchers: bool,
    ipv4: IpRanges<u32>,
    ipv6: IpRanges<u128>,
    port_bitset: Option<Box<PortBitSet>>,
}

fn build_set(bytes: ByteSource, what: &str) -> Result<Set<ByteSource>> {
    Set::new(bytes).map_err(|e| anyhow!("{what} fst: {e}"))
}

fn build_regex_set(patterns: &[String], name: &str) -> Result<Option<regex::RegexSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    // fail-fast: an invalid pattern aborts loading instead of silently
    // disabling every regex rule in the ruleset
    regex::RegexSet::new(patterns)
        .map(Some)
        .map_err(|e| anyhow!("ruleset {name}: regex set error: {e}"))
}

impl RuleSet {
    pub fn from_bytes(name: &str, data: &[u8]) -> Result<Self> {
        let loaded = LoadedRuleSet::from_bytes(data)?;
        Self::from_loaded(name, loaded)
    }

    /// Zero-copy load from an mmap'd local `.ars` file.
    pub fn from_mmap_file(name: &str, path: &std::path::Path) -> Result<Self> {
        let file = std::fs::File::open(path)
            .map_err(|e| anyhow!("open {} for mmap: {e}", path.display()))?;
        let mmap = unsafe { memmap2::Mmap::map(&file) }
            .map_err(|e| anyhow!("mmap {}: {e}", path.display()))?;
        let loaded = LoadedRuleSet::from_mmap(Arc::new(mmap))?;
        Self::from_loaded(name, loaded)
    }

    pub fn from_loaded(name: &str, loaded: LoadedRuleSet) -> Result<Self> {
        let v4_n = loaded.ipv4_cidrs.len();
        let v6_n = loaded.ipv6_cidrs.len();
        let port_n = loaded.ports.len();

        let domain_exact = if loaded.domain_fst.is_empty() {
            None
        } else {
            Some(build_set(loaded.domain_fst, "domain")?)
        };
        let domain_suffix = if loaded.domain_suffix_fst.is_empty() {
            None
        } else {
            Some(build_set(loaded.domain_suffix_fst, "suffix")?)
        };
        let exclude_domain_exact = if loaded.exclude_domain_fst.is_empty() {
            None
        } else {
            Some(build_set(loaded.exclude_domain_fst, "exclude domain")?)
        };
        let exclude_domain_suffix = if loaded.exclude_domain_suffix_fst.is_empty() {
            None
        } else {
            Some(build_set(loaded.exclude_domain_suffix_fst, "exclude suffix")?)
        };

        // ── keywords: Aho-Corasick when ≥ 2 ─────────────────────────────
        let keyword_count = loaded.domain_keywords.len();
        let mut keywords: Vec<String> = loaded.domain_keywords;
        let keyword_automaton = if keywords.len() >= 2 {
            match AhoCorasick::new(keywords.iter().map(|s| s.as_str())) {
                Ok(ac) => {
                    // AC holds its own copies of the patterns; free the Vec
                    keywords.clear();
                    keywords.shrink_to_fit();
                    Some(ac)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        let regexes = build_regex_set(&loaded.domain_regexes, name)?;
        let exclude_regexes = build_regex_set(&loaded.exclude_domain_regexes, name)?;

        let ipv4 = IpRanges::build(
            loaded
                .ipv4_cidrs
                .into_iter()
                .map(|(a, p)| ipv4_cidr_to_range(a, p)),
        );
        let ipv6 = IpRanges::build(
            loaded
                .ipv6_cidrs
                .into_iter()
                .map(|(a, p)| ipv6_cidr_to_range(a, p)),
        );

        let port_bitset = if loaded.ports.is_empty() {
            None
        } else {
            let mut bs = Box::new(PortBitSet::new());
            for (start, end) in loaded.ports {
                bs.set_range(start, end);
            }
            Some(bs)
        };

        let rule_count = domain_exact.as_ref().map(|s| s.len()).unwrap_or(0)
            + domain_suffix.as_ref().map(|s| s.len()).unwrap_or(0)
            + keyword_count
            + regexes.as_ref().map(|r| r.len()).unwrap_or(0)
            + v4_n
            + v6_n
            + port_n;

        let has_domain_matchers = domain_exact.is_some()
            || domain_suffix.is_some()
            || keyword_count > 0
            || regexes.is_some();

        Ok(Self {
            name: name.to_string(),
            rule_count,
            domain_exact,
            domain_suffix,
            keywords,
            keyword_automaton,
            regexes,
            exclude_domain_exact,
            exclude_domain_suffix,
            exclude_regexes,
            has_domain_matchers,
            ipv4,
            ipv6,
            port_bitset,
        })
    }

    /// Build a matcher directly from a plaintext-compiled ruleset (no `.ars` round-trip).
    pub fn from_compiled(name: &str, compiled: super::compiler::CompiledRuleSet) -> Result<Self> {
        use super::compiler::{build_domain_fst, build_suffix_fst};

        let rule_count = compiled.total_entries();

        let domain_exact = if compiled.domains.is_empty() {
            None
        } else {
            let bytes = build_domain_fst(&compiled.domains)?;
            Some(build_set(bytes.into(), "domain")?)
        };
        let domain_suffix = if compiled.domain_suffixes.is_empty() {
            None
        } else {
            let bytes = build_suffix_fst(&compiled.domain_suffixes)?;
            Some(build_set(bytes.into(), "suffix")?)
        };
        let exclude_domain_exact = if compiled.exclude_domains.is_empty() {
            None
        } else {
            let bytes = build_domain_fst(&compiled.exclude_domains)?;
            Some(build_set(bytes.into(), "exclude domain")?)
        };
        let exclude_domain_suffix = if compiled.exclude_domain_suffixes.is_empty() {
            None
        } else {
            let bytes = build_suffix_fst(&compiled.exclude_domain_suffixes)?;
            Some(build_set(bytes.into(), "exclude suffix")?)
        };

        let keyword_count = compiled.domain_keywords.len();
        let mut keywords: Vec<String> = compiled.domain_keywords;
        let keyword_automaton = if keywords.len() >= 2 {
            match AhoCorasick::new(keywords.iter().map(|s| s.as_str())) {
                Ok(ac) => {
                    keywords.clear();
                    keywords.shrink_to_fit();
                    Some(ac)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        let regexes = build_regex_set(&compiled.domain_regexes, name)?;
        let exclude_regexes = build_regex_set(&compiled.exclude_domain_regexes, name)?;

        let ipv4 = IpRanges::build(
            compiled
                .ipv4_cidrs
                .into_iter()
                .map(|(a, p)| ipv4_cidr_to_range(a, p)),
        );
        let ipv6 = IpRanges::build(
            compiled
                .ipv6_cidrs
                .into_iter()
                .map(|(a, p)| ipv6_cidr_to_range(a, p)),
        );

        let port_bitset = if compiled.ports.is_empty() {
            None
        } else {
            let mut bs = Box::new(PortBitSet::new());
            for (start, end) in compiled.ports {
                bs.set_range(start, end);
            }
            Some(bs)
        };

        let has_domain_matchers = domain_exact.is_some()
            || domain_suffix.is_some()
            || keyword_count > 0
            || regexes.is_some();

        Ok(Self {
            name: name.to_string(),
            rule_count,
            domain_exact,
            domain_suffix,
            keywords,
            keyword_automaton,
            regexes,
            exclude_domain_exact,
            exclude_domain_suffix,
            exclude_regexes,
            has_domain_matchers,
            ipv4,
            ipv6,
            port_bitset,
        })
    }

    pub fn match_domain(&self, domain: &str) -> bool {
        // fast path: no domain matchers at all (pure IP/port ruleset)
        if !self.has_domain_matchers {
            return false;
        }

        let domain = domain.trim_end_matches('.');
        // avoid allocation when already lowercase
        let lower_buf;
        let d: &str = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            lower_buf = domain.to_ascii_lowercase();
            &lower_buf
        } else {
            domain
        };
        if d.is_empty() {
            return false;
        }

        // 0. @@ exception wins: any hit disables the whole ruleset for this domain
        if self.domain_is_excluded(d) {
            return false;
        }

        // 1. exact
        if let Some(set) = &self.domain_exact {
            if fst_contains_exact(set, d) {
                return true;
            }
        }

        // 2. suffix
        if let Some(set) = &self.domain_suffix {
            if fst_contains_suffix(set, d) {
                return true;
            }
        }

        // 3. keywords (AC automaton when ≥ 2, linear scan otherwise)
        if let Some(ac) = &self.keyword_automaton {
            if ac.is_match(d) {
                return true;
            }
        } else {
            for k in &self.keywords {
                if d.contains(k.as_str()) {
                    return true;
                }
            }
        }

        // 4. regex
        if let Some(re) = &self.regexes {
            if re.is_match(d) {
                return true;
            }
        }

        false
    }

    /// Check whether a domain hits any @@ exception; a hit means the ruleset
    /// must not apply to this domain.
    fn domain_is_excluded(&self, domain: &str) -> bool {
        if let Some(set) = &self.exclude_domain_exact {
            if fst_contains_exact(set, domain) {
                return true;
            }
        }
        if let Some(set) = &self.exclude_domain_suffix {
            if fst_contains_suffix(set, domain) {
                return true;
            }
        }
        if let Some(re) = &self.exclude_regexes {
            if re.is_match(domain) {
                return true;
            }
        }
        false
    }

    pub fn match_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.ipv4.contains(u32::from(v4)),
            IpAddr::V6(v6) => {
                // IPv4-mapped IPv6 (::ffff:x.x.x.x) prefers the IPv4 tree
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if self.ipv4.contains(u32::from(v4)) {
                        return true;
                    }
                }
                self.ipv6.contains(u128::from(v6))
            }
        }
    }

    /// O(1) port lookup via the 8 KB BitSet.
    // Reserved for router integration (ruleset-level port matching is not
    // consumed by the route engine yet); remove the allow once wired up.
    #[allow(dead_code)]
    pub fn match_port(&self, port: u16) -> bool {
        match &self.port_bitset {
            Some(bs) => bs.contains(port),
            None => false,
        }
    }

    /// Merged inclusive IPv4 ranges (for compiling into the eBPF LPM tables).
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn ipv4_ranges(&self) -> &[(u32, u32)] {
        &self.ipv4.ranges
    }

    /// Merged inclusive IPv6 ranges.
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn ipv6_ranges(&self) -> &[(u128, u128)] {
        &self.ipv6.ranges
    }

    /// Any domain matcher present (exact / suffix / keyword / regex)?
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn has_domain_rules(&self) -> bool {
        self.has_domain_matchers
    }

    /// Drop all IPv6 CIDR ranges (used when top-level `ipv6: false`).
    pub fn drop_ipv6(&mut self) {
        self.ipv6 = IpRanges { ranges: Vec::new() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::compiler::{
        build_suffix_fst, compile_mihomo_ruleset, write_ars, CompiledRuleSet, ProviderBehavior,
    };

    fn rs_from_ars(compiled: &CompiledRuleSet) -> RuleSet {
        let mut buf = Vec::new();
        write_ars(compiled, &mut buf).unwrap();
        RuleSet::from_bytes("test", &buf).unwrap()
    }

    fn rs(src: &str, behavior: ProviderBehavior) -> RuleSet {
        let compiled = compile_mihomo_ruleset(src, Some(behavior)).unwrap();
        rs_from_ars(&compiled)
    }

    #[test]
    fn exact_vs_suffix() {
        let r = rs(
            "DOMAIN,exact.test\nDOMAIN-SUFFIX,google.com",
            ProviderBehavior::Classical,
        );
        assert!(r.match_domain("exact.test"));
        assert!(!r.match_domain("sub.exact.test"));
        assert!(r.match_domain("google.com"));
        assert!(r.match_domain("www.google.com"));
        assert!(!r.match_domain("notgoogle.com"));
    }

    #[test]
    fn keyword_matching() {
        let r = rs(
            "DOMAIN-KEYWORD,ads\nDOMAIN-KEYWORD,tracker",
            ProviderBehavior::Classical,
        );
        assert!(r.match_domain("ads.example.com"));
        assert!(r.match_domain("badads.net"));
        assert!(r.match_domain("my.tracker.io"));
        assert!(!r.match_domain("example.com"));
    }

    #[test]
    fn port_bitset() {
        let r = rs(
            "DST-PORT,443\nPORT,8000-9000\nPORT,0\nPORT,65535",
            ProviderBehavior::Classical,
        );
        assert!(r.match_port(443));
        assert!(r.match_port(8000));
        assert!(r.match_port(9000));
        assert!(r.match_port(8500));
        assert!(r.match_port(0));
        assert!(r.match_port(65535));
        assert!(!r.match_port(7999));
        assert!(!r.match_port(9001));
        assert!(!r.match_port(80));
    }

    #[test]
    fn ip_ranges_and_v4_mapped_v6() {
        let r = rs("IP-CIDR,10.0.0.0/8\nIP-CIDR6,2001:db8::/32", ProviderBehavior::Classical);
        assert!(r.match_ip("10.5.5.5".parse().unwrap()));
        assert!(!r.match_ip("11.0.0.1".parse().unwrap()));
        assert!(r.match_ip("2001:db8::1".parse().unwrap()));
        // IPv4-mapped IPv6 hits the v4 tree
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert!(r.match_ip(mapped));
        let mapped_out: IpAddr = "::ffff:11.1.2.3".parse().unwrap();
        assert!(!r.match_ip(mapped_out));
    }

    /// @@ exception wins over any other rule: rule hits but exclude also hits
    /// → the ruleset must not match.
    #[test]
    fn exclude_wins() {
        let compiled = CompiledRuleSet {
            domain_suffixes: vec!["block.com".into()],
            exclude_domain_suffixes: vec!["allow.block.com".into()],
            exclude_domains: vec!["exact.block.com".into()],
            exclude_domain_regexes: vec!["^skip-.*\\.block\\.com$".into()],
            ..Default::default()
        };
        let r = rs_from_ars(&compiled);

        assert!(r.match_domain("other.block.com"));
        assert!(!r.match_domain("allow.block.com"));
        assert!(!r.match_domain("sub.allow.block.com"));
        assert!(!r.match_domain("exact.block.com"));
        assert!(!r.match_domain("skip-me.block.com"));
    }

    #[test]
    fn invalid_regex_fails_fast() {
        let compiled = CompiledRuleSet {
            domain_regexes: vec!["([".into()],
            ..Default::default()
        };
        let mut buf = Vec::new();
        write_ars(&compiled, &mut buf).unwrap();
        // regexes are re-validated at load time: an invalid pattern must
        // abort loading instead of silently disabling the regex matcher
        assert!(RuleSet::from_bytes("test", &buf).is_err());
    }

    /// Regression: an oversized suffix (FST key > 260 B stack buffer) must
    /// match itself and its subdomains via the heap fallback path — no silent
    /// truncation, no false negatives.
    #[test]
    fn suffix_oversized_domain_no_false_negative() {
        let long_label: String = "a".repeat(255);
        let suffix = format!("{long_label}.com"); // 259 bytes (> RFC 253)
        let fst_bytes = build_suffix_fst(std::slice::from_ref(&suffix)).unwrap();
        assert!(
            fst_bytes.len() > 260,
            "test premise: FST key should exceed the 260-byte stack buffer"
        );

        let loaded = LoadedRuleSet {
            domain_suffix_fst: ByteSource::Owned(fst_bytes.into()),
            ..Default::default()
        };
        let r = RuleSet::from_loaded("oversize-test", loaded).unwrap();

        assert!(r.match_domain(&suffix), "oversized suffix must match itself (heap path)");
        let sub = format!("sub.{suffix}");
        assert!(r.match_domain(&sub), "oversized suffix must match its subdomain (heap path)");
        let other = format!("a{suffix}");
        assert!(!r.match_domain(&other), "different suffix must not match");
    }
}
