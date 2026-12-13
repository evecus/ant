//! `route:` → kernel tables (P2, fast mode).
//!
//! ant matches rules in order, first hit wins; the kernel does a single
//! longest-prefix lookup. The two agree when every prefix is inserted in rule
//! order and **a prefix already covered by an earlier one is skipped**: an
//! earlier, shorter prefix wins over a later, longer one only if the longer
//! one never enters the trie; an earlier, longer prefix wins over a later,
//! shorter one by LPM itself.
//!
//! What lands in the kernel:
//!
//! | source | table | verdict |
//! |---|---|---|
//! | fake-ip ranges | CIDR (pinned) | USERSPACE |
//! | local addresses, reserved ranges, `bypass-private-ip` | CIDR (pinned) | DIRECT |
//! | `ipv6: false` | `::/0` (pinned) | DIRECT |
//! | `IP-CIDR`, IP part of `RULE-SET` | CIDR | outbound |
//! | `SRC-IP-CIDR` | SRC_CIDR | USERSPACE |
//! | `MATCH` | `0.0.0.0/0`, `::/0` | outbound (see [`default_verdict`]) |
//! | `DOMAIN*`, domain part of `RULE-SET` | DOMAIN_ROUTE (`dns_publish`) | per answered IP |
//!
//! outbound → verdict: `direct` → DIRECT, `block` → BLOCK, a node or group →
//! `VERDICT_OUT_BASE + i` (enters userspace; `i` indexes the table of outbound
//! names, see [`rule_verdict`]). The relay uses it as the route when the flow
//! has no domain; with a domain the Router still decides in rule order.
//! Which node a group uses is still resolved at dial time in userspace.
//!
//! Pinned seeds go through the same coverage set first, in priority order,
//! so a user rule can never shadow them: fake-ip beats `bypass-private-ip`
//! (which contains 198.18.0.0/15), exactly like `Router::match_route_ex`.

use crate::app::router::{Outbound, RouteIpView};
use crate::ebpf::common::{
    RouteEntry, VERDICT_BLOCK, VERDICT_DIRECT, VERDICT_OUT_BASE, VERDICT_OUT_MAX, VERDICT_USERSPACE,
};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Kernel table capacities (must match ant-ebpf/src/maps.rs).
pub const CIDR_CAPACITY: usize = 65536;
pub const SRC_CAPACITY: usize = 16384;

/// Reserved destinations never captured (same list as ip-auto-route / nexa).
/// 其中 `PROTECTED_*` 永远不可被用户规则覆盖（回环 / 链路本地 / 组播 / 保留，
/// 抓进来只会形成环路或没有意义）；其余是 `OVERRIDABLE_*`：私有 / CGNAT / ULA
/// 等内网段，默认直连，始终允许用户的 IP 规则
/// （落在这些网段内部的更具体前缀）优先，让内网访问到达用户态。
pub const PROTECTED_V4: &[&str] =
    &["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"];
pub const OVERRIDABLE_V4: &[&str] = &["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"];
pub const PROTECTED_V6: &[&str] = &["::/128", "::1/128", "::ffff:0:0/96", "fe80::/10", "ff00::/8"];
pub const OVERRIDABLE_V6: &[&str] = &[
    "100::/64",
    "64:ff9b::/96",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
];

/// Inputs that do not come from the Router.
pub struct Seeds {
    pub fakeip: Vec<IpNet>,
    pub local: Vec<IpNet>,
    pub ipv6: bool,
}

/// LPM key: (prefix length, network bytes).
pub type K4 = (u32, [u8; 4]);
pub type K6 = (u32, [u8; 16]);

#[derive(Default, Debug)]
pub struct Compiled {
    pub v4: BTreeMap<K4, RouteEntry>,
    pub v6: BTreeMap<K6, RouteEntry>,
    pub src_v4: BTreeSet<K4>,
    pub src_v6: BTreeSet<K6>,
    /// Kernel verdict of `MATCH` actually written into the /0 entries.
    pub default: u8,
    /// Prefixes dropped because an earlier entry already covers them.
    pub shadowed: usize,
    /// `MATCH` maps to a different verdict than `default` because a domain
    /// rule would disagree (see [`default_verdict`]).
    pub default_demoted: bool,
}

pub fn outbound_verdict(o: &Outbound) -> u8 {
    match o {
        Outbound::Direct => VERDICT_DIRECT,
        Outbound::Block => VERDICT_BLOCK,
        Outbound::Node(_) => VERDICT_USERSPACE,
    }
}

/// Verdict written for an IP rule (or `MATCH`) that points at `o`.
///
/// Direct / block are kernel verdicts; a node or group becomes
/// `VERDICT_OUT_BASE + i`, `i` being its slot in `outs` (the append-only table
/// of outbound names the relay resolves; a name keeps its slot across
/// recompiles). A full table degrades to plain `VERDICT_USERSPACE`: the Router
/// then decides, as it always did.
pub fn rule_verdict(o: &Outbound, outs: &mut Vec<String>) -> u8 {
    match o {
        Outbound::Node(name) => {
            let i = match outs.iter().position(|n| n == name) {
                Some(i) => i,
                None if outs.len() < VERDICT_OUT_MAX => {
                    outs.push(name.clone());
                    outs.len() - 1
                }
                None => return VERDICT_USERSPACE,
            };
            VERDICT_OUT_BASE + i as u8
        }
        other => outbound_verdict(other),
    }
}

/// The verdict the kernel may apply to addresses no IP rule matched.
///
/// Domain rules reach the kernel only through DNS answers ant has seen
/// (DOMAIN_ROUTE). Landing `MATCH` in the kernel is safe when every rule
/// that can match by domain gives the same kernel verdict as `MATCH`, or
/// when `dns_publishes` says clients' DNS goes through ant (hijacked, and
/// the start-up warm-up is over); otherwise unmatched traffic must enter
/// userspace so the Router (sniffing, fake-ip) can apply those domain rules.
/// `MATCH` to a node is USERSPACE anyway.
pub fn default_verdict(view: &RouteIpView, dns_publishes: bool) -> (u8, bool) {
    let v = outbound_verdict(&view.final_outbound);
    if v == VERDICT_USERSPACE || dns_publishes {
        return (v, false);
    }
    let conflict = view
        .items
        .iter()
        .any(|i| i.domain && outbound_verdict(&i.outbound) != v);
    if conflict {
        (VERDICT_USERSPACE, true)
    } else {
        (v, false)
    }
}

/// Coverage set for one family: (prefix length, network as u128).
struct Cover {
    bits: u32,
    set: HashSet<(u32, u128)>,
}

impl Cover {
    fn new(bits: u32) -> Self {
        Cover { bits, set: HashSet::new() }
    }

    fn mask(&self, net: u128, plen: u32) -> u128 {
        if plen == 0 {
            0
        } else {
            let m = u128::MAX << (128 - plen);
            // v4 values live in the low 32 bits: align the mask there.
            net & (m >> (128 - self.bits))
        }
    }

    /// Already covered by this prefix or any shorter one?
    fn covered(&self, net: u128, plen: u32) -> bool {
        (0..=plen).any(|l| self.set.contains(&(l, self.mask(net, l))))
    }

    /// Insert unless covered; returns whether it was inserted.
    fn add(&mut self, net: u128, plen: u32) -> bool {
        let net = self.mask(net, plen);
        if self.covered(net, plen) {
            return false;
        }
        self.set.insert((plen, net));
        true
    }
}

/// Split an inclusive range into the minimal list of aligned CIDR blocks.
pub fn range_to_cidrs(lo: u128, hi: u128, bits: u32, out: &mut Vec<(u128, u32)>) {
    if lo > hi {
        return;
    }
    let span = |b: u32| if b >= 128 { u128::MAX } else { (1u128 << b) - 1 };
    let mut cur = lo;
    loop {
        let mut b = if cur == 0 { bits } else { cur.trailing_zeros().min(bits) };
        while b > 0 && cur.checked_add(span(b)).is_none_or(|end| end > hi) {
            b -= 1;
        }
        out.push((cur, bits - b));
        let end = cur + span(b);
        if end >= hi {
            break;
        }
        cur = end + 1;
    }
}

fn k4(net: u128, plen: u32) -> K4 {
    (plen, (net as u32).to_be_bytes())
}

fn k6(net: u128, plen: u32) -> K6 {
    (plen, net.to_be_bytes())
}

struct Builder {
    c4: Cover,
    c6: Cover,
    out: Compiled,
}

impl Builder {
    fn put4(&mut self, net: u128, plen: u32, e: RouteEntry) {
        if self.c4.add(net, plen) {
            self.out.v4.insert(k4(self.c4.mask(net, plen), plen), e);
        } else {
            self.out.shadowed += 1;
        }
    }

    fn put6(&mut self, net: u128, plen: u32, e: RouteEntry) {
        if self.c6.add(net, plen) {
            self.out.v6.insert(k6(self.c6.mask(net, plen), plen), e);
        } else {
            self.out.shadowed += 1;
        }
    }

    fn put_net(&mut self, net: &IpNet, e: RouteEntry, ipv6: bool) {
        match net.trunc() {
            IpNet::V4(n) => self.put4(u32::from(n.network()) as u128, n.prefix_len() as u32, e),
            IpNet::V6(n) if ipv6 => self.put6(u128::from(n.network()), n.prefix_len() as u32, e),
            IpNet::V6(_) => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    /// 只写落在 `zone` 内的前缀。
    Zone,
    /// 写其余前缀（`zone` 为空时即全部），并登记 SRC 规则。
    Rest,
}

fn in_zone(zone: &[IpNet], net: u128, plen: u32, v6: bool) -> bool {
    zone.iter().any(|z| match z {
        IpNet::V4(z) if !v6 => {
            plen >= z.prefix_len() as u32 && z.contains(&std::net::Ipv4Addr::from(net as u32))
        }
        IpNet::V6(z) if v6 => {
            plen >= z.prefix_len() as u32 && z.contains(&std::net::Ipv6Addr::from(net))
        }
        _ => false,
    })
}

fn put_items(
    b: &mut Builder,
    view: &RouteIpView,
    zone: &[IpNet],
    phase: Phase,
    ipv6: bool,
    outs: &mut Vec<String>,
) {
    let mut cidrs = Vec::new();
    for item in &view.items {
        let e = RouteEntry::new(rule_verdict(&item.outbound, outs), 0);
        for &(lo, hi) in &item.dst_v4 {
            cidrs.clear();
            range_to_cidrs(lo as u128, hi as u128, 32, &mut cidrs);
            for &(net, plen) in &cidrs {
                if in_zone(zone, net, plen, false) == (phase == Phase::Zone) {
                    b.put4(net, plen, e);
                }
            }
        }
        if ipv6 {
            for &(lo, hi) in &item.dst_v6 {
                cidrs.clear();
                range_to_cidrs(lo, hi, 128, &mut cidrs);
                for &(net, plen) in &cidrs {
                    if in_zone(zone, net, plen, true) == (phase == Phase::Zone) {
                        b.put6(net, plen, e);
                    }
                }
            }
        }
        if phase == Phase::Rest {
            for n in &item.src {
                match n.trunc() {
                    IpNet::V4(n) => {
                        b.out.src_v4.insert((n.prefix_len() as u32, n.network().octets()));
                    }
                    IpNet::V6(n) if ipv6 => {
                        b.out.src_v6.insert((n.prefix_len() as u32, n.network().octets()));
                    }
                    IpNet::V6(_) => {}
                }
            }
        }
    }
}

pub fn compile(view: &RouteIpView, seeds: &Seeds, dns_publishes: bool) -> Compiled {
    compile_with(view, seeds, dns_publishes, &mut Vec::new())
}

/// [`compile`] with the caller's outbound table (`outs`, see [`rule_verdict`]).
pub fn compile_with(
    view: &RouteIpView,
    seeds: &Seeds,
    dns_publishes: bool,
    outs: &mut Vec<String>,
) -> Compiled {
    let mut b = Builder { c4: Cover::new(32), c6: Cover::new(128), out: Compiled::default() };
    let ipv6 = seeds.ipv6;

    // 1. Pinned seeds, highest priority first.
    for n in &seeds.fakeip {
        b.put_net(n, RouteEntry::pinned(VERDICT_USERSPACE), ipv6);
    }
    for n in &seeds.local {
        b.put_net(n, RouteEntry::pinned(VERDICT_DIRECT), ipv6);
    }
    let parse = |l: &[&str]| -> Vec<IpNet> { l.iter().map(|c| c.parse().expect("builtin CIDR")).collect() };
    let mut protected = parse(PROTECTED_V4);
    let mut overridable = parse(OVERRIDABLE_V4);
    if ipv6 {
        protected.extend(parse(PROTECTED_V6));
        overridable.extend(parse(OVERRIDABLE_V6));
    }
    for n in &protected {
        b.put_net(n, RouteEntry::pinned(VERDICT_DIRECT), ipv6);
    }
    // 1b. 用户规则中落在可覆盖内网段内的前缀，先于内网直连写入（LPM 下更具体者胜）。
    let zone: Vec<IpNet> = overridable.clone();
    put_items(&mut b, view, &zone, Phase::Zone, ipv6, outs);
    for n in &overridable {
        b.put_net(n, RouteEntry::pinned(VERDICT_DIRECT), ipv6);
    }
    for n in &view.private_nets {
        b.put_net(n, RouteEntry::pinned(VERDICT_DIRECT), ipv6);
    }
    if !ipv6 {
        // IPv6 not captured at all: pass it through in the kernel.
        b.c6.add(0, 0);
        b.out.v6.insert(k6(0, 0), RouteEntry::pinned(VERDICT_DIRECT));
    }

    // 2. Rules, in order.
    put_items(&mut b, view, &zone, Phase::Rest, ipv6, outs);

    // 3. MATCH as the /0 entries (skipped when a user rule already is /0).
    let (default, demoted) = default_verdict(view, dns_publishes);
    b.out.default = default;
    b.out.default_demoted = demoted;
    // MATCH to a node/group is a node verdict too (the flow enters userspace
    // either way; `default` stays the class used for logs).
    let fin = match &view.final_outbound {
        o @ Outbound::Node(_) => rule_verdict(o, outs),
        _ => default,
    };
    let e = RouteEntry::new(fin, 0);
    b.put4(0, 0, e);
    if ipv6 {
        b.put6(0, 0, e);
    }
    b.out
}

/// This host's own addresses (`ip -o addr show`), as /32 and /128.
pub fn local_addresses() -> Vec<IpNet> {
    let Ok(out) = std::process::Command::new("ip").args(["-o", "addr", "show"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut v = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        while let Some(tok) = it.next() {
            if tok == "inet" || tok == "inet6" {
                if let Some(ip) = it
                    .next()
                    .and_then(|a| a.split('/').next())
                    .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                {
                    v.push(IpNet::from(ip));
                }
                break;
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::common::verdict_is_userspace;
    use crate::app::router::RouteIpItem;

    fn item(out: Outbound, v4: &[&str], domain: bool) -> RouteIpItem {
        RouteIpItem {
            outbound: out,
            dst_v4: v4
                .iter()
                .map(|c| {
                    let n: ipnet::Ipv4Net = c.parse().unwrap();
                    (u32::from(n.network()), u32::from(n.broadcast()))
                })
                .collect(),
            dst_v6: Vec::new(),
            src: Vec::new(),
            domain,
        }
    }

    fn view(items: Vec<RouteIpItem>, fin: Outbound) -> RouteIpView {
        RouteIpView { items, final_outbound: fin, private_nets: Vec::new() }
    }

    fn seeds() -> Seeds {
        Seeds { fakeip: Vec::new(), local: Vec::new(), ipv6: false }
    }

    fn node() -> Outbound {
        Outbound::Node("proxy".into())
    }

    /// Reference first-match semantics vs a simulated LPM over `Compiled`.
    fn lpm(c: &Compiled, ip: std::net::Ipv4Addr) -> u8 {
        let a = u32::from(ip);
        (0..=32u32)
            .rev()
            .find_map(|l| {
                let m = if l == 0 { 0 } else { a & (u32::MAX << (32 - l)) };
                c.v4.get(&(l, m.to_be_bytes())).map(|e| e.verdict)
            })
            .unwrap_or(0)
    }

    #[test]
    fn range_split_is_minimal_and_exact() {
        let mut out = Vec::new();
        // 10.0.0.1 - 10.0.0.6 → .1/32 .2/31 .4/31 .6/32
        range_to_cidrs(0x0a00_0001, 0x0a00_0006, 32, &mut out);
        assert_eq!(out, vec![(0x0a00_0001, 32), (0x0a00_0002, 31), (0x0a00_0004, 31), (0x0a00_0006, 32)]);
        out.clear();
        range_to_cidrs(0, u32::MAX as u128, 32, &mut out);
        assert_eq!(out, vec![(0, 0)]);
        out.clear();
        range_to_cidrs(0, u128::MAX, 128, &mut out);
        assert_eq!(out, vec![(0, 0)]);
    }

    #[test]
    fn earlier_shorter_prefix_shadows_later_longer() {
        let v = view(
            vec![
                item(Outbound::Direct, &["1.0.0.0/8"], false),
                item(Outbound::Block, &["1.2.3.0/24"], false),
                item(node(), &["2.2.2.0/24"], false),
                item(Outbound::Direct, &["2.0.0.0/8"], false),
            ],
            node(),
        );
        let c = compile(&v, &seeds(), false);
        assert_eq!(lpm(&c, "1.2.3.4".parse().unwrap()), VERDICT_DIRECT, "first rule wins");
        assert!(verdict_is_userspace(lpm(&c, "2.2.2.2".parse().unwrap())), "longer earlier wins");
        assert_eq!(lpm(&c, "2.3.3.3".parse().unwrap()), VERDICT_DIRECT);
        assert!(verdict_is_userspace(lpm(&c, "8.8.8.8".parse().unwrap())), "MATCH");
        assert_eq!(c.shadowed, 1);
    }

    #[test]
    fn reserved_and_fakeip_cannot_be_overridden() {
        let v = view(vec![item(node(), &["127.1.0.0/16", "198.18.0.0/16"], false)], Outbound::Direct);
        let s = Seeds { fakeip: vec!["198.18.0.0/15".parse().unwrap()], local: Vec::new(), ipv6: false };
        let c = compile(&v, &s, false);
        assert_eq!(lpm(&c, "127.1.2.3".parse().unwrap()), VERDICT_DIRECT);
        assert_eq!(lpm(&c, "198.18.1.1".parse().unwrap()), VERDICT_USERSPACE);
        let e = c.v4.get(&(15, [198, 18, 0, 0])).unwrap();
        assert!(e.flags & crate::ebpf::common::ROUTE_FLAG_PINNED != 0);
    }

    #[test]
    fn user_rules_override_private_nets_but_not_protected() {
        let v = view(
            vec![item(node(), &["10.0.0.0/24", "127.0.0.0/24", "169.254.1.0/24", "11.0.0.0/24"], false)],
            Outbound::Direct,
        );
        let c = compile(&v, &seeds(), false);
        assert!(verdict_is_userspace(lpm(&c, "10.0.0.5".parse().unwrap())), "inside 10/8, overridden");
        assert_eq!(lpm(&c, "10.0.1.5".parse().unwrap()), VERDICT_DIRECT, "rest of 10/8 stays direct");
        assert_eq!(lpm(&c, "127.0.0.9".parse().unwrap()), VERDICT_DIRECT, "loopback protected");
        assert_eq!(lpm(&c, "169.254.1.1".parse().unwrap()), VERDICT_DIRECT, "link-local protected");
        assert!(verdict_is_userspace(lpm(&c, "11.0.0.1".parse().unwrap())));
    }

    #[test]
    fn node_rules_carry_a_stable_outbound_slot() {
        let v = view(
            vec![
                item(Outbound::Node("hk".into()), &["1.0.0.0/8"], false),
                item(Outbound::Node("us".into()), &["2.0.0.0/8"], false),
                item(Outbound::Node("hk".into()), &["3.0.0.0/8"], false),
            ],
            Outbound::Node("auto".into()),
        );
        let mut outs = Vec::new();
        let c = compile_with(&v, &seeds(), false, &mut outs);
        assert_eq!(outs, vec!["hk", "us", "auto"]);
        let slot = |ip: &str| lpm(&c, ip.parse().unwrap()) - VERDICT_OUT_BASE;
        assert_eq!((slot("1.1.1.1"), slot("2.2.2.2"), slot("3.3.3.3"), slot("9.9.9.9")), (0, 1, 0, 2));
        // a later compile that drops/reorders rules keeps existing slots
        let v2 = view(vec![item(Outbound::Node("us".into()), &["2.0.0.0/8"], false)], Outbound::Node("new".into()));
        let c2 = compile_with(&v2, &seeds(), false, &mut outs);
        assert_eq!(outs, vec!["hk", "us", "auto", "new"]);
        assert_eq!(lpm(&c2, "2.2.2.2".parse().unwrap()), VERDICT_OUT_BASE + 1);
    }

    #[test]
    fn full_outbound_table_falls_back_to_plain_userspace() {
        let mut outs: Vec<String> = (0..VERDICT_OUT_MAX).map(|i| format!("n{i}")).collect();
        let v = view(vec![item(Outbound::Node("extra".into()), &["1.0.0.0/8"], false)], Outbound::Direct);
        let c = compile_with(&v, &seeds(), false, &mut outs);
        assert_eq!(lpm(&c, "1.1.1.1".parse().unwrap()), VERDICT_USERSPACE);
        assert_eq!(outs.len(), VERDICT_OUT_MAX);
    }

    #[test]
    fn match_direct_is_demoted_while_domain_rules_disagree() {
        let v = view(vec![item(node(), &[], true)], Outbound::Direct);
        let c = compile(&v, &seeds(), false);
        assert!(c.default_demoted);
        assert_eq!(lpm(&c, "8.8.8.8".parse().unwrap()), VERDICT_USERSPACE, "demoted MATCH is plain userspace");
        // once DNS publishes per-IP verdicts the kernel may apply MATCH itself
        let c = compile(&v, &seeds(), true);
        assert_eq!(lpm(&c, "8.8.8.8".parse().unwrap()), VERDICT_DIRECT);
        // domain rules that agree with MATCH do not demote it
        let v = view(vec![item(Outbound::Direct, &[], true)], Outbound::Direct);
        assert_eq!(compile(&v, &seeds(), false).default, VERDICT_DIRECT);
    }

    #[test]
    fn ipv6_off_passes_v6_through() {
        let c = compile(&view(vec![], node()), &seeds(), false);
        assert_eq!(c.v6.len(), 1);
        assert_eq!(c.v6.get(&(0, [0; 16])).unwrap().verdict, VERDICT_DIRECT);
    }
}
