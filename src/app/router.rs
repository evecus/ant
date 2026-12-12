//! Routing: sniff first, then sequential RULE-SET match, MATCH last.

use crate::config::Config;
use crate::dns::cache::DnsCache;
use crate::dns::fakeip::FakeIpPool;
use crate::dns::{parse_nameserver, DnsUpstream};
use crate::ruleset::{self, RuleSet};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    Direct,
    /// A named proxy node; resolved to its dialer by OutboundManager.
    Node(String),
    /// Reject connection; DNS answers with NOERROR empty (rcode://success).
    Block,
}

impl Outbound {
    /// Parse a route outbound value: `direct`/`DIRECT` and `block`/`REJECT`
    /// are reserved; anything else is a proxy node name (validated by config).
    pub fn from_str(s: &str) -> Self {
        match crate::config::normalize_outbound_name(s).as_str() {
            "direct" => Outbound::Direct,
            "block" => Outbound::Block,
            other => Outbound::Node(other.to_string()),
        }
    }

    /// Display label: `direct` / `block` / the node name.
    pub fn label(&self) -> String {
        match self {
            Outbound::Direct => "direct".into(),
            Outbound::Block => "block".into(),
            Outbound::Node(name) => name.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouteMatch {
    pub outbound: Outbound,
    /// Ruleset name, or `"MATCH"`.
    pub rule: String,
}

/// DNS 上游决策：`Upstream` 正常转发；`Block` 回 NOERROR 空应答（rcode://success）。
#[derive(Debug, Clone)]
pub enum DnsAction {
    Upstream(DnsUpstream),
    Block,
}

/// DNS 上游选择策略（`dns.rule-follow-route`）。
enum DnsRoute {
    /// true（默认）：域名复用顶层 `route:` 匹配——direct → direct-nameserver、
    /// 节点 → proxy-nameserver、block/reject → rcode://success。
    FollowRoute {
        direct: DnsAction,
        proxy: DnsAction,
    },
    /// false：`dns.rules` 自定义表（Match kind = MATCH 兜底）。
    Rules(Vec<(crate::config::RuleKind, DnsAction)>),
}

/// Ranges skipped by top-level `bypass-private-ip: true` (go direct, no `route:` matching).
pub const PRIVATE_IP_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub struct Router {
    /// Non-empty only when `bypass-private-ip: true`.
    private_nets: Vec<ipnet::IpNet>,
    rulesets: RwLock<HashMap<String, RuleSet>>,
    routes: Vec<RouteEntry>,
    final_outbound: Outbound,
    fakeip: bool,
    fakeip_pool: Option<FakeIpPool>,
    fakeip_filter: Vec<String>,
    fakeip_whitelist: bool,
    /// Protocol sniffing (TLS/HTTP/QUIC) enabled via top-level `sniff: true`.
    sniff: bool,
    /// Top-level `route-resolve`.
    route_resolve: bool,
    // Read by the DNS-hijack path in tproxy/redir inbounds (linux/android only).
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(dead_code)
    )]
    hijack_dns: bool,
    dns_route: DnsRoute,
    /// Effective DNS IPv6 (global.ipv6 && dns.ipv6 && dns.enable).
    ipv6: bool,
    /// Top-level `ipv6` flag (controls ruleset IP loading and listen dual-stack).
    global_ipv6: bool,
    dns_cache: Option<Arc<DnsCache>>,
    /// Bumped whenever a rule-provider is replaced at runtime, so the eBPF
    /// datapath can recompile its kernel tables.
    rules_changed: tokio::sync::watch::Sender<u64>,
}

/// Address-level view of the `route:` rules, consumed by the eBPF rule
/// compiler (`ebpf::compile`). One item per route entry, in order.
#[cfg(feature = "ebpf")]
pub struct RouteIpView {
    pub items: Vec<RouteIpItem>,
    pub final_outbound: Outbound,
    /// `bypass-private-ip` ranges (empty when off).
    pub private_nets: Vec<ipnet::IpNet>,
}

#[cfg(feature = "ebpf")]
pub struct RouteIpItem {
    pub outbound: Outbound,
    /// Destination ranges, inclusive (merged for rulesets).
    pub dst_v4: Vec<(u32, u32)>,
    pub dst_v6: Vec<(u128, u128)>,
    /// SRC-IP-CIDR networks.
    pub src: Vec<ipnet::IpNet>,
    /// The rule can match by domain (DOMAIN*, or a ruleset with domain entries).
    pub domain: bool,
}

struct RouteEntry {
    kind: crate::config::RuleKind,
    outbound: Outbound,
    label: String,
    no_resolve: bool,
}

impl Router {
    pub async fn from_config(
        cfg: &Config,
        base_dir: Option<&std::path::Path>,
        cache: Option<Arc<crate::app::cache::AppCache>>,
    ) -> Result<Arc<Self>> {
        let ruleset_list = cfg.ruleset_list(base_dir)?;
        let mut rulesets = ruleset::load_all_providers(&ruleset_list, cache.as_deref()).await?;
        // Top-level ipv6=false → drop all IPv6 CIDRs from every ruleset so
        // IP matching is IPv4-only.
        let global_ipv6 = cfg.global.ipv6;
        if !global_ipv6 {
            for (name, rs) in rulesets.iter_mut() {
                rs.drop_ipv6();
                tracing::debug!("ruleset `{name}`: IPv6 CIDRs dropped (ipv6=false)");
            }
        }
        for name in rulesets.keys() {
            tracing::debug!("ruleset `{name}` loaded");
        }
        tracing::info!("{} ruleset(s) ready", rulesets.len());

        let parsed = cfg.parsed_rules()?;
        let mut routes = Vec::new();
        let mut final_outbound = Outbound::Node("__unset__".into());
        for (i, r) in parsed.iter().enumerate() {
            if r.is_match() {
                final_outbound = Outbound::from_str(&r.outbound);
                continue;
            }
            if let Some(name) = r.ruleset_name() {
                if !rulesets.contains_key(name) {
                    anyhow::bail!("rules[{}] references unknown rule-provider {}", i, name);
                }
            }
            routes.push(RouteEntry {
                kind: r.kind.clone(),
                outbound: Outbound::from_str(&r.outbound),
                label: rule_label(&r.kind),
                no_resolve: r.no_resolve,
            });
        }

        // DNS 模块总开关：无 `dns:` 块或 enable=false → 完全不启用
        // （无监听、无劫持、无 fakeip/缓存；内部解析走系统 resolver）。
        let dns_enabled = cfg.dns.enable;
        // Effective DNS IPv6 requires both top-level ipv6 and dns.ipv6.
        let ipv6 = dns_enabled && global_ipv6 && cfg.dns.ipv6;
        let fakeip = dns_enabled && cfg.dns.mode == "fakeip";
        // Persist DNS/FakeIP only when top-level `cache: true` and redb is open.
        let persist_store: Option<Arc<crate::app::cache::AppCache>> =
            if cfg.global.cache { cache.clone() } else { None };

        let fakeip_pool = if fakeip {
            let v6_range = if ipv6 {
                cfg.dns.fakeip6_range.as_deref()
            } else {
                None
            };
            let pool = FakeIpPool::new(cfg.dns.fakeip_range.as_deref(), v6_range)?
                .with_store(persist_store.clone());
            Some(pool)
        } else {
            None
        };
        if fakeip {
            // Ranges / filter list are config data — debug only.
            tracing::debug!(
                "fake-ip enabled ipv6={} mode={} persistent={}",
                ipv6,
                cfg.dns.fakeip_filter_mode,
                persist_store.is_some()
            );
        }

        let dns_cache = if dns_enabled && cfg.dns.cache_size > 0 {
            tracing::debug!(
                "dns cache size={} persistent={}",
                cfg.dns.cache_size,
                persist_store.is_some()
            );
            Some(Arc::new(DnsCache::with_store(
                cfg.dns.cache_size,
                persist_store.clone(),
            )))
        } else {
            None
        };

        let dns_route = if !dns_enabled {
            // 模块关闭：不出上游；answer_query 在此状态下不可能被调用
            // （监听未启动、劫持路径已被 hijack_dns=false 关闭）。
            DnsRoute::Rules(Vec::new())
        } else if cfg.dns.rule_follow_route {
            let direct = parse_nameserver(
                cfg.dns
                    .direct_nameserver
                    .as_deref()
                    .context("rule-follow-route=true requires dns.direct-nameserver")?,
            )?;
            let proxy = parse_nameserver(
                cfg.dns
                    .proxy_nameserver
                    .as_deref()
                    .context("rule-follow-route=true requires dns.proxy-nameserver")?,
            )?;
            tracing::debug!("dns rule-follow-route=true direct={direct} proxy={proxy}");
            DnsRoute::FollowRoute {
                direct: DnsAction::Upstream(direct),
                proxy: DnsAction::Upstream(proxy),
            }
        } else {
            let mut entries: Vec<(crate::config::RuleKind, DnsAction)> = Vec::new();
            if cfg.dns.rules.is_empty() {
                // 无 dns.rules：nameserver 即默认上游（配置校验已强制存在）。
                let ns = cfg
                    .dns
                    .nameserver
                    .as_deref()
                    .context("rule-follow-route=false without dns.rules requires dns.nameserver")?;
                let up = parse_nameserver(ns)?;
                tracing::debug!("dns rule-follow-route=false rules=0 nameserver={up}");
                entries.push((crate::config::RuleKind::Match, DnsAction::Upstream(up)));
            } else {
                for (i, line) in cfg.dns.rules.iter().enumerate() {
                    let r = crate::config::parse_dns_rule_line(line)
                        .with_context(|| format!("dns.rules[{i}]"))?;
                    let action = if r.upstream.eq_ignore_ascii_case("rcode://success") {
                        DnsAction::Block
                    } else {
                        DnsAction::Upstream(parse_nameserver(&r.upstream)?)
                    };
                    tracing::debug!("dns rule {} -> {}", line.trim(), match &action {
                        DnsAction::Upstream(u) => u.to_string(),
                        DnsAction::Block => "rcode://success".into(),
                    });
                    entries.push((r.kind, action));
                }
            }
            DnsRoute::Rules(entries)
        };

        let private_nets: Vec<ipnet::IpNet> = if cfg.global.bypass_private_ip {
            PRIVATE_IP_CIDRS.iter().map(|c| c.parse().expect("valid builtin CIDR")).collect()
        } else {
            Vec::new()
        };
        Ok(Arc::new(Router {
            private_nets,
            rulesets: RwLock::new(rulesets),
            routes,
            final_outbound,
            fakeip,
            fakeip_pool,
            fakeip_filter: cfg.dns.fakeip_filter.clone(),
            fakeip_whitelist: cfg.dns.fakeip_filter_mode == "whitelist",
            sniff: cfg.global.sniff,
            route_resolve: cfg.global.route_resolve,
            hijack_dns: dns_enabled && cfg.dns.route_hijack,
            dns_route,
            ipv6,
            global_ipv6,
            dns_cache,
            rules_changed: tokio::sync::watch::Sender::new(0),
        }))
    }

    /// DNS 上游决策：`None` → block（NOERROR 空应答，rcode://success）。
    pub fn dns_action_for_domain(&self, domain: &str) -> Option<&DnsAction> {
        match &self.dns_route {
            DnsRoute::FollowRoute { direct, proxy } => {
                match self.dns_outbound_for_domain(domain) {
                    Outbound::Direct => Some(direct),
                    Outbound::Node(_) => Some(proxy),
                    Outbound::Block => None,
                }
            }
            DnsRoute::Rules(entries) => entries
                .iter()
                .find(|(kind, _)| self.match_kind(kind, Some(domain), None, None, &[], true))
                .map(|(_, action)| action),
        }
    }

    /// rule-follow-route=true 且域名被路由到代理节点时，返回该节点：DNS 上游连接
    /// （proxy-nameserver）应经此出站拨号。其他情况（direct / 自定义 dns.rules）为 None。
    pub fn dns_via_for_domain(&self, domain: &str) -> Option<Outbound> {
        match &self.dns_route {
            DnsRoute::FollowRoute { .. } => match self.dns_outbound_for_domain(domain) {
                ob @ Outbound::Node(_) => Some(ob),
                _ => None,
            },
            DnsRoute::Rules(_) => None,
        }
    }

    /// 直连解析应使用的上游：rule-follow-route=true → direct-nameserver；
    /// 否则取 dns.rules 对该域名命中的上游。无 DNS 模块 / block 时为 None。
    pub fn dns_direct_upstream(&self, domain: &str) -> Option<&DnsUpstream> {
        match &self.dns_route {
            DnsRoute::FollowRoute { direct, .. } => match direct {
                DnsAction::Upstream(u) => Some(u),
                DnsAction::Block => None,
            },
            DnsRoute::Rules(entries) => entries
                .iter()
                .find(|(kind, _)| self.match_kind(kind, Some(domain), None, None, &[], true))
                .and_then(|(_, a)| match a {
                    DnsAction::Upstream(u) => Some(u),
                    DnsAction::Block => None,
                }),
        }
    }

    /// `ip` 是否落在 fake-ip 池内（无论是否已分配）。
    pub fn is_fakeip(&self, ip: std::net::IpAddr) -> bool {
        self.fakeip_pool.as_ref().is_some_and(|p| p.contains(ip))
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(dead_code)
    )]
    pub fn hijack_dns(&self) -> bool {
        self.hijack_dns
    }

    pub fn sniff(&self) -> bool {
        self.sniff
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6
    }

    pub fn dns_cache(&self) -> Option<&DnsCache> {
        self.dns_cache.as_deref()
    }

    pub fn fakeip_enabled(&self) -> bool {
        self.fakeip
    }

    /// Blacklist mode (default): matched domains stay real-IP, everything
    /// else gets fake-ip. Whitelist mode: only matched domains get fake-ip.
    pub fn use_fakeip(&self, domain: &str) -> bool {
        if !self.fakeip || domain.is_empty() {
            return false;
        }
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self.rulesets.read().ok();
        let hit = self.fakeip_filter.iter().any(|name| {
            guard
                .as_ref()
                .and_then(|g| g.get(name.as_str()))
                .is_some_and(|rs| rs.match_domain(&d))
        });
        if self.fakeip_whitelist {
            hit
        } else {
            !hit
        }
    }

    pub fn allocate_fakeip(&self, domain: &str, v6: bool) -> Option<std::net::IpAddr> {
        if v6 && !self.ipv6 {
            return None;
        }
        self.fakeip_pool.as_ref()?.allocate(domain, v6)
    }

    pub fn has_fakeip_v4(&self) -> bool {
        self.fakeip_pool.as_ref().map(|p| p.has_v4()).unwrap_or(false)
    }

    pub fn has_fakeip_v6(&self) -> bool {
        self.ipv6
            && self
                .fakeip_pool
                .as_ref()
                .map(|p| p.has_v6())
                .unwrap_or(false)
    }

    /// Map a destination fake-ip back to the domain that was answered.
    pub fn domain_for_fakeip(&self, ip: std::net::IpAddr) -> Option<String> {
        let pool = self.fakeip_pool.as_ref()?;
        if !pool.contains(ip) {
            return None;
        }
        pool.domain_of(ip)
    }

    /// Replace a loaded ruleset (used by remote auto-update).
    /// When top-level `ipv6=false`, IPv6 CIDRs are stripped before insertion.
    pub fn replace_ruleset(&self, name: &str, mut rs: RuleSet) {
        if !self.global_ipv6 {
            rs.drop_ipv6();
        }
        if let Ok(mut g) = self.rulesets.write() {
            g.insert(name.to_string(), rs);
            tracing::info!(name, "ruleset hot-reloaded");
        }
        self.rules_changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Notified (value bumped) whenever a rule-provider is hot-reloaded.
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn subscribe_rule_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.rules_changed.subscribe()
    }

    /// Snapshot of everything the eBPF compiler needs from `route:`.
    #[cfg(feature = "ebpf")]
    pub fn route_ip_view(&self) -> RouteIpView {
        use crate::config::RuleKind;
        let guard = self.rulesets.read().ok();
        let items = self
            .routes
            .iter()
            .map(|e| {
                let mut item = RouteIpItem {
                    outbound: e.outbound.clone(),
                    dst_v4: Vec::new(),
                    dst_v6: Vec::new(),
                    src: Vec::new(),
                    domain: false,
                };
                match &e.kind {
                    RuleKind::Match => {}
                    RuleKind::RuleSet(name) => {
                        if let Some(rs) = guard.as_ref().and_then(|g| g.get(name)) {
                            item.dst_v4 = rs.ipv4_ranges().to_vec();
                            item.dst_v6 = rs.ipv6_ranges().to_vec();
                            item.domain = rs.has_domain_rules();
                        }
                    }
                    RuleKind::Domain(_)
                    | RuleKind::DomainSuffix(_)
                    | RuleKind::DomainKeyword(_)
                    | RuleKind::DomainRegex(_) => item.domain = true,
                    RuleKind::IpCidr(c) => match parse_net(c) {
                        Some(ipnet::IpNet::V4(n)) => item
                            .dst_v4
                            .push((u32::from(n.network()), u32::from(n.broadcast()))),
                        Some(ipnet::IpNet::V6(n)) => item
                            .dst_v6
                            .push((u128::from(n.network()), u128::from(n.broadcast()))),
                        None => {}
                    },
                    RuleKind::SrcIpCidr(c) => item.src.extend(parse_net(c)),
                }
                item
            })
            .collect();
        RouteIpView {
            items,
            final_outbound: self.final_outbound.clone(),
            private_nets: self.private_nets.clone(),
        }
    }

    /// Snapshot of loaded rulesets for the API info panel: (name, rule_count).
    pub fn ruleset_stats(&self) -> Vec<(String, usize)> {
        let guard = match self.rulesets.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let mut out: Vec<(String, usize)> = guard
            .iter()
            .map(|(n, rs)| (n.clone(), rs.rule_count))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Background loop: re-download `type: http` providers with `update-interval` > 0.
    /// Interval unit is **hours**.
    pub fn spawn_ruleset_updater(
        self: &Arc<Self>,
        list: Vec<crate::config::RulesetConfig>,
        cache: Option<Arc<crate::app::cache::AppCache>>,
    ) {
        for rs in list {
            if !rs.provider_type.eq_ignore_ascii_case("http") {
                continue;
            }
            if rs.update_interval == 0 {
                continue;
            }
            if rs.url.as_ref().map(|u| u.trim().is_empty()).unwrap_or(true) {
                continue;
            }
            let hours = rs.update_interval;
            let router = Arc::clone(self);
            let cache = cache.clone();
            let cfg = rs;
            tokio::spawn(async move {
                let period = std::time::Duration::from_secs(hours.saturating_mul(3600));
                tracing::info!(
                    name = %cfg.name,
                    hours,
                    "ruleset auto-update scheduled"
                );
                loop {
                    tokio::time::sleep(period).await;
                    match crate::ruleset::refresh_remote(&cfg, cache.as_deref()).await {
                        Ok(loaded) => router.replace_ruleset(&cfg.name, loaded),
                        Err(e) => tracing::warn!(
                            name = %cfg.name,
                            error = %e,
                            "ruleset auto-update failed"
                        ),
                    }
                }
            });
        }
    }

    pub fn route_resolve(&self) -> bool {
        self.route_resolve
    }

    /// Match by domain (preferred after sniff) and/or destination IP.
    pub fn match_outbound(&self, domain: Option<&str>, ip: Option<IpAddr>) -> Outbound {
        self.match_route(domain, ip, &[]).outbound
    }

    /// `resolved_ips`: addresses from resolving `domain` when `route-resolve: true`.
    /// Used for IP rules that do not carry `no-resolve`.
    pub fn match_route(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        resolved_ips: &[IpAddr],
    ) -> RouteMatch {
        self.match_route_ex(domain, ip, None, resolved_ips)
    }

    pub fn match_route_ex(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        src_ip: Option<IpAddr>,
        resolved_ips: &[IpAddr],
    ) -> RouteMatch {
        // Fake-ip addresses must not hit ip rulesets; route by the mapped domain.
        let dst_ip = dst_ip.filter(|addr| self.domain_for_fakeip(*addr).is_none());
        // bypass-private-ip: private / reserved destinations skip `route:` entirely.
        // (Unspecified = "no real address yet" placeholder, never a real target.)
        if let Some(ip) = dst_ip {
            if !self.private_nets.is_empty()
                && !ip.is_unspecified()
                && self.private_nets.iter().any(|n| n.contains(&ip))
            {
                tracing::debug!("bypass-private-ip {ip} -> direct");
                return RouteMatch {
                    outbound: Outbound::Direct,
                    rule: "BYPASS-PRIVATE-IP".into(),
                };
            }
        }
        for entry in &self.routes {
            if self.match_kind(
                &entry.kind,
                domain,
                dst_ip,
                src_ip,
                resolved_ips,
                entry.no_resolve,
            ) {
                tracing::debug!(
                    "route hit {} -> {}{}",
                    entry.label,
                    entry.outbound.label(),
                    if entry.no_resolve { " (no-resolve)" } else { "" }
                );
                return RouteMatch {
                    outbound: entry.outbound.clone(),
                    rule: entry.label.clone(),
                };
            }
        }
        tracing::debug!("route MATCH -> {}", self.final_outbound.label());
        RouteMatch {
            outbound: self.final_outbound.clone(),
            rule: "MATCH".into(),
        }
    }

    fn match_kind(
        &self,
        kind: &crate::config::RuleKind,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        src_ip: Option<IpAddr>,
        resolved_ips: &[IpAddr],
        no_resolve: bool,
    ) -> bool {
        use crate::config::RuleKind;
        // 0.0.0.0 / :: is the "not resolved yet" placeholder used by the mixed /
        // HTTP / SOCKS inbounds for domain targets, never a real address. It must
        // not hit IP rules (e.g. geoip-private contains 0.0.0.0/8), otherwise every
        // unmatched domain is routed DIRECT and resolved with the local DNS.
        let dst_ip = dst_ip.filter(|a| !a.is_unspecified());
        match kind {
            RuleKind::Match => true,
            RuleKind::RuleSet(name) => {
                let guard = match self.rulesets.read() {
                    Ok(g) => g,
                    Err(_) => return false,
                };
                let Some(rs) = guard.get(name) else {
                    return false;
                };
                if let Some(d) = domain {
                    if rs.match_domain(d) {
                        return true;
                    }
                }
                if let Some(addr) = dst_ip {
                    if rs.match_ip(addr) {
                        return true;
                    }
                }
                // route-resolve: also try resolved IPs unless no-resolve
                if self.route_resolve && !no_resolve {
                    for addr in resolved_ips {
                        if rs.match_ip(*addr) {
                            return true;
                        }
                    }
                }
                false
            }
            RuleKind::Domain(d) => domain
                .map(|x| {
                    let x = x.trim_end_matches('.').to_ascii_lowercase();
                    x == *d
                })
                .unwrap_or(false),
            RuleKind::DomainSuffix(suf) => domain
                .map(|x| {
                    let x = x.trim_end_matches('.').to_ascii_lowercase();
                    x == *suf || x.ends_with(&format!(".{suf}"))
                })
                .unwrap_or(false),
            RuleKind::DomainKeyword(kw) => domain
                .map(|x| {
                    let x = x.trim_end_matches('.').to_ascii_lowercase();
                    x.contains(kw.as_str())
                })
                .unwrap_or(false),
            RuleKind::DomainRegex(re) => domain
                .map(|x| {
                    let x = x.trim_end_matches('.').to_ascii_lowercase();
                    regex::Regex::new(re)
                        .map(|r| r.is_match(&x))
                        .unwrap_or(false)
                })
                .unwrap_or(false),
            RuleKind::IpCidr(cidr) => {
                if let Some(addr) = dst_ip {
                    if ip_in_cidr(addr, cidr) {
                        return true;
                    }
                }
                if self.route_resolve && !no_resolve {
                    for addr in resolved_ips {
                        if ip_in_cidr(*addr, cidr) {
                            return true;
                        }
                    }
                }
                false
            }
            RuleKind::SrcIpCidr(cidr) => {
                src_ip.map(|addr| ip_in_cidr(addr, cidr)).unwrap_or(false)
            }
        }
    }

    /// For DNS (rule-follow-route=true): decide which upstream (or block) for a
    /// domain query by reusing the top-level `route:` match.
    fn dns_outbound_for_domain(&self, domain: &str) -> Outbound {
        for entry in &self.routes {
            if self.match_kind(&entry.kind, Some(domain), None, None, &[], true) {
                return entry.outbound.clone();
            }
        }
        self.final_outbound.clone()
    }
}

fn rule_label(kind: &crate::config::RuleKind) -> String {
    use crate::config::RuleKind;
    match kind {
        RuleKind::Match => "MATCH".into(),
        RuleKind::RuleSet(n) => n.clone(),
        RuleKind::Domain(d) => format!("DOMAIN,{d}"),
        RuleKind::DomainSuffix(s) => format!("DOMAIN-SUFFIX,{s}"),
        RuleKind::DomainKeyword(k) => format!("DOMAIN-KEYWORD,{k}"),
        RuleKind::DomainRegex(r) => format!("DOMAIN-REGEX,{r}"),
        RuleKind::IpCidr(c) => format!("IP-CIDR,{c}"),
        RuleKind::SrcIpCidr(c) => format!("SRC-IP-CIDR,{c}"),
    }
}

/// `a.b.c.d/n` or a bare address (= /32, /128), truncated to its network.
/// Same acceptance as [`ip_in_cidr`]: anything else matches nothing.
#[cfg(feature = "ebpf")]
fn parse_net(cidr: &str) -> Option<ipnet::IpNet> {
    let s = cidr.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ipnet::IpNet::from(ip));
    }
    s.parse::<ipnet::IpNet>().ok().map(|n| n.trunc())
}

fn ip_in_cidr(addr: IpAddr, cidr: &str) -> bool {
    let cidr = cidr.trim();
    if let Ok(ip) = cidr.parse::<IpAddr>() {
        return ip == addr;
    }
    let (ip_s, prefix_s) = match cidr.split_once('/') {
        Some(p) => p,
        None => return false,
    };
    let prefix: u8 = match prefix_s.parse() {
        Ok(p) => p,
        Err(_) => return false,
    };
    match (addr, ip_s.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(base))) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(base) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(base))) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(base) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::parse_nameserver;
    use std::net::IpAddr;

    async fn router_from_yaml(tag: &str, yaml: &str) -> Arc<Router> {
        let path = std::env::temp_dir().join(format!("ant-bypass-test-{tag}-{}.yaml", std::process::id()));
        std::fs::write(&path, yaml).unwrap();
        let cfg = Config::load(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        Router::from_config(&cfg, None, None).await.unwrap()
    }

    #[tokio::test]
    async fn bypass_private_ip_skips_route() {
        let base = "mixed-port: 7890\nroute:\n  - MATCH,block\n";
        let on = router_from_yaml("on", &format!("bypass-private-ip: true\n{base}")).await;
        let off = router_from_yaml("off", base).await;
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        for p in [
            "0.0.0.1", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
            "172.31.255.255", "192.0.0.5", "192.0.2.1", "192.88.99.1", "192.168.1.1",
            "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "255.255.255.255", "::1", "fc00::1", "fd12::1", "fe80::1", "ff02::1",
        ] {
            let m = on.match_route(None, ip(p), &[]);
            assert_eq!(m.outbound, Outbound::Direct, "{p} should bypass");
            assert_eq!(m.rule, "BYPASS-PRIVATE-IP");
            assert_eq!(off.match_route(None, ip(p), &[]).outbound, Outbound::Block, "{p} off");
        }
        for p in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "198.20.0.1", "2001:4860::1", "::2"] {
            assert_eq!(on.match_route(None, ip(p), &[]).outbound, Outbound::Block, "{p} must not bypass");
        }
        // Unspecified placeholder and domain-only lookups are not bypassed.
        assert_eq!(on.match_route(Some("a.com"), ip("0.0.0.0"), &[]).outbound, Outbound::Block);
        assert_eq!(on.match_route(Some("a.com"), None, &[]).outbound, Outbound::Block);
    }

    fn domain_ruleset(name: &str, yaml: &str) -> RuleSet {
        let compiled = crate::ruleset::compile_mihomo_ruleset(
            yaml,
            Some(crate::ruleset::ProviderBehavior::Classical),
        )
        .unwrap();
        let mut buf = Vec::new();
        crate::ruleset::write_ars(&compiled, &mut buf).unwrap();
        RuleSet::from_bytes(name, &buf).unwrap()
    }

    fn router_with_filter(whitelist: bool) -> Router {
        let cn = domain_ruleset(
            "cn",
            "payload:
  - DOMAIN-SUFFIX,cn
",
        );
        let mut rulesets = HashMap::new();
        rulesets.insert("cn".to_string(), cn);
        Router {
            private_nets: Vec::new(),
            rulesets: RwLock::new(rulesets),
            routes: vec![],
            final_outbound: Outbound::Node("main".into()),
            fakeip: true,
            fakeip_pool: Some(FakeIpPool::new(Some("198.18.0.0/15"), None).unwrap()),
            fakeip_filter: vec!["cn".to_string()],
            fakeip_whitelist: whitelist,
            sniff: false,
            route_resolve: false,
            hijack_dns: false,
            dns_route: DnsRoute::FollowRoute {
                direct: DnsAction::Upstream(parse_nameserver("223.5.5.5:53").unwrap()),
                proxy: DnsAction::Upstream(parse_nameserver("223.5.5.5:53").unwrap()),
            },
            ipv6: true,
            global_ipv6: true,
            dns_cache: None,
            rules_changed: tokio::sync::watch::Sender::new(0),
        }
    }

    #[test]
    fn fakeip_blacklist_matched_stays_real_ip() {
        let r = router_with_filter(false);
        assert!(r.use_fakeip("google.com"));
        assert!(!r.use_fakeip("www.baidu.cn"));
        // trailing dot tolerated: still matches the filter ruleset
        assert!(!r.use_fakeip("www.baidu.cn."));
        assert!(!r.use_fakeip(""));
    }

    #[test]
    fn fakeip_whitelist_only_matched_gets_fake_ip() {
        let r = router_with_filter(true);
        assert!(!r.use_fakeip("google.com"));
        assert!(r.use_fakeip("www.baidu.cn"));
    }

    #[test]
    fn outbound_node_label_roundtrip() {
        assert_eq!(Outbound::from_str("direct"), Outbound::Direct);
        assert_eq!(Outbound::from_str("DIRECT"), Outbound::Direct);
        assert_eq!(Outbound::from_str("block"), Outbound::Block);
        assert_eq!(Outbound::from_str("REJECT"), Outbound::Block);
        assert_eq!(
            Outbound::from_str("hy2-main"),
            Outbound::Node("hy2-main".into())
        );
        assert_eq!(Outbound::Node("hy2-main".into()).label(), "hy2-main");
        assert!(Outbound::Node("x".into()) != Outbound::Node("y".into()));
        let _ = IpAddr::from([127, 0, 0, 1]); // silence unused import if cfg changes
    }

    #[test]
    fn dns_action_rules_mode() {
        let cn = domain_ruleset("cn", "payload:\n  - DOMAIN-SUFFIX,cn\n");
        let mut rulesets = HashMap::new();
        rulesets.insert("cn".to_string(), cn);
        let r = Router {
            private_nets: Vec::new(),
            rulesets: RwLock::new(rulesets),
            routes: vec![],
            final_outbound: Outbound::Node("main".into()),
            fakeip: false,
            fakeip_pool: None,
            fakeip_filter: vec![],
            fakeip_whitelist: false,
            sniff: false,
            route_resolve: false,
            hijack_dns: false,
            dns_route: DnsRoute::Rules(vec![
                (
                    crate::config::RuleKind::RuleSet("cn".into()),
                    DnsAction::Upstream(parse_nameserver("223.5.5.5:53").unwrap()),
                ),
                (crate::config::RuleKind::Match, DnsAction::Block),
            ]),
            ipv6: true,
            global_ipv6: true,
            dns_cache: None,
            rules_changed: tokio::sync::watch::Sender::new(0),
        };
        match r.dns_action_for_domain("www.baidu.cn") {
            Some(DnsAction::Upstream(u)) => assert_eq!(u.to_string(), "udp://223.5.5.5:53"),
            other => panic!("expected upstream, got {other:?}"),
        }
        // 未命中 → MATCH 兜底 → rcode://success
        assert!(matches!(
            r.dns_action_for_domain("google.com"),
            Some(DnsAction::Block)
        ));
    }

    #[test]
    fn dns_action_follow_route_block_and_node() {
        let cn = domain_ruleset("cn", "payload:\n  - DOMAIN-SUFFIX,cn\n");
        let mut rulesets = HashMap::new();
        rulesets.insert("cn".to_string(), cn);
        let r = Router {
            private_nets: Vec::new(),
            rulesets: RwLock::new(rulesets),
            routes: vec![
                RouteEntry {
                    kind: crate::config::RuleKind::RuleSet("cn".into()),
                    outbound: Outbound::Block,
                    label: "cn".into(),
                    no_resolve: false,
                },
            ],
            final_outbound: Outbound::Node("main".into()),
            fakeip: false,
            fakeip_pool: None,
            fakeip_filter: vec![],
            fakeip_whitelist: false,
            sniff: false,
            route_resolve: false,
            hijack_dns: false,
            dns_route: DnsRoute::FollowRoute {
                direct: DnsAction::Upstream(parse_nameserver("223.5.5.5:53").unwrap()),
                proxy: DnsAction::Upstream(parse_nameserver("8.8.8.8:53").unwrap()),
            },
            ipv6: true,
            global_ipv6: true,
            dns_cache: None,
            rules_changed: tokio::sync::watch::Sender::new(0),
        };
        // route 出站 block → None（rcode://success）
        assert!(r.dns_action_for_domain("www.baidu.cn").is_none());
        // route 出站节点 → proxy-nameserver
        match r.dns_action_for_domain("google.com") {
            Some(DnsAction::Upstream(u)) => assert_eq!(u.to_string(), "udp://8.8.8.8:53"),
            other => panic!("expected proxy upstream, got {other:?}"),
        }
    }
}
