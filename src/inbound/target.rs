//! Turn a destination (possibly a fake-ip) into a dial address + host hint.

use crate::app::router::{Outbound, Router};
use std::net::{IpAddr, SocketAddr};

pub struct DialTarget {
    pub outbound: Outbound,
    pub addr: SocketAddr,
    pub host: Option<String>,
    /// Ruleset name or `"final"`.
    pub rule: String,
}

/// Sniffed domain wins; otherwise recover the domain from a fake-ip.
///
/// `dest` may carry an **unspecified** IP (`0.0.0.0`) as a "not resolved yet"
/// placeholder — used by the mixed / HTTP / SOCKS inbounds for domain targets so
/// the client's domain is never handed to the OS resolver before routing (that
/// would leak the lookup in plaintext even when the domain goes via a proxy).
/// The real address is only resolved here, and only when the route is `Direct`
/// (proxy dialers use the host hint and resolve remotely).
///
/// When `route-resolve: true`, a domain host is resolved up-front so IP
/// rule-providers / IP-CIDR rules can match against the resolved addresses
/// (unless a rule carries `no-resolve`). Direct connections to a fake-ip are
/// always resolved to a real address so `DirectOutbound` does not dial the
/// fake range.
///
/// All resolution here goes through the configured direct upstream
/// (`direct-nameserver` / matching `dns.rules`), **not** the OS resolver: with
/// TUN + dns-hijack the OS resolver is captured by our own DNS module, which
/// in fake-ip mode would just hand back another fake-ip.
pub async fn decide(router: &Router, dest: SocketAddr, sniffed: Option<String>) -> DialTarget {
    let mapped = router.domain_for_fakeip(dest.ip());
    let host = sniffed.or(mapped.clone());

    let mut attempted_resolve = false;
    let resolved_ips: Vec<IpAddr> = if router.route_resolve() {
        match host {
            Some(ref h) if h.parse::<IpAddr>().is_err() => {
                attempted_resolve = true;
                resolve_all(router, h).await
            }
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    if !resolved_ips.is_empty() {
        tracing::debug!(
            host = host.as_deref().unwrap_or(""),
            ips = ?resolved_ips,
            "route-resolve: resolved domain for IP rule matching"
        );
    }

    let m = router.match_route(host.as_deref(), Some(dest.ip()), &resolved_ips);
    let mut addr = dest;
    // Direct must dial a real address: fake-ip destinations and the unresolved
    // placeholder from the proxy inbounds both need resolving here.
    let needs_real_addr = mapped.is_some() || dest.ip().is_unspecified();
    if m.outbound == Outbound::Direct && needs_real_addr {
        if let Some(ref h) = host {
            // Reuse the route-resolve result when we already have it.
            let ips = if !resolved_ips.is_empty() {
                resolved_ips.clone()
            } else if attempted_resolve {
                Vec::new()
            } else {
                resolve_all(router, h).await
            };
            let pick = ips
                .iter()
                .find(|ip| ip.is_ipv4())
                .or_else(|| ips.first())
                .copied();
            match pick {
                Some(ip) => addr = SocketAddr::new(ip, dest.port()),
                None => tracing::debug!(
                    host = h.as_str(),
                    "direct: cannot resolve real address for destination"
                ),
            }
        }
    }
    DialTarget {
        outbound: m.outbound,
        addr,
        host,
        rule: m.rule,
    }
}

/// Resolve `host` to real addresses, cache first:
///
/// 1. the shared real-address cache (also fed by the direct upstream, TTL-aware);
/// 2. the DNS module's answer cache (`router.dns_cache()`), read-only and with
///    fake-ip answers discarded — real answers cached there by normal DNS
///    queries are reused instead of asking the upstream again;
/// 3. the configured direct upstream (`direct-nameserver` / `dns.rules`);
/// 4. the OS resolver as a last resort (fake-ip answers discarded).
///
/// Results of (4) are cached too, so repeated connections to the same host do
/// not hit the resolver every time.
async fn resolve_all(router: &Router, host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    if let Some(ips) = crate::dns::real_cache_get(host) {
        return ips;
    }
    if let Some(cache) = router.dns_cache() {
        if let Some(resp) = cache.get(host.trim_end_matches('.'), 1) {
            let ips: Vec<IpAddr> = crate::dns::a_records_from_response(&resp)
                .into_iter()
                .filter(|ip| !router.is_fakeip(*ip))
                .collect();
            if !ips.is_empty() {
                tracing::debug!(host, "resolve: dns cache hit");
                return ips;
            }
        }
    }
    if let Some(up) = router.dns_direct_upstream(host) {
        match crate::dns::resolve_a_via(up, host).await {
            Ok(ips) => return ips,
            Err(e) => tracing::debug!(host, error = %format!("{e:#}"), "direct resolve via {up} failed"),
        }
    }
    match tokio::net::lookup_host((host, 0)).await {
        Ok(iter) => {
            let mut ips: Vec<IpAddr> = iter.map(|sa| sa.ip()).filter(|ip| !router.is_fakeip(*ip)).collect();
            ips.sort_unstable();
            ips.dedup();
            crate::dns::real_cache_put(host, &ips, None);
            ips
        }
        Err(e) => {
            tracing::debug!(host, error = %e, "route-resolve: DNS lookup failed");
            Vec::new()
        }
    }
}
