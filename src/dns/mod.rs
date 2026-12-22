//! Local DNS server: UDP + TCP listen, dual-stack.
//! Upstream: udp / tcp / tls / https (clash-rs URL style).
//! block → rcode://success (NOERROR empty answer).

mod upstream;
pub mod fakeip;
pub mod cache;

pub use upstream::{
    a_records_from_response, exchange, parse_nameserver, real_cache_get, real_cache_put,
    resolve_a_via, resolve_host_via_bootstrap, set_bootstrap, DnsUpstream,
};

use crate::config::Config;
use crate::app::router::{DnsAction, Router};
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub async fn run_dns_server(cfg: Arc<Config>, router: Arc<Router>) -> Result<()> {
    let port = cfg.dns.listen_port();
    // Effective DNS IPv6 requires top-level ipv6=true as well.
    let effective_ipv6 = cfg.global.ipv6 && cfg.dns.ipv6;
    if cfg.dns.rule_follow_route {
        tracing::info!(
            "dns rule-follow-route=true direct={} proxy={} ipv6={} (global.ipv6={})",
            cfg.dns.direct_nameserver.as_deref().unwrap_or("-"),
            cfg.dns.proxy_nameserver.as_deref().unwrap_or("-"),
            effective_ipv6,
            cfg.global.ipv6
        );
    } else {
        tracing::info!(
            "dns rule-follow-route=false rules={} nameserver={:?} ipv6={} (global.ipv6={})",
            cfg.dns.rules.len(),
            cfg.dns.nameserver,
            effective_ipv6,
            cfg.global.ipv6
        );
    }

    let mut handles = Vec::new();

    let ipv6 = cfg.global.ipv6;
    for bind in crate::app::sockopt::listen_addrs(&cfg.global.bind_address, port, ipv6) {
        match crate::app::sockopt::bind_udp_listener(bind) {
            Ok((sock, bind)) => {
                tracing::info!("DNS listening on UDP {bind}");
                let sock = Arc::new(sock);
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = run_dns_udp(sock, router).await {
                        tracing::error!("dns udp: {e:#}");
                    }
                }));
            }
            Err(e) if crate::app::sockopt::is_port_conflict(&e) => {
                anyhow::bail!("dns udp bind {bind}: {e}");
            }
            Err(e) => tracing::warn!("dns udp bind {bind}: {e}"),
        }
    }

    for bind in crate::app::sockopt::listen_addrs(&cfg.global.bind_address, port, ipv6) {
        match crate::app::sockopt::bind_tcp_listener(bind) {
            Ok((listener, bind)) => {
                tracing::info!("DNS listening on TCP {bind}");
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = run_dns_tcp(listener, router).await {
                        tracing::error!("dns tcp: {e:#}");
                    }
                }));
            }
            Err(e) if crate::app::sockopt::is_port_conflict(&e) => {
                anyhow::bail!("dns tcp bind {bind}: {e}");
            }
            Err(e) => tracing::warn!("dns tcp bind {bind}: {e}"),
        }
    }

    if handles.is_empty() {
        anyhow::bail!("dns: no UDP/TCP bind succeeded");
    }
    futures::future::join_all(handles).await;
    Ok(())
}

async fn run_dns_udp(sock: Arc<UdpSocket>, router: Arc<Router>) -> Result<()> {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let sock2 = sock.clone();
        let router2 = router.clone();
        tokio::spawn(async move {
            match answer_query(&query, &router2).await {
                Ok(resp) => {
                    let _ = sock2.send_to(&resp, peer).await;
                }
                Err(e) => tracing::debug!("dns udp query: {e:#}"),
            }
        });
    }
}

async fn run_dns_tcp(listener: TcpListener, router: Arc<Router>) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let router = router.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_dns_tcp(stream, peer, router).await {
                tracing::debug!("dns tcp {peer}: {e:#}");
            }
        });
    }
}

async fn handle_dns_tcp(
    mut stream: TcpStream,
    _peer: SocketAddr,
    router: Arc<Router>,
) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            anyhow::bail!("bad dns tcp length {len}");
        }
        let mut query = vec![0u8; len];
        stream.read_exact(&mut query).await?;
        let resp = answer_query(&query, &router).await?;
        let rlen = (resp.len() as u16).to_be_bytes();
        stream.write_all(&rlen).await?;
        stream.write_all(&resp).await?;
    }
}

/// 本地 DNS 查询处理。上游选择由 Router 决策（rule-follow-route / dns.rules），
/// block 语义的域名直接回 NOERROR 空应答（rcode://success）。
pub async fn answer_query(query: &[u8], router: &Router) -> Result<Vec<u8>> {
    let domain = extract_qname(query).unwrap_or_default();
    let qtype = query_type(query).unwrap_or(1);

    // ipv6 disabled: never answer or forward AAAA
    if qtype == 28 && !router.ipv6_enabled() {
        tracing::debug!("dns {domain} AAAA dropped (ipv6=false)");
        return Ok(make_noerror_empty(query));
    }

    // Cache lookup (real + fakeip answers)
    if !domain.is_empty() {
        if let Some(cache) = router.dns_cache() {
            if let Some(mut hit) = cache.get(&domain, qtype) {
                cache::apply_query_id(&mut hit, query);
                tracing::debug!("dns cache hit {domain} type={qtype}");
                return Ok(hit);
            }
        }
    }

    if router.fakeip_enabled() && !domain.is_empty() && router.use_fakeip(&domain) {
        if qtype == 1 {
            if router.has_fakeip_v4() {
                if let Some(ip) = router.allocate_fakeip(&domain, false) {
                    tracing::debug!("dns fakeip {domain} A -> {ip}");
                    let resp = build_fakeip_answer(query, ip);
                    cache_put_mem(router, &domain, qtype, &resp, Duration::from_secs(60));
                    return Ok(resp);
                }
            }
            return Ok(make_noerror_empty(query));
        }
        if qtype == 28 {
            if router.has_fakeip_v6() {
                if let Some(ip) = router.allocate_fakeip(&domain, true) {
                    tracing::debug!("dns fakeip {domain} AAAA -> {ip}");
                    let resp = build_fakeip_answer(query, ip);
                    cache_put_mem(router, &domain, qtype, &resp, Duration::from_secs(60));
                    return Ok(resp);
                }
            }
            return Ok(make_noerror_empty(query));
        }
    }
    // Empty qname (unparseable query) matches no ruleset and falls to MATCH/default.
    let upstream = match router.dns_action_for_domain(&domain) {
        None | Some(DnsAction::Block) => {
            tracing::debug!("dns {domain} -> block (rcode://success)");
            return Ok(make_noerror_empty(query));
        }
        Some(DnsAction::Upstream(u)) => u,
    };
    tracing::debug!("dns {domain} -> {upstream}");
    // rule-follow-route：域名被路由到代理节点时，proxy-nameserver 必须经该节点拨号，
    // 否则 DoH/DoT 直连（如国内直连 1.1.1.1）会超时，导致走代理的域名全部解析失败。
    let via = router
        .dns_via_for_domain(&domain)
        .and_then(|ob| crate::app::api::outbounds().and_then(|m| m.select(ob)));
    let resp = upstream::exchange_via(upstream, query, via).await?;
    if !domain.is_empty() && resp.len() >= 12 {
        // Cache NOERROR / NXDOMAIN
        let rcode = resp[3] & 0x0F;
        if rcode == 0 || rcode == 3 {
            let secs = cache::response_ttl_secs(&resp, 300);
            cache_put(router, &domain, qtype, &resp, Duration::from_secs(secs as u64));
        }
    }
    Ok(resp)
}

/// 供用户态协议栈出站（MASQUE / WireGuard）在 dial 阶段把目标域名解析为真实 IP。
///
/// 与 `answer_query` 共用同一套 route → upstream / via 选路：走代理的域名用
/// `proxy-nameserver`（如 `https://1.1.1.1/dns-query`），并经该域名路由到的节点
/// 拨号 DoH，避免加密 DNS 直连在本地被污染/超时。区别是不产生 fake-ip 应答——
/// 出站 dial 必须要真实的隧道内目标地址。
///
/// 未启用 DNS 模块、域名被 block、或解析失败时回落到 `resolve_host_via_bootstrap`
/// （bootstrap / 系统解析），保持与改动前一致的行为。
pub async fn resolve_host_for_dial(host: &str, port: u16) -> Result<SocketAddr> {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let Some(router) = crate::app::api::router() else {
        return resolve_host_via_bootstrap(host, port).await;
    };

    // 优先复用已解析的真实 IP 缓存（answer_query 之前查询填过）。
    if let Some(ips) = real_cache_get(host) {
        if let Some(ip) = pick_dial_ip(&ips, &router) {
            return Ok(SocketAddr::new(ip, port));
        }
    }
    if let Some(cache) = router.dns_cache() {
        if let Some(resp) = cache.get(host.trim_end_matches('.'), 1) {
            let ips: Vec<std::net::IpAddr> = a_records_from_response(&resp)
                .into_iter()
                .filter(|ip| !router.is_fakeip(*ip))
                .collect();
            if let Some(ip) = pick_dial_ip(&ips, &router) {
                return Ok(SocketAddr::new(ip, port));
            }
        }
    }

    // 按 route 选 upstream；block / 无 DNS 路由 → 回落系统解析。
    let upstream = match router.dns_action_for_domain(host) {
        Some(DnsAction::Upstream(u)) => u,
        _ => return resolve_host_via_bootstrap(host, port).await,
    };
    // 域名走代理节点时，DoH 必须经该节点拨号（否则加密 DNS 直连超时）。
    let via = router
        .dns_via_for_domain(host)
        .and_then(|ob| crate::app::api::outbounds().and_then(|m| m.select(ob)));

    let query = upstream::build_a_query(host);
    match upstream::exchange_via(upstream, &query, via).await {
        Ok(resp) => {
            let ips: Vec<std::net::IpAddr> = a_records_from_response(&resp)
                .into_iter()
                .filter(|ip| !router.is_fakeip(*ip))
                .collect();
            if let Some(ip) = pick_dial_ip(&ips, &router) {
                real_cache_put(host, &ips, None);
                return Ok(SocketAddr::new(ip, port));
            }
            tracing::debug!("resolve {host} for dial: no usable A record");
        }
        Err(e) => {
            tracing::debug!("resolve {host} for dial via {upstream} failed: {e:#}; falling back");
        }
    }

    resolve_host_via_bootstrap(host, port).await
}

/// 选一个可用于隧道内 dial 的真实 IP：优先 IPv4，跳过 fake-ip。
fn pick_dial_ip(ips: &[std::net::IpAddr], router: &Router) -> Option<std::net::IpAddr> {
    ips.iter()
        .find(|ip| ip.is_ipv4() && !router.is_fakeip(**ip))
        .or_else(|| ips.iter().find(|ip| !router.is_fakeip(**ip)))
        .copied()
}

fn cache_put(router: &Router, domain: &str, qtype: u16, resp: &[u8], ttl: Duration) {
    if let Some(cache) = router.dns_cache() {
        cache.put(domain, qtype, resp.to_vec(), ttl);
    }
}

/// Memory-only: fake-ip answers are never persisted — the domain↔fake-ip mapping
/// is already stored by the fake-ip pool, and a 60s answer is worthless on disk.
fn cache_put_mem(router: &Router, domain: &str, qtype: u16, resp: &[u8], ttl: Duration) {
    if let Some(cache) = router.dns_cache() {
        cache.put_mem(domain, qtype, resp.to_vec(), ttl);
    }
}

fn make_noerror_empty(query: &[u8]) -> Vec<u8> {
    build_rcode_response(query, 0)
}

fn question_section_end(msg: &[u8], offset: usize) -> Option<usize> {
    let mut i = offset;
    loop {
        if i >= msg.len() {
            return None;
        }
        let len = msg[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            if i + 1 > msg.len() {
                return None;
            }
            i += 1;
            break;
        }
        i += len;
        if i > msg.len() {
            return None;
        }
    }
    if i + 4 > msg.len() {
        return None;
    }
    Some(i + 4)
}

fn build_rcode_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let qdcount: u16 = if query.len() >= 6 {
        u16::from_be_bytes([query[4], query[5]])
    } else {
        0
    };
    let question_end = if qdcount >= 1 {
        question_section_end(query, 12)
    } else {
        None
    };
    let id = if query.len() >= 2 {
        [query[0], query[1]]
    } else {
        [0, 0]
    };
    let flag2: u8 = 0x85;
    let flag3: u8 = 0x80 | (rcode & 0x0F);

    if let Some(end) = question_end {
        let mut resp = Vec::with_capacity(end);
        resp.extend_from_slice(&id);
        resp.push(flag2);
        resp.push(flag3);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..end]);
        resp
    } else {
        let mut resp = Vec::with_capacity(12);
        resp.extend_from_slice(&id);
        resp.push(flag2);
        resp.push(flag3);
        resp.extend_from_slice(&[0u8; 8]);
        resp
    }
}

fn extract_qname(msg: &[u8]) -> Option<String> {
    if msg.len() < 13 {
        return None;
    }
    let mut i = 12usize;
    let mut labels = Vec::new();
    while i < msg.len() {
        let len = msg[i] as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            break;
        }
        i += 1;
        if i + len > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[i..i + len]).ok()?;
        labels.push(label.to_lowercase());
        i += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn query_type(msg: &[u8]) -> Option<u16> {
    let end = question_section_end(msg, 12)?;
    if end < 4 {
        return None;
    }
    Some(u16::from_be_bytes([msg[end - 4], msg[end - 3]]))
}

fn build_fakeip_answer(query: &[u8], ip: std::net::IpAddr) -> Vec<u8> {
    let question_end = question_section_end(query, 12).unwrap_or(12);
    let mut resp = Vec::with_capacity(question_end + 28);
    resp.extend_from_slice(&query[..2]);
    resp.push(0x81); // QR RD
    resp.push(0x80); // RA
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    if question_end > 12 {
        resp.extend_from_slice(&query[12..question_end]);
    }
    resp.extend_from_slice(&[0xC0, 0x0C]);
    match ip {
        std::net::IpAddr::V4(v4) => {
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            resp.extend_from_slice(&28u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u32.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&v6.octets());
        }
    }
    resp
}
