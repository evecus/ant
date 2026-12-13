//! Relay of the eBPF datapath: consumes the transparent listeners inside
//! `antns` (see `listener.rs`) and carries every captured flow through the
//! Router to its outbound. Structured like silk's `relay.rs` and fully
//! independent of the TPROXY inbound (`inbound::tproxy`).
//!
//! TCP: an accepted connection's local address is the original destination
//! (`IP_TRANSPARENT` + sk_lookup). Port 53 is answered by ant's DNS module on
//! the accepted connection; everything else is decided by the Router, dialed
//! through the chosen outbound and relayed. The relay is bounded: it ends
//! when both directions finish, or when no byte moved for `tcp_idle`.
//!
//! UDP: datagrams carry their original destination (`IP_RECVORIGDSTADDR`).
//! One session task per (client, destination); replies are sent from a raw
//! socket inside `antns` whose source address is the original destination, so
//! `ant0` ingress restores the captured framing.

use super::maintenance::LiveFlows;
use super::maps::flow_key;
use super::sock::{recv_origdst, RawSockets};
use crate::app::router::{Outbound, Router};
use crate::app::sniffer;
use crate::app::sockopt::canonical;
use crate::inbound::target::{self, DialTarget};
use crate::outbound::{BoxedStream, OutboundManager};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskCx, Poll};
use std::time::Duration;
use tokio::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// Label in the connection table.
const INBOUND: &str = "ebpf";
/// Rule label for flows forced through an outbound by `cgroup-proxy` /
/// `user-proxy`.
const FORCED_RULE: &str = "FORCED-PROXY";
/// Rule label for flows routed by an IP rule the kernel already applied.
const IP_RULE: &str = "IP-RULE";
/// Idle time of a UDP session before it is torn down.
const UDP_IDLE: Duration = Duration::from_secs(60);
/// How long to wait for the client's first bytes when sniffing.
const SNIFF_TIMEOUT: Duration = Duration::from_millis(300);
/// DNS over TCP: how long to wait for the next query on an open connection.
const DNS_TCP_IDLE: Duration = Duration::from_secs(30);
/// Sessions one UDP listener socket may hold at once; further new flows are
/// dropped (their client retries) instead of growing without bound.
const MAX_UDP_SESSIONS: usize = 8192;
/// Datagrams queued per session before the receive loop starts dropping.
const UDP_QUEUE: usize = 64;

/// What the relay needs from the application.
#[derive(Clone)]
pub struct Ctx {
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundManager>,
    /// Port 53 is always answered by ant's DNS module (`ebpf.dns-hijack`).
    pub force_dns: bool,
    /// A TCP relay with no byte in either direction for this long is closed
    /// (0 = never).
    pub tcp_idle: Duration,
}

/// A flow the kernel assigned to a `cgroup-proxy` / `user-proxy` outbound:
/// the Router's `block` still wins.
/// Route a captured flow.
///
/// The kernel already applied the IP rules and recorded the outbound it
/// found (`VERDICT_OUT_BASE + i`). Without a domain (not sniffed, not a
/// fake-ip) nothing else can change that answer, so it is used as it is and
/// the Router is not consulted. With a domain, a domain rule listed before
/// that IP rule could win, so the Router decides in rule order, as before.
async fn route_flow(
    ctx: &Ctx,
    peer: SocketAddr,
    dest: SocketAddr,
    udp: bool,
    sniffed: Option<String>,
) -> DialTarget {
    let router = &ctx.router;
    if sniffed.is_none() && router.domain_for_fakeip(dest.ip()).is_none() {
        if let Some(o) = super::rule_outbound(peer, dest, udp) {
            tracing::debug!("{INBOUND} {dest} kernel rule -> {}", o.label());
            return DialTarget { outbound: o, addr: dest, host: None, rule: IP_RULE.into() };
        }
    }
    apply_forced(peer, dest, udp, target::decide(router, dest, sniffed).await)
}

fn apply_forced(peer: SocketAddr, dest: SocketAddr, udp: bool, mut t: DialTarget) -> DialTarget {
    if t.outbound != Outbound::Block {
        if let Some(o) = super::forced_outbound(peer, dest, udp) {
            tracing::debug!("{INBOUND} {dest} forced -> {}", o.label());
            t.outbound = o;
            t.rule = FORCED_RULE.into();
        }
    }
    t
}

// ───────────────────────────── TCP ─────────────────────────────

/// Accept loop of one transparent TCP listener.
pub async fn run_tcp(listener: TcpListener, live: LiveFlows, ctx: Ctx) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("ebpf accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = canonical(peer);
        // The janitor spares the kernel record of a flow while this guard
        // lives, so it must go away with the handler (finished, panicked or
        // aborted).
        let guard = stream.local_addr().ok().map(|orig| live.enter(flow_key(peer, canonical(orig), false)));
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(e) = handle_tcp(stream, peer, &ctx).await {
                tracing::debug!("ebpf tcp {peer}: {e:#}");
            }
        });
    }
}

async fn handle_tcp(stream: TcpStream, peer: SocketAddr, ctx: &Ctx) -> Result<()> {
    stream.set_nodelay(true)?;
    let dest = stream
        .local_addr()
        .map(canonical)
        .ok()
        .filter(|a| a.port() != 0)
        .context("no original destination")?;
    tracing::debug!("{INBOUND} tcp {peer} -> {dest}");
    let router = &ctx.router;

    // DNS over TCP is answered in place. It goes before sniffing: a DNS
    // message is neither TLS nor HTTP, so sniffing would only wait.
    if dest.port() == 53 && (ctx.force_dns || router.hijack_dns()) {
        tracing::debug!("{INBOUND} tcp hijack dns {peer} -> {dest}");
        return handle_tcp_dns(stream, router).await;
    }

    // Peek (without consuming) for a TLS SNI / HTTP Host, or for DNS on a
    // non-standard port when `dns.route-hijack` is on.
    let mut domain = None;
    if router.sniff() || router.hijack_dns() {
        let mut buf = vec![0u8; 2048];
        if let Ok(Ok(n)) = tokio::time::timeout(SNIFF_TIMEOUT, stream.peek(&mut buf)).await {
            let s = sniffer::sniff_tcp_ex(&buf[..n], router.sniff(), router.hijack_dns());
            if router.hijack_dns() && s.dns {
                tracing::debug!("{INBOUND} tcp hijack dns {peer} -> {dest}");
                return handle_tcp_dns(stream, router).await;
            }
            domain = s.domain;
        }
    }

    let target = route_flow(ctx, peer, dest, false, domain).await;
    if target.outbound == Outbound::Block {
        tracing::debug!("{INBOUND} tcp block {dest} ({:?})", target.host);
        return Ok(());
    }
    let conn = crate::app::stats::global().register(crate::app::stats::ConnectionInfo {
        peer,
        dest: target.addr,
        dest_host: target.host.clone(),
        network: "tcp",
        inbound: INBOUND,
        rule: target.rule.clone(),
        outbound: target.outbound.label(),
    });
    let dialer = ctx.outbounds.select(target.outbound).context("no dialer")?;
    let remote = dialer
        .dial_tcp(target.addr, target.host.as_deref())
        .await
        .with_context(|| format!("dial tcp {}", target.addr))?;
    let local: BoxedStream = Box::new(stream);
    conn.while_alive(relay(local, remote, ctx.tcp_idle)).await
}

/// DNS over TCP (RFC 7766): length-prefixed queries answered on the accepted
/// connection. Only the wait for the *next* query is bounded; a query being
/// resolved upstream is never interrupted.
async fn handle_tcp_dns(mut stream: TcpStream, router: &Router) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(DNS_TCP_IDLE, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e).context("dns/tcp read length"),
            Err(_) => return Ok(()), // idle: the client reconnects when needed
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            anyhow::bail!("dns/tcp invalid message length 0");
        }
        let mut query = vec![0u8; len];
        match stream.read_exact(&mut query).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e).context("dns/tcp read message"),
        }
        let resp = match crate::dns::answer_query(&query, router).await {
            Ok(r) => r,
            Err(e) => {
                // Closing is more honest than guessing at frame boundaries;
                // clients reconnect and retry.
                tracing::debug!("{INBOUND} dns/tcp query failed, closing: {e:#}");
                return Ok(());
            }
        };
        if resp.len() > u16::MAX as usize {
            anyhow::bail!("dns/tcp answer too large: {} bytes", resp.len());
        }
        stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
        stream.write_all(&resp).await?;
    }
}

/// Time of the last byte moved in either direction, shared by both streams of
/// a relay.
struct Activity {
    base: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self { base: Instant::now(), last_ms: AtomicU64::new(0) })
    }
    fn touch(&self) {
        self.last_ms.store(self.base.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn idle_for(&self) -> Duration {
        let now = self.base.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(self.last_ms.load(Ordering::Relaxed)))
    }
}

/// Stream wrapper that records activity.
struct Tracked<S> {
    inner: S,
    act: Arc<Activity>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.act.touch();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.act.touch();
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Copy both directions until both finish (a FIN only half-closes), or until
/// nothing moved for `idle`. A half-open flow whose peer vanished therefore
/// cannot hold its task, sockets and kernel record forever.
async fn relay(local: BoxedStream, remote: BoxedStream, idle: Duration) -> Result<()> {
    let act = Activity::new();
    act.touch();
    let mut a = Tracked { inner: local, act: act.clone() };
    let mut b = Tracked { inner: remote, act: act.clone() };
    let copy = tokio::io::copy_bidirectional(&mut a, &mut b);
    tokio::pin!(copy);
    loop {
        let wait = if idle.is_zero() { Duration::from_secs(3600) } else { idle.saturating_sub(act.idle_for()).max(Duration::from_millis(50)) };
        tokio::select! {
            r = &mut copy => return finish(r),
            _ = tokio::time::sleep(wait) => {
                if !idle.is_zero() && act.idle_for() >= idle {
                    tracing::debug!("{INBOUND} tcp relay idle for {}s, closing", idle.as_secs());
                    return Ok(());
                }
            }
        }
    }
}

fn finish(r: std::io::Result<(u64, u64)>) -> Result<()> {
    match r {
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

// ───────────────────────────── UDP ─────────────────────────────

struct Session {
    /// Distinguishes a session from a later one under the same key, so a
    /// finishing session never removes its successor.
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

type Sessions = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), Session>>>;

/// Receive loop of one transparent UDP socket. sk_lookup pins a flow to one
/// socket by 5-tuple hash, so each socket owns its session table.
pub async fn run_udp(sock: Arc<UdpSocket>, raw: Arc<RawSockets>, ctx: Ctx) -> Result<()> {
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let next_id = AtomicU64::new(1);
    let mut buf = vec![0u8; 65535];
    let mut dropped = 0u64;
    loop {
        let (n, peer, dest) = match recv_origdst(&sock, &mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("{INBOUND} udp recv: {e:#}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if dest.ip().is_multicast() || matches!(dest.ip(), std::net::IpAddr::V4(ip) if ip.is_broadcast()) {
            continue;
        }
        let mut data = buf[..n].to_vec();
        let key = (peer, dest);
        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let rx = {
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = map.get(&key) {
                match s.tx.try_send(data) {
                    Ok(()) => continue,
                    // Alive but slow: drop the datagram rather than thrash.
                    Err(mpsc::error::TrySendError::Full(_)) => continue,
                    // The session ended before it was removed: start a new one.
                    Err(mpsc::error::TrySendError::Closed(d)) => data = d,
                }
            }
            if map.len() >= MAX_UDP_SESSIONS && !map.contains_key(&key) {
                dropped += 1;
                if dropped == 1 || dropped % 1000 == 0 {
                    tracing::warn!("{INBOUND} udp: {MAX_UDP_SESSIONS} sessions open, dropped {dropped} new flows");
                }
                continue;
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
            let _ = tx.try_send(data);
            map.insert(key, Session { id, tx });
            rx
        };
        let (raw, ctx, sessions) = (raw.clone(), ctx.clone(), sessions.clone());
        tokio::spawn(async move {
            if let Err(e) = udp_session(raw, peer, dest, rx, &ctx).await {
                tracing::debug!("{INBOUND} udp session {peer} -> {dest}: {e:#}");
            }
            let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&(peer, dest)).map(|s| s.id) == Some(id) {
                map.remove(&(peer, dest));
            }
        });
    }
}

async fn udp_session(
    raw: Arc<RawSockets>,
    peer: SocketAddr,
    dest: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    ctx: &Ctx,
) -> Result<()> {
    let first = match rx.recv().await {
        Some(d) => d,
        None => return Ok(()),
    };
    let router = &ctx.router;
    let sniffed = sniffer::sniff_udp_ex(&first, router.sniff(), router.hijack_dns());
    if (dest.port() == 53 && (ctx.force_dns || router.hijack_dns())) || (router.hijack_dns() && sniffed.dns) {
        tracing::debug!("{INBOUND} udp hijack dns {peer} -> {dest}");
        return hijack_dns_udp(&raw, peer, dest, first, rx, router).await;
    }
    let is_quic = sniffed.quic;
    let target = route_flow(ctx, peer, dest, true, sniffed.domain).await;
    if target.outbound == Outbound::Block {
        tracing::debug!("{INBOUND} udp block {dest} ({:?})", target.host);
        // Swallow the client's datagrams until it gives up.
        while let Ok(Some(_)) = tokio::time::timeout(UDP_IDLE, rx.recv()).await {}
        return Ok(());
    }
    let conn = crate::app::stats::global().register(crate::app::stats::ConnectionInfo {
        peer,
        dest: target.addr,
        dest_host: target.host.clone(),
        network: if is_quic { "quic" } else { "udp" },
        inbound: INBOUND,
        rule: target.rule.clone(),
        outbound: target.outbound.label(),
    });
    let dialer = ctx.outbounds.select(target.outbound).context("no dialer")?;
    let sess = dialer
        .dial_udp(Some(peer))
        .await
        .with_context(|| format!("dial udp {}", target.addr))?;
    if let Err(e) = sess.send_to(&first, target.addr, target.host.as_deref()).await {
        tracing::debug!("{INBOUND} udp send first: {e}");
        return Ok(());
    }

    // The idle deadline only advances on real traffic, so an outbound that
    // keeps failing cannot keep a session alive.
    let mut deadline = tokio::time::Instant::now() + UDP_IDLE;
    loop {
        tokio::select! {
            pkt = rx.recv() => match pkt {
                Some(data) => {
                    if let Err(e) = sess.send_to(&data, target.addr, target.host.as_deref()).await {
                        tracing::debug!("{INBOUND} udp send: {e}");
                        break;
                    }
                    deadline = tokio::time::Instant::now() + UDP_IDLE;
                }
                None => break,
            },
            resp = sess.recv_from() => match resp {
                Ok((data, src)) => {
                    let reply_src = if src.is_ipv4() == peer.is_ipv4() { src } else { dest };
                    if let Err(e) = raw.send_from(&data, peer, reply_src) {
                        tracing::debug!("{INBOUND} udp reply: {e}");
                    }
                    deadline = tokio::time::Instant::now() + UDP_IDLE;
                }
                Err(e) => {
                    tracing::debug!("{INBOUND} udp recv remote: {e}");
                    break;
                }
            },
            _ = tokio::time::sleep_until(deadline) => break,
            _ = conn.cancelled() => break,
        }
    }
    Ok(())
}

/// Answer a client's DNS datagrams from ant's DNS module; the reply carries
/// the address the client sent to as its source.
async fn hijack_dns_udp(
    raw: &RawSockets,
    peer: SocketAddr,
    dest: SocketAddr,
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    router: &Router,
) -> Result<()> {
    let mut queries = vec![first];
    // Datagrams that arrive right behind the first one (A + AAAA pairs).
    while let Ok(Some(q)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        queries.push(q);
    }
    for query in queries {
        match crate::dns::answer_query(&query, router).await {
            Ok(resp) => {
                if let Err(e) = raw.send_from(&resp, peer, dest) {
                    tracing::debug!("{INBOUND} dns reply: {e}");
                }
            }
            Err(e) => tracing::debug!("{INBOUND} dns query: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn boxed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(s: S) -> BoxedStream {
        Box::new(s)
    }

    #[tokio::test(start_paused = true)]
    async fn silent_relay_is_closed_after_idle() {
        let (a, _a_peer) = duplex(64);
        let (b, _b_peer) = duplex(64);
        // Both peers stay open and silent: only the idle timer can end it.
        let r = tokio::time::timeout(Duration::from_secs(120), relay(boxed(a), boxed(b), Duration::from_secs(30))).await;
        assert!(matches!(r, Ok(Ok(()))), "relay should end by itself after the idle time");
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_keeps_relay_alive() {
        let (a, mut a_peer) = duplex(64);
        let (b, _b_peer) = duplex(64);
        let h = tokio::spawn(relay(boxed(a), boxed(b), Duration::from_secs(30)));
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_secs(20)).await;
            a_peer.write_all(b"x").await.unwrap();
        }
        assert!(!h.is_finished(), "relay with steady traffic must stay open");
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(h.is_finished(), "...and end once traffic stops");
    }

    #[tokio::test]
    async fn eof_on_both_sides_ends_relay() {
        let (a, a_peer) = duplex(64);
        let (b, b_peer) = duplex(64);
        let h = tokio::spawn(relay(boxed(a), boxed(b), Duration::from_secs(30)));
        drop(a_peer);
        drop(b_peer);
        assert!(h.await.unwrap().is_ok());
    }
}
