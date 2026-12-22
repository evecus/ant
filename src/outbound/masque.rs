//! Cloudflare WARP MASQUE（CONNECT-IP）出站，HTTP/3 主路径 + HTTP/2 回退。
//!
//! 协议对齐 mihomo `adapter/outbound/masque.go` + `transport/masque`
//! （其源自 usque 的 Go 实现）：
//!
//! **H3 主路径**：QUIC + HTTP/3，Extended CONNECT `:protocol=cf-connect-ip`，
//! IP 包经 H3 datagram（RFC 9297）承载，ROUTE_ADVERTISEMENT capsule 广告全段路由。
//!
//! **H2 回退**（QUIC 被墙/UDP 不通时自动启用）：TCP+TLS（ALPN h2），同一套
//! mTLS 自签证书 + 服务端公钥锁定。Cloudflare 的 H2 端点不开 RFC 8441
//! Extended CONNECT，用 plain CONNECT + `cf-connect-proto: cf-connect-ip` 头
//! 选择 connect-ip（对齐 warp-proxy `h2tunnel.rs` / mihomo `client_h2.go`）；
//! IP 包走 DATAGRAM capsule（type 0），capsule 值为裸 IP 包、不带 context id
//! （Cloudflare 非标 quirk）；不发 ROUTE_ADVERTISEMENT。
//!
//! 分层（与 wireguard.rs 完全同构，wire task 换成 masque 泵任务）：
//!
//! ```text
//! 应用 dial_tcp/dial_udp
//!   └─ wg_stack（smoltcp 用户态栈，把会话封装成 IP 包）
//!        └─ 本模块泵任务（IP 包 ⇄ H3 datagram / H2 capsule）
//!             └─ masque-h3 Extended CONNECT 隧道（H3）/ h2 plain CONNECT（H2）
//! ```
//!
//! H3 datagram 线上格式（RFC 9297 §4 / usque 实现）：
//! `varint(quarter_stream_id) || varint(context_id=0) || IP 包`
//! 其中 `quarter_stream_id = CONNECT 流 id / 4`。
//!
//! **防回环**：QUIC endpoint socket 与 wireguard 一致走
//! `app::sockopt::bind_udp`（SO_MARK / 物理网卡绑定），加密流量不回环进 TUN。
//!
//! 生命周期：首次 dial 惰性建隧道（QUIC + H3 + CONNECT + 路由广告），
//! 连接死掉（`conn.closed()`）后下一次 dial 自动重建；`TunnelHandle` 被
//! 替换 / 出站销毁时 Drop 关闭 endpoint，泵任务随之退出。

use super::masque_h3_quinn::Connection as H3QuinnConnection;
use super::wg_stack::{pick_default_ip, pick_local_ip, StackHandle, WgStack};
use super::{ring_client_builder, BoxedStream, OutboundDialer, UdpSession};
use crate::config::ProxyConfig;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use masque_h3::ext::Protocol;
use quinn::{Connection as QuinnConn, Endpoint, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use smoltcp::wire::IpCidr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};

/// Cloudflare MASQUE 默认 SNI（对齐 mihomo `masque.ConnectSNI`）。
const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
/// Cloudflare MASQUE 默认 CONNECT URI（对齐 mihomo `masque.ConnectURI`）。
const DEFAULT_URI: &str = "https://cloudflareaccess.com";
/// 隧道 MTU 默认值（对齐 mihomo masque：1280 = IPv6 最小链路 MTU）。
const DEFAULT_MTU: u32 = 1280;
/// QUIC 保活（对齐 mihomo KeepAlivePeriod 30s）。
const KEEP_ALIVE: Duration = Duration::from_secs(30);
/// QUIC 初始包尺寸（对齐 mihomo InitialPacketSize 1242，防中间路径小 MTU 黑洞）。
const INITIAL_PACKET_SIZE: u16 = 1242;
/// 隧道建立超时（QUIC 握手 + H3 + Extended CONNECT + 路由广告）。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 隧道建立失败后的重试冷却。
const RECONNECT_COOLDOWN: Duration = Duration::from_secs(1);
/// QUIC datagram 收发缓冲（hy2 同款：2 MiB 收 / 1 MiB 发）。
const DGRAM_RECV_BUF: usize = 2 * 1024 * 1024;
const DGRAM_SEND_BUF: usize = 1024 * 1024;
/// DATAGRAM capsule 类型（RFC 9297，H2 路径）。
const CAPSULE_DATAGRAM: u64 = 0x00;

// ── 密钥 / 证书 ──────────────────────────────────────────────────────────────

/// 解析 WARP 设备私钥：base64 DER，接受 SEC1（RFC 5915，usque 注册产物，
/// mihomo `x509.ParseECPrivateKey` 同源）或 PKCS#8。
/// 返回 PKCS#8 DER（rustls 客户端认证与 rcgen 都吃 PKCS#8）。
fn parse_private_key_b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    let der = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .context("masque: private-key base64 decode failed")?;
    let secret = p256::SecretKey::from_sec1_der(&der)
        .or_else(|_| p256::SecretKey::from_pkcs8_der(&der))
        .context("masque: private-key is not a P-256 SEC1/PKCS#8 DER key")?;
    let doc = secret
        .to_pkcs8_der()
        .context("masque: private-key pkcs8 encode")?;
    Ok(doc.as_bytes().to_vec())
}

/// 解析 endpoint 公钥：base64 SPKI DER（PKIX，mihomo `x509.ParsePKIXPublicKey`
/// 同源）。只留 EC 点位（BIT STRING 内容），锁定比较与证书编码细节解耦。
fn parse_pubkey_point_b64(s: &str) -> Result<Vec<u8>> {
    let der = base64_spki(s)?;
    // SPKI = SEQUENCE { SEQUENCE algorithm, BIT STRING subjectPublicKey }
    let (tag0, _full, content, _) = der_tlv(&der).context("masque: public-key SPKI malformed")?;
    if tag0 != 0x30 {
        bail!("masque: public-key SPKI not a SEQUENCE");
    }
    let (tag_alg, _f2, _alg_content, rest) =
        der_tlv(content).context("masque: public-key SPKI malformed")?;
    if tag_alg != 0x30 {
        bail!("masque: public-key SPKI algorithm not a SEQUENCE");
    }
    let (tag_bits, _f3, bits, _) = der_tlv(rest).context("masque: public-key SPKI malformed")?;
    if tag_bits != 0x03 {
        bail!("masque: public-key SPKI has no BIT STRING");
    }
    if bits.is_empty() {
        bail!("masque: public-key SPKI bit string empty");
    }
    // BIT STRING 首字节是 unused-bits 计数；EC 点位紧随其后。
    Ok(bits[1..].to_vec())
}

fn base64_spki(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .context("masque: public-key base64 decode failed")
}

/// 最小 DER 解析：返回 (tag, 完整 TLV 字节, 内容, 剩余)。
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn der_tlv(buf: &[u8]) -> Option<Tlv<'_>> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    let (len, header) = match buf[1] {
        l if l & 0x80 == 0 => (l as usize, 2),
        0x81 if buf.len() >= 3 => (buf[2] as usize, 3),
        0x82 if buf.len() >= 4 => (((buf[2] as usize) << 8) | buf[3] as usize, 4),
        _ => return None, // 不支持 >64KB 或非标准长度
    };
    if buf.len() < header + len {
        return None;
    }
    Some((
        tag,
        &buf[..header + len],
        &buf[header..header + len],
        &buf[header + len..],
    ))
}

/// 从 X.509 证书 DER 中提取 SubjectPublicKeyInfo 的 EC 点位。
/// 结构：Certificate → tbsCertificate → … → SubjectPublicKeyInfo → BIT STRING。
fn cert_pubkey_point(cert: &CertificateDer<'_>) -> Result<Vec<u8>> {
    let der = cert.as_ref();
    // Certificate → tbsCertificate → … → SubjectPublicKeyInfo → BIT STRING。
    let (_tag, _full, cert_content, _) = der_tlv(der).context("masque: peer cert malformed")?;
    let tbs_tlv = der_tlv(cert_content)
        .filter(|(t, _, _, _)| *t == 0x30)
        .context("masque: peer cert tbs missing")?
        .1;
    let (_t, _f, tbs_content, _r) = der_tlv(tbs_tlv).context("masque: peer cert tbs malformed")?;
    // 顺序遍历 tbs 的顶层 TLV：[0] version、INTEGER serial、SEQUENCE sigAlg、
    // SEQUENCE issuer、SEQUENCE validity、SEQUENCE subject、SEQUENCE spki。
    // SPKI 判定：内容里带 BIT STRING 的那个 SEQUENCE。
    let mut cur = tbs_content;
    let mut spki_der: Option<&[u8]> = None;
    while let Some((tag, full, _, rest)) = der_tlv(cur) {
        cur = rest;
        if tag != 0x30 {
            continue; // 跳过 [0] version 与 INTEGER serial
        }
        let Some((_, _, inner, _)) = der_tlv(full) else {
            break;
        };
        let mut probe = inner;
        let mut has_bits = false;
        while let Some((t2, _, _, r2)) = der_tlv(probe) {
            if t2 == 0x03 {
                has_bits = true;
                break;
            }
            probe = r2;
        }
        if has_bits {
            spki_der = Some(full);
            break;
        }
    }
    let spki = spki_der.context("masque: peer cert has no SubjectPublicKeyInfo")?;
    let (_t, _f, content, _) = der_tlv(spki).context("masque: peer cert spki malformed")?;
    let (_t2, _f2, _alg, rest) = der_tlv(content).context("masque: peer cert spki malformed")?;
    let (_t3, _f3, bits, _) = der_tlv(rest).context("masque: peer cert spki malformed")?;
    if bits.is_empty() {
        bail!("masque: peer cert spki bit string empty");
    }
    Ok(bits[1..].to_vec())
}

/// 生成 mTLS 客户端自签证书（P-256）。Cloudflare 只校验证书公钥 ==
/// 注册的设备公钥，证书本身内容无关紧要（对齐 mihomo GenerateCert）。
fn generate_client_cert(pkcs8_der: &[u8]) -> Result<CertificateDer<'static>> {
    let key = rcgen::KeyPair::try_from(pkcs8_der).context("masque: import key into rcgen")?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .context("masque: cert params")?;
    // 远端不校验有效期；固定区间容忍本机时钟偏移（对齐 warp-proxy 回拨 1h 的意图）。
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2033, 12, 31);
    let cert = params
        .self_signed(&key)
        .context("masque: self-sign cert")?;
    Ok(CertificateDer::from(cert.der().to_vec()))
}

/// 服务端证书校验：跳过链校验，锁服务端公钥（SPKI EC 点位比对）。
/// 对齐 mihomo `PrepareTlsConfig`：SNI 不是真实端点名，CA 校验无意义。
#[derive(Debug)]
struct PinServerKey {
    expected_point: Vec<u8>,
    skip: bool,
}

impl ServerCertVerifier for PinServerKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if self.skip {
            return Ok(ServerCertVerified::assertion());
        }
        let point = cert_pubkey_point(end_entity).map_err(|e| {
            TlsError::General(format!("masque: peer cert parse: {e}"))
        })?;
        if point == self.expected_point {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "masque: remote endpoint has a different public key than what we trust".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── 出站 ─────────────────────────────────────────────────────────────────────

/// 静态参数（`new` 时解析，fail-fast）。
/// 隧道承载协议：H3 主路径 / H2 回退。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Transport {
    H3,
    H2,
}

struct Params {
    /// 已解析的 endpoint 地址。
    server: SocketAddr,
    /// TLS SNI（也是 QUIC server name）。
    sni: String,
    /// Extended CONNECT URI（URI 模板，Cloudflare 无变量，原样使用）。
    uri: String,
    /// 承载协议：None = 自动（H3 失败回退 H2）；Some = 强制指定。
    network: Option<Transport>,
    mtu: u32,
    cidrs: Vec<IpCidr>,
    local_v4: Option<IpAddr>,
    local_v6: Option<IpAddr>,
    client_cert: CertificateDer<'static>,
    client_key: PrivatePkcs8KeyDer<'static>,
    /// endpoint 公钥点位（锁定比较用）。
    pinned_point: Vec<u8>,
    skip_cert_verify: bool,
}

pub struct MasqueOutbound {
    tag: String,
    params: Arc<Params>,
    state: AsyncMutex<TunnelState>,
}

struct TunnelState {
    tunnel: Option<Arc<TunnelHandle>>,
    last_fail: Option<Instant>,
    /// 回退后记住的承载协议（H3 失败过一次就沿用 H2）。
    preferred: Option<Transport>,
}

/// 一条活隧道。
struct TunnelHandle {
    stack: StackHandle,
    dead: watch::Receiver<bool>,
    closer: TunnelCloser,
    /// H3 的 CONNECT 请求流。必须持有到隧道生命周期结束——drop 会向服务端
    /// 发 STOP_SENDING + finish，Cloudflare 视为隧道结束并关闭整个连接。
    _h3_stream: Option<H3RequestStream>,
    /// H3 的 SendRequest 句柄。drop 会触发 h3 驱动优雅关闭连接
    /// （"Connection closed by client"），同样必须持有。
    _h3_send_request: Option<masque_h3::client::SendRequest<super::masque_h3_quinn::OpenStreams, Bytes>>,
}

/// H3 CONNECT 请求流的具体类型（masque-h3 + quinn 适配器 + Bytes 缓冲）。
type H3RequestStream = masque_h3::client::RequestStream<super::masque_h3_quinn::BidiStream<Bytes>, Bytes>;

enum TunnelCloser {
    /// H3：关闭 QUIC endpoint，泵任务随之退出。
    H3(Endpoint),
    /// H2：abort h2 连接驱动 / 读写泵任务，TLS 流随任务 drop 而关闭。
    H2(Vec<tokio::task::AbortHandle>),
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        match &self.closer {
            TunnelCloser::H3(ep) => {
                ep.close(quinn::VarInt::from_u32(0), b"masque outbound dropped")
            }
            TunnelCloser::H2(tasks) => {
                for t in tasks {
                    t.abort();
                }
            }
        }
    }
}

impl MasqueOutbound {
    pub async fn new(cfg: &ProxyConfig) -> Result<Self> {
        let tag = cfg.name.clone();

        let private_b64 = cfg
            .private_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .context("masque: private-key missing")?;
        let pkcs8 = parse_private_key_b64(private_b64)?;
        let pinned_point = parse_pubkey_point_b64(
            cfg.peer_public_key
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .context("masque: peer-public-key missing (endpoint SPKI, base64)")?,
        )?;
        let client_cert = generate_client_cert(&pkcs8)?;
        let client_key = PrivatePkcs8KeyDer::from(pkcs8);

        // 本机隧道地址：接受带前缀（`10.7.0.2/32`，mihomo `ip`）与裸 IP（mihomo
        // `ip`/`ipv6` 不带前缀时自动补 /32、/128）。
        if cfg.local_address.is_empty() {
            bail!("masque: local-address missing (device tunnel ip/ipv6)");
        }
        let mut cidrs: Vec<IpCidr> = Vec::new();
        let mut local_v4 = None;
        let mut local_v6 = None;
        for s in &cfg.local_address {
            let s = s.trim();
            let (addr, plen) = match s.parse::<ipnet::IpNet>() {
                Ok(net) => (net.addr(), net.prefix_len()),
                Err(_) => {
                    let ip: IpAddr = s
                        .parse()
                        .with_context(|| format!("masque: local-address `{s}`"))?;
                    (ip, if ip.is_ipv4() { 32 } else { 128 })
                }
            };
            cidrs.push(IpCidr::new(smoltcp::wire::IpAddress::from(addr), plen));
            match addr {
                IpAddr::V4(ip) => {
                    local_v4.get_or_insert(IpAddr::V4(ip));
                }
                IpAddr::V6(ip) => {
                    local_v6.get_or_insert(IpAddr::V6(ip));
                }
            }
        }

        let mtu = cfg.wg_mtu.unwrap_or(DEFAULT_MTU);
        let sni = cfg
            .sni
            .clone()
            .unwrap_or_else(|| DEFAULT_SNI.to_string());
        let uri = cfg
            .masque_uri
            .clone()
            .unwrap_or_else(|| DEFAULT_URI.to_string());
        // network: 未配置 / h3 / auto = 自动（H3 失败回退 H2）；h2 = 强制 H2。
        let network = match cfg.masque_network.as_deref().map(str::trim) {
            None | Some("") | Some("h3") | Some("auto") => None,
            Some("h2") => Some(Transport::H2),
            Some(other) => bail!("masque: unknown network `{other}` (h3/h2/auto)"),
        };
        let server = super::anytls::resolve_server(&cfg.server, cfg.port)
            .await
            .context("masque: resolve endpoint")?;

        tracing::info!(
            "proxy node `{tag}` (masque) ready (mtu={mtu}, keepalive={}s)",
            KEEP_ALIVE.as_secs()
        );
        Ok(Self {
            tag,
            params: Arc::new(Params {
                server,
                sni,
                uri,
                network,
                mtu,
                cidrs,
                local_v4,
                local_v6,
                client_cert,
                client_key,
                pinned_point,
                skip_cert_verify: cfg.skip_cert_verify,
            }),
            state: AsyncMutex::new(TunnelState {
                tunnel: None,
                last_fail: None,
                preferred: None,
            }),
        })
    }

    /// 取活隧道；死了 / 冷却过了就重建（对齐 mihomo `run()` 的 sync.Once + 重建）。
    async fn ensure_tunnel(&self) -> Result<Arc<TunnelHandle>> {
        let mut st = self.state.lock().await;
        if let Some(ref h) = st.tunnel {
            if !*h.dead.borrow() {
                return Ok(h.clone());
            }
        }
        if let Some(when) = st.last_fail {
            let left = RECONNECT_COOLDOWN.saturating_sub(when.elapsed());
            if !left.is_zero() {
                bail!(
                    "masque: tunnel reconnect cooldown ({:?} left)",
                    left
                );
            }
        }
        // 承载协议选择：上次回退成功则沿用；否则用配置（默认自动 = H3 先试）。
        let configured = self.params.network.unwrap_or(Transport::H3);
        let mut transport = st.preferred.unwrap_or(configured);
        let mut res = connect_tunnel(&self.params, transport).await;
        // H3 失败且配置允许 → 自动回退 H2（QUIC 被墙 / UDP 不通的网络）。
        if let Err(e) = &res {
            if transport == Transport::H3 && self.params.network.is_none() {
                tracing::warn!(
                    tag = %self.tag,
                    "masque: h3 tunnel failed ({e:#}); falling back to h2"
                );
                transport = Transport::H2;
                st.preferred = Some(Transport::H2);
                res = connect_tunnel(&self.params, transport).await;
            }
        }
        match res {
            Ok(h) => {
                st.last_fail = None;
                st.tunnel = Some(Arc::new(h));
                Ok(st.tunnel.as_ref().unwrap().clone())
            }
            Err(e) => {
                st.last_fail = Some(Instant::now());
                st.tunnel = None;
                Err(e)
            }
        }
    }
}

// ── 隧道建立 ─────────────────────────────────────────────────────────────────

async fn connect_tunnel(p: &Params, transport: Transport) -> Result<TunnelHandle> {
    match transport {
        Transport::H3 => connect_tunnel_h3(p).await,
        Transport::H2 => connect_tunnel_h2(p).await,
    }
}

/// TLS 客户端配置（H3 与 H2 共用）：mTLS 自签客户端证书 + 服务端公钥锁定。
fn tls_client_config(p: &Params, alpn: &[&[u8]]) -> Result<rustls::ClientConfig> {
    let mut crypto = ring_client_builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinServerKey {
            expected_point: p.pinned_point.clone(),
            skip: p.skip_cert_verify,
        }))
        .with_client_auth_cert(
            vec![p.client_cert.clone()],
            PrivateKeyDer::Pkcs8(p.client_key.clone_key()),
        )
        .context("masque: tls config")?;
    crypto.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    crypto.enable_sni = true;
    Ok(crypto)
}

/// wg_stack 用户态栈 + 网关地址（H3 与 H2 共用）。
fn spawn_stack(
    p: &Params,
) -> (
    StackHandle,
    mpsc::Receiver<Vec<u8>>,
    mpsc::UnboundedSender<Vec<u8>>,
) {
    let v4_gw = p.local_v4.map(|ip| match ip {
        IpAddr::V4(v) => Ipv4Addr::from(u32::from(v).wrapping_add(1)),
        _ => unreachable!(),
    });
    let v6_gw = p.local_v6.map(|ip| match ip {
        IpAddr::V6(v) => Ipv6Addr::from(u128::from(v).wrapping_add(1)),
        _ => unreachable!(),
    });
    WgStack::spawn(p.mtu, &p.cidrs, v4_gw, v6_gw)
}

/// H3 主路径：QUIC + Extended CONNECT + 路由广告 + datagram 泵。
async fn connect_tunnel_h3(p: &Params) -> Result<TunnelHandle> {
    // endpoint socket：sockopt::bind_udp 防回环（SO_MARK / 物理网卡绑定）。
    let bind: SocketAddr = if p.server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let udp = crate::app::sockopt::bind_udp(bind)
        .await
        .context("masque: bind endpoint udp socket")?;
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        udp.into_std().context("masque: into std socket")?,
        Arc::new(quinn::TokioRuntime),
    )
    .context("masque: create endpoint")?;

    let crypto = tls_client_config(p, &[b"h3"])?;

    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DGRAM_RECV_BUF));
    transport.datagram_send_buffer_size(DGRAM_SEND_BUF);
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    transport.max_idle_timeout(Some(quinn::VarInt::from_u32(90_000).into()));
    transport.initial_mtu(INITIAL_PACKET_SIZE);
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .context("masque: quic client config")?,
    ));
    client_config.transport_config(Arc::new(transport));

    let conn: QuinnConn = tokio::time::timeout(
        CONNECT_TIMEOUT,
        async {
            let connecting = endpoint
                .connect_with(client_config, p.server, &p.sni)
                .map_err(|e| anyhow::anyhow!("masque: connect: {e}"))?;
            connecting
                .await
                .map_err(|e| anyhow::anyhow!("masque: quic handshake: {e}"))
        },
    )
    .await
    .map_err(|_| anyhow::anyhow!("masque: quic handshake timeout"))??;

    // H3：datagram + Extended CONNECT，驱动任务后台泵。
    let (mut driver, mut send_request) = masque_h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(H3QuinnConnection::new(conn.clone()))
        .await
        .context("masque: h3 connect")?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // Extended CONNECT :protocol=cf-connect-ip（对齐 mihomo dialEx）。
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(p.uri.as_str())
        .header("capsule-protocol", "?1")
        .header("user-agent", "")
        .extension(Protocol::CF_CONNECT_IP)
        .body(())
        .expect("static request");
    let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, send_request.send_request(req))
        .await
        .context("masque: extended connect timeout")?
        .context("masque: send extended connect")?;
    let resp = tokio::time::timeout(CONNECT_TIMEOUT, stream.recv_response())
        .await
        .context("masque: read response timeout")?
        .context("masque: read response")?;
    if !resp.status().is_success() {
        bail!("masque: extended connect failed with {}", resp.status());
    }
    let quarter_stream_id = stream.id().into_inner() / 4;
    tracing::debug!(quarter_stream_id, "masque: connect-ip tunnel established");

    // ROUTE_ADVERTISEMENT capsule：广告 0.0.0.0–255.255.255.255 与 IPv6 全段
    // （对齐 mihomo AdvertiseRoute；RFC 9484，capsule 走 CONNECT 流 body）。
    stream
        .send_data(route_advertisement_capsule())
        .await
        .context("masque: send route advertisement")?;

    // 用户态 TCP/IP 栈 + datagram 泵。
    let (stack, tx_rx, rx_tx) = spawn_stack(p);

    let (dead_tx, dead_rx) = watch::channel(false);
    let watch_conn = conn.clone();
    let dead_tx_watch = dead_tx.clone();
    tokio::spawn(async move {
        // 连接关闭 → 标记死亡，下一次 dial 重建。
        let _ = watch_conn.closed().await;
        let _ = dead_tx_watch.send(true);
    });

    let pump_conn = conn.clone();
    tokio::spawn(pump_task(
        pump_conn,
        quarter_stream_id,
        tx_rx,
        rx_tx,
        stack.clone(),
        dead_tx.clone(),
    ));

    Ok(TunnelHandle {
        closer: TunnelCloser::H3(endpoint),
        stack,
        dead: dead_rx,
        _h3_stream: Some(stream),
        _h3_send_request: Some(send_request),
    })
}

/// H2 回退路径：TCP + TLS（ALPN h2）+ plain CONNECT + DATAGRAM capsule 泵。
///
/// Cloudflare 的 H2 端点不开 RFC 8441 Extended CONNECT（对齐 warp-proxy
/// `h2tunnel.rs` 的实测注释），用 plain CONNECT 到 authority + `cf-connect-proto`
/// 头选择 connect-ip；capsule 值为裸 IP 包（无 context id），不发路由广告。
async fn connect_tunnel_h2(p: &Params) -> Result<TunnelHandle> {
    // TCP：sockopt::connect_tcp 防回环。
    let tcp = crate::app::sockopt::connect_tcp(p.server)
        .await
        .context("masque: h2 tcp dial")?;
    tcp.set_nodelay(true).ok();
    let tls_cfg = tls_client_config(p, &[b"h2"])?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let server_name =
        ServerName::try_from(p.sni.clone()).context("masque: h2 server name")?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("masque: h2 tls handshake timeout"))?
        .context("masque: h2 tls handshake")?;

    let (mut send_req, connection) =
        h2::client::handshake(tls).await.context("masque: h2 handshake")?;
    let (dead_tx, dead_rx) = watch::channel(false);
    let dead_tx_watch = dead_tx.clone();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
        let _ = dead_tx_watch.send(true);
    });

    // plain CONNECT（非 RFC 8441）：cf-connect-proto 头选 connect-ip。
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(p.uri.as_str())
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("capsule-protocol", "?1")
        .body(())
        .expect("static request");
    let (resp_fut, send_stream) = send_req
        .send_request(req, false)
        .context("masque: h2 send connect")?;
    let resp = tokio::time::timeout(CONNECT_TIMEOUT, resp_fut)
        .await
        .map_err(|_| anyhow::anyhow!("masque: h2 connect response timeout"))?
        .context("masque: h2 connect response")?;
    if !resp.status().is_success() {
        bail!("masque: h2 connect failed with {}", resp.status());
    }
    let recv_stream = resp.into_body();
    tracing::debug!("masque: h2 connect-ip tunnel established");

    // 用户态 TCP/IP 栈 + capsule 泵。
    let (stack, mut tx_rx, rx_tx) = spawn_stack(p);

    // 栈 → H2：出向 IP 包整理（TTL/HopLimit -1 + IPv4 校验和）后交写泵。
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let stack_pump = tokio::spawn(async move {
        while let Some(pkt) = tx_rx.recv().await {
            match fixup_outbound_ip(&pkt) {
                Some(fixed) => {
                    if out_tx.send(fixed).is_err() {
                        break;
                    }
                }
                None => continue, // TTL 耗尽等，丢弃
            }
        }
    });

    // 栈 ← H2：解析 DATAGRAM capsule，回灌 IP 包。
    let reader = tokio::spawn(h2_reader_loop(recv_stream, rx_tx, stack.clone(), dead_tx.clone()));
    // 栈 → H2 写泵：capsule 封帧 + HTTP/2 流控。
    let writer = tokio::spawn(h2_writer_loop(send_stream, out_rx));

    Ok(TunnelHandle {
        closer: TunnelCloser::H2(vec![driver.abort_handle(), stack_pump.abort_handle(), reader.abort_handle(), writer.abort_handle()]),
        stack,
        dead: dead_rx,
        _h3_stream: None,
        _h3_send_request: None,
    })
}

/// H2 capsule 读泵：DATA 帧重组 capsule（跨帧边界），每个 DATAGRAM capsule
/// （type 0，值 = 裸 IP 包）送进栈。
async fn h2_reader_loop(
    mut recv: h2::RecvStream,
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    stack: StackHandle,
    dead_tx: watch::Sender<bool>,
) {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = recv.data().await {
        let data = match chunk {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!("masque: h2 read: {e}");
                break;
            }
        };
        // 归还流控额度，否则对端会停止发送。
        let _ = recv.flow_control().release_capacity(data.len());
        buf.extend_from_slice(&data);
        while let Some((ctype, voff, total)) = parse_capsule(&buf) {
            if ctype == CAPSULE_DATAGRAM && rx_tx.send(buf[voff..total].to_vec()).is_err() {
                break; // 栈已关闭
            }
            buf.drain(..total);
            stack.nudge();
        }
    }
    let _ = dead_tx.send(true);
    tracing::debug!("masque: h2 reader exit");
}

/// H2 capsule 写泵：把整理好的 IP 包按 DATAGRAM capsule 封帧写出，
/// 遵守 HTTP/2 流控（reserve_capacity + poll_capacity）。
async fn h2_writer_loop(
    mut send: h2::SendStream<Bytes>,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    while let Some(pkt) = out_rx.recv().await {
        let cap = capsule_datagram(&pkt);
        send.reserve_capacity(cap.len());
        while send.capacity() < cap.len() {
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                _ => return, // 流 / 连接已关闭
            }
        }
        if send.send_data(cap, false).is_err() {
            return;
        }
    }
    tracing::debug!("masque: h2 writer exit");
}

/// datagram 泵：栈 IP 包 ⇄ QUIC datagram（RFC 9297 H3 datagram 帧格式）。
async fn pump_task(
    conn: QuinnConn,
    quarter_stream_id: u64,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    stack: StackHandle,
    dead_tx: watch::Sender<bool>,
) {
    loop {
        tokio::select! {
            r = conn.read_datagram() => match r {
                Ok(dg) => {
                    tracing::trace!(len = dg.len(), "masque: datagram in");
                    // varint(quarter_stream_id) || varint(context_id) || payload
                    let Some((qsid, n)) = read_varint(&dg) else { continue };
                    let _ = qsid; // 服务端回包带同一个 quarter_stream_id，直接跳过
                    let rest = &dg[n..];
                    let Some((ctx, m)) = read_varint(rest) else { continue };
                    if ctx != 0 {
                        continue; // 只支持 IP 载荷（context 0）
                    }
                    if rx_tx.send(rest[m..].to_vec()).is_err() {
                        break; // 栈已关闭
                    }
                    stack.nudge();
                }
                Err(e) => {
                    tracing::debug!("masque: read datagram: {e}");
                    break;
                }
            },
            pkt = tx_rx.recv() => {
                let Some(pkt) = pkt else {
                    break; // 栈关闭（出站生命周期结束）
                };
                let Some(frame) = compose_datagram(quarter_stream_id, &pkt) else {
                    continue; // TTL 耗尽等，丢弃
                };
                tracing::trace!(len = pkt.len(), "masque: datagram out");
                if let Err(e) = conn.send_datagram(frame) {
                    tracing::debug!("masque: send datagram: {e}");
                }
            }
        }
    }
    let _ = dead_tx.send(true);
    tracing::debug!("masque: pump task exit");
}

/// QUIC varint 编码（RFC 9000 §16）。
fn put_varint(buf: &mut BytesMut, v: u64) {
    if v < 1 << 6 {
        buf.put_u8(v as u8);
    } else if v < 1 << 14 {
        buf.put_u16(0x4000 | v as u16);
    } else if v < 1 << 30 {
        buf.put_u32(0x8000_0000 | v as u32);
    } else {
        buf.put_u64(0xC000_0000_0000_0000 | v);
    }
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let (v, len) = match buf[0] >> 6 {
        0 => ((buf[0] & 0x3F) as u64, 1),
        1 if buf.len() >= 2 => {
            (((buf[0] as u64 & 0x3F) << 8) | buf[1] as u64, 2)
        }
        2 if buf.len() >= 4 => {
            (((buf[0] as u64 & 0x3F) << 24)
                | ((buf[1] as u64) << 16)
                | ((buf[2] as u64) << 8)
                | buf[3] as u64, 4)
        }
        3 if buf.len() >= 8 => {
            let mut v = (buf[0] as u64 & 0x3F) << 56;
            for (i, b) in buf.iter().enumerate().take(8).skip(1) {
                v |= (*b as u64) << (8 * (7 - i));
            }
            (v, 8)
        }
        _ => return None,
    };
    Some((v, len))
}

/// 栈 IP 包 → H3 datagram 帧：
/// `varint(quarter_stream_id) || varint(context_id=0) || IP 包`。
/// 出向包 TTL/HopLimit -1 并重算 IPv4 头校验和（对齐 mihomo composeDatagram）。
/// 出向 IP 包整理：校验版本 / 最小长度，TTL / HopLimit -1，IPv4 重算校验和。
/// 无法代理的包返回 None（丢弃，对齐 mihomo `composeDatagram`）。
fn fixup_outbound_ip(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ttl = pkt[8];
            if ttl <= 1 {
                tracing::debug!("masque: datagram TTL too small, dropped");
                return None;
            }
            let mut hdr = pkt[..20].to_vec();
            hdr[8] -= 1;
            let sum = ipv4_checksum(&hdr);
            hdr[10] = (sum >> 8) as u8;
            hdr[11] = (sum & 0xFF) as u8;
            let mut out = Vec::with_capacity(pkt.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&pkt[20..]);
            Some(out)
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            if pkt[7] <= 1 {
                tracing::debug!("masque: datagram HopLimit too small, dropped");
                return None;
            }
            let mut out = pkt.to_vec();
            out[7] -= 1;
            Some(out)
        }
        _ => {
            tracing::debug!("masque: unknown IP version, dropped");
            None
        }
    }
}

/// H3 datagram 帧（RFC 9297 §4）：`varint(quarter_stream_id) || varint(0) || IP 包`。
fn compose_datagram(qsid: u64, pkt: &[u8]) -> Option<Bytes> {
    let fixed = fixup_outbound_ip(pkt)?;
    let mut out = BytesMut::with_capacity(2 + 9 + fixed.len());
    put_varint(&mut out, qsid);
    put_varint(&mut out, 0);
    out.extend_from_slice(&fixed);
    Some(out.freeze())
}

/// H2 DATAGRAM capsule（RFC 9297 over H2）：`varint(0x00) || varint(len) || IP 包`。
/// Cloudflare quirk：capsule 值是裸 IP 包，不带 context id（对齐 warp-proxy
/// `h2tunnel.rs` 与 mihomo connect-ip-go fork 的 `SendDatagram`）。
fn capsule_datagram(pkt: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(2 + 9 + pkt.len());
    put_varint(&mut out, CAPSULE_DATAGRAM);
    put_varint(&mut out, pkt.len() as u64);
    out.extend_from_slice(pkt);
    out.freeze()
}

/// 解析 capsule 头：返回 (type, 值偏移, 总长)；数据未到齐返回 None。
fn parse_capsule(buf: &[u8]) -> Option<(u64, usize, usize)> {
    let (ctype, n) = read_varint(buf)?;
    let (clen, m) = read_varint(&buf[n..])?;
    let header = n + m;
    let clen = usize::try_from(clen).ok()?;
    if buf.len() < header + clen {
        return None;
    }
    Some((ctype, header, header + clen))
}

/// IPv4 头校验和（16 位反码求和；校验和字段本身按 0 参与）。
fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < hdr.len() {
        let lo = if i == 10 { 0 } else { hdr[i + 1] as u32 };
        let hi = if i == 10 { 0 } else { hdr[i] as u32 };
        sum += (hi << 8) + lo;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// ROUTE_ADVERTISEMENT capsule（RFC 9484 §7.6，type 0x03）：
/// 两段全范围路由（IPv4 + IPv6），协议 0 = 全部。
/// payload：每段 = 1 字节版本 + 起始 IP + 结束 IP + 1 字节协议。
fn route_advertisement_capsule() -> Bytes {
    const PAYLOAD_LEN: usize = (1 + 4 + 4 + 1) + (1 + 16 + 16 + 1); // 44
    let mut payload = [0u8; PAYLOAD_LEN];
    // IPv4 段：0.0.0.0 – 255.255.255.255
    payload[0] = 4;
    payload[1..5].copy_from_slice(&[0, 0, 0, 0]);
    payload[5..9].copy_from_slice(&[255, 255, 255, 255]);
    payload[9] = 0; // all protocols
    // IPv6 段：:: – ffff:…:ffff
    payload[10] = 6;
    payload[11..27].fill(0);
    payload[27..43].fill(0xFF);
    payload[43] = 0;
    let mut buf = BytesMut::new();
    put_varint(&mut buf, 3); // ROUTE_ADVERTISEMENT
    put_varint(&mut buf, payload.len() as u64);
    buf.extend_from_slice(&payload);
    buf.freeze()
}

// ── OutboundDialer ───────────────────────────────────────────────────────────

#[async_trait]
impl OutboundDialer for MasqueOutbound {
    async fn dial_tcp(&self, addr: SocketAddr, host_hint: Option<&str>) -> Result<BoxedStream> {
        // 隧道内跑的是真实 IP 包：inbound 传入的"未解析"占位（0.0.0.0/::）
        // 必须在此解析为真实地址。走 ant DNS 模块（按 route 选 upstream + 经
        // 节点拨号 DoH），避免本地系统 DNS 污染导致 google/youtube 等域名解析错误。
        //
        // 关键：解析必须在 ensure_tunnel() 之前。走代理的域名会经本节点拨号 DoH
        // （目标 1.1.1.1:443 为 IP，不会再次触发域名解析），内层 dial 会建隧道；
        // 若先拿 state 锁再解析，内层 ensure_tunnel 会重入同一把锁而死锁。
        let addr = if addr.ip().is_unspecified() {
            let host =
                host_hint.context("masque: dial target has neither IP nor host hint")?;
            crate::dns::resolve_host_for_dial(host, addr.port())
                .await
                .context("masque: resolve dial host")?
        } else {
            addr
        };
        let handle = self.ensure_tunnel().await?;
        let local_ip = pick_local_ip(self.params.local_v4, self.params.local_v6, addr.ip())?;
        let stream = handle
            .stack
            .connect_tcp(SocketAddr::new(local_ip, 0), addr)
            .await
            .inspect_err(|e| tracing::debug!(tag = %self.tag, "masque: connect_tcp {addr} failed: {e}"))?;
        tracing::debug!(
            tag = %self.tag,
            "masque tcp dial {addr} via {local_ip} established"
        );
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, _local_hint: Option<SocketAddr>) -> Result<Box<dyn UdpSession>> {
        let handle = self.ensure_tunnel().await?;
        let local_ip = pick_default_ip(self.params.local_v4, self.params.local_v6)?;
        let session = handle.stack.bind_udp(SocketAddr::new(local_ip, 0)).await?;
        Ok(Box::new(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实 Cloudflare MASQUE 服务端 leaf 证书（2026-12 实测抓取）。
    /// 回归：cert_pubkey_point 必须深入 tbsCertificate 内部找 SPKI，
    /// 不能只扫证书顶层（顶层只有 tbs/sigAlg 两个 SEQUENCE）。
    const SERVER_CERT_B64: &str = "MIICPzCCAcWgAwIBAgIUc2dOs+UVA8fE6UO4F/QWdHT8JoEwCgYIKoZIzj0EAwMwTjELMAkGA1UEBhMCVVMxGTAXBgNVBAoMEENsb3VkZmxhcmUsIEluYy4xJDAiBgNVBAMMGzIwMjQtMDItMjcgU2VsZi1TaWduZWQgUm9vdDAeFw0yNjAxMjYxMDQ1MDZaFw0yNzAyMjYxMDQ1MDZaMCYxJDAiBgNVBAMMG21hc3F1ZS5jbG91ZGZsYXJlY2xpZW50LmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCGlOzE6CZvTSqfGHxsUeq/v4eJnBu0sSPLbFvDkdQObb/8ws1WwkUYdrfO/5MZz+pQMtJZK+6mMLvqMfpN3a+ujgagwgaUwHQYDVR0OBBYEFMv1d+q9sqfM3gXICqoYHSa7GKJMMB8GA1UdIwQYMBaAFFDWHnoISkfPE/lnoezNAkLPEhxwMA4GA1UdDwEB/wQEAwIHgDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAmBgNVHREEHzAdghttYXNxdWUuY2xvdWRmbGFyZWNsaWVudC5jb20wCgYIKoZIzj0EAwMDaAAwZQIwLS/QI/GHtOvBaf5jYJJtCUrDOITNY0hl7RZMcye4txaJaC2xEs9Nbo673Mku5QLUAjEAlzppJWKclkTTZLoIBRdbyIZnf0nKnGKEoA0kRh6eChPf2n6csMhL1VOVAz1EMgOu";
    const EXPECTED_POINT_B64: &str = "BCGlOzE6CZvTSqfGHxsUeq/v4eJnBu0sSPLbFvDkdQObb/8ws1WwkUYdrfO/5MZz+pQMtJZK+6mMLvqMfpN3a+s=";

    #[test]
    fn server_cert_pubkey_point() {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(SERVER_CERT_B64)
            .unwrap();
        let cert = CertificateDer::from(der);
        let point = cert_pubkey_point(&cert).unwrap();
        let expected = base64::engine::general_purpose::STANDARD
            .decode(EXPECTED_POINT_B64)
            .unwrap();
        assert_eq!(point, expected);
        // 节点配置里的 peer-public-key（SPKI DER base64）解析出同一点位。
        let spki_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";
        assert_eq!(
            parse_pubkey_point_b64(spki_b64).unwrap(),
            expected,
            "peer-public-key 与服务端证书点位一致"
        );
    }

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903] {
            let mut buf = BytesMut::new();
            put_varint(&mut buf, v);
            let (got, n) = read_varint(&buf).unwrap();
            assert_eq!(got, v, "value {v}");
            assert_eq!(n, buf.len());
        }
    }

    #[test]
    fn route_capsule_shape() {
        let c = route_advertisement_capsule();
        // type(1B) + len(1B) + payload(44B)
        assert_eq!(c[0], 3);
        assert_eq!(c[1], 44);
        assert_eq!(c.len(), 46);
        assert_eq!(c[2], 4); // v4 段
        assert_eq!(&c[7..11], &[255, 255, 255, 255]);
        assert_eq!(c[12], 6); // v6 段
        assert_eq!(&c[29..45], &[0xFFu8; 16]);
        assert_eq!(c[45], 0);
    }

    #[test]
    fn compose_ttl_decrement() {
        // 最小 IPv4 包：version=4, ttl=64, 假 checksum
        let mut pkt = vec![0x45, 0, 0, 30, 0, 0, 0, 0, 64, 6, 0xAB, 0xCD, 1, 2, 3, 4, 5, 6, 7, 8, 0xAA];
        let frame = compose_datagram(7, &pkt).unwrap();
        // 帧：varint(7)=1B, varint(0)=1B，其后是 IP 包
        assert_eq!(frame[0], 7);
        assert_eq!(frame[1], 0);
        assert_eq!(frame[2] >> 4, 4);
        assert_eq!(frame[2 + 8], 63); // TTL -1
        // 重算的校验和必须自洽（按字段置零重算应还原写入值）
        let hdr = frame[2..22].to_vec();
        let written = ((hdr[10] as u16) << 8) | hdr[11] as u16;
        assert_eq!(ipv4_checksum(&hdr), written);
        // TTL=1 应丢弃
        pkt[8] = 1;
        assert!(compose_datagram(7, &pkt).is_none());
    }

    #[test]
    fn h2_capsule_roundtrip() {
        let pkt = b"\x45\x00\x00\x1c-fake-ip-packet";
        let cap = capsule_datagram(pkt);
        let (ctype, voff, total) = parse_capsule(&cap).unwrap();
        assert_eq!(ctype, CAPSULE_DATAGRAM);
        assert_eq!(total, cap.len());
        assert_eq!(&cap[voff..total], pkt); // 裸 IP 包，无 context id
        // 截断的 capsule 尚不可解析
        assert!(parse_capsule(&cap[..cap.len() - 1]).is_none());
        // 背靠背两个 capsule
        let mut two = capsule_datagram(b"aaa").to_vec();
        two.extend_from_slice(&capsule_datagram(b"bbbb"));
        let (_, _, t1) = parse_capsule(&two).unwrap();
        let (_, _, t2) = parse_capsule(&two[t1..]).unwrap();
        assert_eq!(t1 + t2, two.len());
    }
}
