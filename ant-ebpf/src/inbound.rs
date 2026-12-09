//! UDP 服务端回包识别。
//!
//! 默认判决是"进用户态"时，本机或 LAN 内的 UDP 服务端（WireGuard 服务端、
//! UDP 端口转发、游戏服务器）的回包会在 WAN egress / LAN ingress 上被当成
//! 新的出站流送进 antns，服务因此不可用。TCP 没有这个问题：服务端回包不是
//! 纯 SYN，没有 FLOW_TRACK 记录就原栈放行（见 tc.rs）。
//!
//! 做法：WAN ingress 上记下远端主动发来的 UDP（UDP_INBOUND），capture hook
//! 遇到与之对应的回包就直连。ant0_ingress 注入回 WAN 的代理回包也会经过
//! WAN ingress，它们在 FLOW_TRACK 里有正向记录，据此排除，否则本机代理中的
//! UDP 流下一个包就会被误判为服务端回包而改走直连。

use crate::maps::{FLOW_DECISION, FLOW_TRACK, UDP_INBOUND};
use crate::packet::Pkt;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use ant_ebpf_common::{InboundKey, DNS_PORT, UDP_INBOUND_REFRESH_NS, UDP_INBOUND_TTL_NS};

/// WAN ingress：记录一个入站 UDP 包（远端 = 源）。
#[inline(never)]
pub fn record(pkt: &Pkt) {
    // 不是"远端主动发来"的包都不记：
    //   * 代理回包（ant0_ingress 以 BPF_F_INGRESS 注入）：反向是 FLOW_TRACK
    //     里被代理的正向流；
    //   * 内核判过的出站流（直连）的回包：反向在 FLOW_DECISION 里。
    // 否则本地端口复用时，新的出站流会被误认成"服务端回包"而绕过规则。
    let rev = pkt.flow_key().reverse();
    if FLOW_TRACK.get_ptr(rev).is_some() || FLOW_DECISION.get_ptr(rev).is_some() {
        return;
    }
    let key = InboundKey::new(pkt.src_ip, pkt.sport, pkt.dport, pkt.l4_proto);
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(p) = UDP_INBOUND.get_ptr_mut(key) {
        let seen = unsafe { &mut *p };
        if now.wrapping_sub(*seen) > UDP_INBOUND_REFRESH_NS {
            *seen = now;
        }
        return;
    }
    let _ = UDP_INBOUND.insert(key, now, 0);
}

/// capture hook：这个出站 UDP 包是否是某个入站流的回包（远端 = 目的）。
#[inline(never)]
pub fn is_server_reply(pkt: &Pkt) -> bool {
    // 发往远端 53 端口的永远是 DNS 查询，不能因为本地端口碰巧复用就绕过劫持。
    // 本机 DNS 服务器的应答是 sport 53，不受影响。
    if pkt.dport == DNS_PORT {
        return false;
    }
    let key = InboundKey::new(pkt.dst_ip, pkt.dport, pkt.sport, pkt.l4_proto);
    match UDP_INBOUND.get_ptr(key) {
        Some(p) => unsafe { bpf_ktime_get_ns() }.wrapping_sub(unsafe { *p }) <= UDP_INBOUND_TTL_NS,
        None => false,
    }
}
