//! Kernel routing decision: the whole point of the datapath.
//!
//! 内核只回答"这条流能不能不进用户态"。判决顺序（首个命中即返回）：
//!   1. DNS hijack     — TCP/UDP dst port 53（`ebpf.dns-hijack`）
//!   2. pinned CIDR    — 保留地址 / 本机地址 / fake-ip 段 / bypass-private-ip
//!   3. SRC_CIDR       — SRC-IP-CIDR 规则的源地址 → USERSPACE
//!   4. DOMAIN_ROUTE   — DNS 应答按 IP 发布的判决（`match_route(domain, ip)`）
//!   5. compiled CIDR  — `route:` 的 IP 规则（按顺序编译，最长前缀 = 首条命中），
//!                       含代表 MATCH 的 0.0.0.0/0、::/0
//!   6. PARAM.default_verdict（只在 /0 条目缺失时用到，恒为 USERSPACE）
//!
//! 结果只有 DIRECT / BLOCK / USERSPACE 三种；进了用户态的流由 Router 重新判决。

use crate::maps::{
    route_generation, CIDR_V4, CIDR_V6, DOMAIN_ROUTE, FLOW_DECISION, LAN_BYPASS_MAC,
    LAN_BYPASS_V4, LAN_BYPASS_V6, PARAM, SRC_CIDR_V4, SRC_CIDR_V6,
};
use crate::packet::Pkt;
use aya_ebpf::maps::lpm_trie::Key;
use ant_ebpf_common::{
    DNS_PORT, FlowDecisionEntry, RouteEntry, ROUTE_FLAG_PINNED, VERDICT_BLOCK, VERDICT_USERSPACE,
};

const V4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// 静态规则条目是否属于当前世代。`generation == 0` 是启动期的通配条目，
/// 永远生效；正数条目在 ROUTE_GENERATION 追上它之后生效。这是两阶段原子
/// 换代的读侧：切换完成后上一代被删掉的条目即使还留在 map 里也自动失效。
#[inline(always)]
fn live_verdict(e: RouteEntry, generation: u32) -> Option<u8> {
    // `<=` 而非 `==`：publish_domain_ip() 为了让 FLOW_DECISION 失效也会递增
    // 世代；用 `==` 时 SIGHUP 热重载写入的静态条目（generation = G）会在下一次
    // DNS 判决变化（G+1）后整体失效。阶段 A 写入的新条目 generation = 当前+1，
    // 仍不可见；被删的 key 由 verdict = 0 的墓碑覆盖。
    if (e.generation == 0 || e.generation <= generation) && e.verdict != 0 {
        Some(e.verdict)
    } else {
        None
    }
}

/// 目的地址的 CIDR 判决：(verdict, pinned)。verdict 0 = 未命中。
#[inline(always)]
fn dst_lookup(ip: &[u8; 16], generation: u32) -> (u8, bool) {
    let e = if ip[0..12] == V4_MAPPED_PREFIX {
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&ip[12..16]);
        CIDR_V4.get(Key::new(32, v4)).copied()
    } else {
        CIDR_V6.get(Key::new(128, *ip)).copied()
    };
    match e {
        Some(e) => match live_verdict(e, generation) {
            Some(v) => (v, e.flags & ROUTE_FLAG_PINNED != 0),
            None => (0, false),
        },
        None => (0, false),
    }
}

/// 源地址是否命中 SRC-IP-CIDR 表。独立 subprogram，key 不挤进调用方栈帧。
#[inline(never)]
fn src_hit(pkt: &Pkt, generation: u32) -> bool {
    let ip = &pkt.src_ip;
    let e = if ip[0..12] == V4_MAPPED_PREFIX {
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&ip[12..16]);
        SRC_CIDR_V4.get(Key::new(32, v4)).copied()
    } else {
        SRC_CIDR_V6.get(Key::new(128, *ip)).copied()
    };
    matches!(e.and_then(|e| live_verdict(e, generation)), Some(_))
}

/// Full per-packet decision. Fragmented packets cannot be routed on L4 and
/// fall through to the address-only surfaces, like dae.
/// `generation` 由调用方传入，避免热路径重复读 ROUTE_GENERATION。
#[inline(always)]
pub fn decide(pkt: &Pkt, generation: u32) -> u8 {
    let param = PARAM.load();

    // 1. DNS hijack：TCP 与 UDP 的 53 端口都交给 ant 的 DNS 模块应答。
    if param.dns_hijack != 0 && pkt.dport == DNS_PORT && !pkt.is_fragment {
        return VERDICT_USERSPACE;
    }

    // 2. 基础设施条目优先于一切用户规则。
    let (cidr, pinned) = dst_lookup(&pkt.dst_ip, generation);
    if pinned {
        return cidr;
    }

    // 3. SRC-IP-CIDR：交给用户态按原顺序判决，永远正确，只是多一次上下文切换。
    if param.src_rules != 0 && src_hit(pkt, generation) {
        crate::observability::count_src_rule_hit();
        return VERDICT_USERSPACE;
    }

    // 4. Domain-derived verdict for this destination address. DNS 表是动态
    //    发布的，不按世代过滤；判决变化由用户态递增世代处理。
    if let Some(entry) = DOMAIN_ROUTE.get_ptr(pkt.dst_ip) {
        let v = unsafe { (*entry).verdict };
        if v != 0 {
            return v;
        }
    }

    // 5. 编译后的 IP 规则（含 MATCH 的 /0）。
    if cidr != 0 {
        return cidr;
    }

    // 6. 兜底（/0 条目缺失时）。
    param.default_verdict
}

/// [方案一] 每流判决入口：同流后续包只查一次 FLOW_DECISION，命中即用；
/// 未命中（或世代过期）才跑完整 decide() 并把结果连同当前世代写回缓存。
///
/// 两类包不缓存：分片（L4 字段不可靠，且本来只能走地址级规则）与 DNS
/// 查询（每个查询都是不同 FlowKey，缓存只会白占 LRU）。
#[inline(always)]
pub fn decide_flow(pkt: &Pkt) -> u8 {
    let generation = route_generation();
    if PARAM.load().flow_cache == 0 || pkt.is_fragment || pkt.dport == DNS_PORT {
        return decide(pkt, generation);
    }

    let key = pkt.flow_key();
    if let Some(e) = FLOW_DECISION.get_ptr(key) {
        let e = unsafe { *e };
        if e.generation == generation && e.verdict != 0 {
            return e.verdict;
        }
        // 世代不匹配：旧缓存作废，落到下面重新判决并覆盖。
    }

    let v = decide(pkt, generation);
    let _ = FLOW_DECISION.insert(key, FlowDecisionEntry::new(v, generation), 0);
    v
}

/// cgroup 强制出站的判决（按进程判定，不进 FLOW_DECISION 缓存）：
/// pinned 条目（保留 / 本机 / fake-ip 地址）保持原判决，BLOCK 仍然 BLOCK，
/// 其余一律 USERSPACE（ant 再按 FLOW_TRACK.forced 换出站）。
#[inline(always)]
pub fn decide_forced(pkt: &Pkt) -> u8 {
    let generation = route_generation();
    let (cidr, pinned) = dst_lookup(&pkt.dst_ip, generation);
    if pinned {
        return cidr;
    }
    if decide(pkt, generation) == VERDICT_BLOCK {
        return VERDICT_BLOCK;
    }
    VERDICT_USERSPACE
}

/// LAN 黑名单：源 MAC 或源地址命中。独立 subprogram，key 不挤进调用方栈帧。
#[inline(never)]
pub fn lan_bypassed(pkt: &Pkt) -> bool {
    if LAN_BYPASS_MAC.get_ptr(pkt.smac).is_some() {
        return true;
    }
    let ip = &pkt.src_ip;
    if ip[0..12] == V4_MAPPED_PREFIX {
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&ip[12..16]);
        LAN_BYPASS_V4.get(Key::new(32, v4)).is_some()
    } else {
        LAN_BYPASS_V6.get(Key::new(128, *ip)).is_some()
    }
}
