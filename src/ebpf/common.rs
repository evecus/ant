//! Kernel/userspace shared ABI types for ant.
//!
//! Mirrors honk's `honk-ebpf-common` discipline: every type here is `#[repr(C)]`
//! and must move together with the eBPF crate and the userspace map writers.
// NOTE: this file exists TWICE and the copies must stay byte-identical:
//   src/ebpf/common.rs          (userspace, module of the `ant` crate)
//   ant-ebpf/src/common.rs      (kernel program, module of the `ant-ebpf` crate)
// A unit test in `src/ebpf/mod.rs` (`common_abi_copies_in_sync`) enforces it.
#![allow(dead_code)]

/// 缺省 steering mark：打在送进 `antns` 的 skb 上，`antns` 里的策略路由
/// `fwmark <steering mark> table 100` 把它们交给透明监听 socket。可由
/// `ebpf.steering-mark` 覆盖；实际值经 `Param::mark` 进入数据面，内核与
/// 策略路由始终取同一个值。
pub const DEFAULT_STEERING_MARK: u32 = 0x2027;

// 控制面（ant 自己的出站）标记不是常量：ant 所有出站 socket 都带
// `global.mark`（SO_MARK），这个值经 `Param::control_mark` 交给内核，
// `wan_egress` 看到 skb->mark 等于它就放行，防止回环。

/// 已由本数据面判为 DIRECT 的 skb 打上的高位标记。同一个 skb 若再次进入
/// 另一个 capture hook（LAN ingress -> 内核转发 -> WAN egress），看到该位
/// 就直接放行，不再重复判决，沿用 honk 的 CLASSIFIED_MARK 思路。取高位是
/// 为了避开 Android netd 把低 16 位 fwmark 当 netId 用的约定。
pub const CLASSIFIED_MARK: u32 = 0x1000_0000;

/// 每个地址族最多几个并行 UDP 监听 socket。sk_lookup 用五元组哈希取模把
/// 一条流固定到同一个槽位；eBPF 与用户态共用此常量，SockMap 容量按
/// `2 + 2 * UDP_LISTENER_MAX` 展开。
pub const UDP_LISTENER_MAX: u32 = 4;

/// LISTEN_SOCKETS 槽位布局，内核与用户态共用，避免两处各写一份而漂移。
pub const KEY_TCP4: u32 = 0;
pub const KEY_TCP6: u32 = 1;
pub const KEY_UDP4_BASE: u32 = 2;
pub const KEY_UDP6_BASE: u32 = KEY_UDP4_BASE + UDP_LISTENER_MAX;
pub const LISTEN_SLOTS: u32 = 2 + 2 * UDP_LISTENER_MAX;

/// 内核判决。0 = 未命中。
///
/// * DIRECT / BLOCK 在内核里落地。
/// * USERSPACE 把流送进 `antns`，由 ant 的 Router 完整重新判决（嗅探、
///   fake-ip、DNS 劫持、proxy-group 选择都在用户态）。
/// * `VERDICT_OUT_BASE + i`：同样送进用户态，并且告诉用户态这条流命中的
///   IP 规则（含 `MATCH`）指向出站表第 i 项（节点或 proxy-group 的名字，
///   表由用户态维护，只增不减，编号在运行期间稳定）。用户态在没有域名
///   （既没有嗅探到，也不是 fake-ip）时直接采用它，不再跑一遍规则匹配；
///   有域名时仍走完整的 Router，因为靠前的域名规则可能优先于这条 IP 规则。
///   节点名对应的是名字而不是连接，proxy-group 切换节点不需要碰内核表。
pub const VERDICT_DIRECT: u8 = 1;
pub const VERDICT_BLOCK: u8 = 2;
pub const VERDICT_USERSPACE: u8 = 3;
/// 第 i 个出站的判决是 `VERDICT_OUT_BASE + i`。
pub const VERDICT_OUT_BASE: u8 = 4;
/// 出站表最多容纳的项数（判决是 u8）。
pub const VERDICT_OUT_MAX: usize = 256 - VERDICT_OUT_BASE as usize;

/// 判决是否把流送进用户态。
#[inline(always)]
pub const fn verdict_is_userspace(v: u8) -> bool {
    v == VERDICT_USERSPACE || v >= VERDICT_OUT_BASE
}

/// CGROUP_RULES 的值：该 cgroup（及其子树）发出的本机流量一律不捕获。
pub const CGROUP_MODE_BYPASS: u8 = 1;
/// CGROUP_RULES 的值 `CGROUP_MODE_FORCE_BASE + i`：该 cgroup 的公网流量强制
/// 交给用户态，并在 FLOW_TRACK 里记下 `forced = i + 1`，ant 据此改用
/// `ebpf.cgroup-proxy` 里第 i 个出站。block 仍然生效，保留 / 本机地址保持
/// 原判决。
pub const CGROUP_MODE_FORCE_BASE: u8 = 2;
/// 强制出站最多几组（u8 编码余量）。
pub const CGROUP_FORCE_MAX: usize = 200;
/// UID_RULES values share the CGROUP_RULES encoding: bypass, or
/// `UID_MODE_FORCE_BASE + i` for the i-th forced outbound (cgroup-proxy
/// outbounds first, then user-proxy ones).
pub const UID_MODE_BYPASS: u8 = CGROUP_MODE_BYPASS;
pub const UID_MODE_FORCE_BASE: u8 = CGROUP_MODE_FORCE_BASE;
/// Deepest cgroup hierarchy level searched for a matching ancestor rule.
pub const CGROUP_MAX_DEPTH: i32 = 12;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// IPv6 扩展头号（下一头部字段），方案四的解析器需要逐条跳过它们。
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_DSTOPTS: u8 = 60;

/// 首片判决被后续分片继承的有效期（30 s）。IP ID 会被复用，超时后记录
/// 自然失效，不会把新数据报的分片误判成旧数据报的命运。
pub const FRAGMENT_VERDICT_TTL_NS: u64 = 30_000_000_000;

/// FLOW_TRACK 条目的空闲回收阈值与刷新节流。内核按单调时钟写
/// `last_seen_ns`，用户态 janitor 用 CLOCK_MONOTONIC 读同一个基准。
pub const FLOW_TRACK_IDLE_NS: u64 = 120_000_000_000;
pub const FLOW_TRACK_REFRESH_NS: u64 = 30_000_000_000;

/// [方案八] UDP/53 短流的 FLOW_TRACK 空闲回收阈值。DNS 查询每次换源端口，
/// 一条查询就占一条 track；用 120 s 的统一阈值会在高 QPS 下把 65536 条表
/// 灌满，导致 track_insert_failed、正常代理流的回程 framing 丢失。对齐
/// honk `is_short_lived_udp_traffic()` 跳过 conntrack 的意图，但 ant 的
/// FLOW_TRACK 同时承担 UDP 应答的 L2 framing，不能跳过，只能短回收。
/// 只按 FlowKey 判定，不占 TrackEntry 的 ABI 位；TCP/53 不受影响（长连接）。
pub const DNS_TRACK_IDLE_NS: u64 = 10_000_000_000;

/// [方案八] TCP/53（DNS over TCP, RFC 7766）同样劫持到用户态 DNS 引擎。
/// 内核只判 VERDICT_USERSPACE，长度前缀帧由 ant 在已 accept 的连接上处理。
pub const DNS_PORT: u16 = 53;

/// [方案七] TCP 首部 flags 字节（偏移 13）里的相关位。TC 层只读这一字节，
/// 不解析完整 TCP 状态机：SYN 用来声明"同一五元组的新 incarnation"，
/// FIN/RST 用来把流提前送入短回收窗口（对齐 honk 的 forward-SYN
/// publication 与 Closing 标记，但不需要 conntrack / sock_ops 全套）。
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// FLOW_TRACK 条目的 TCP 生命周期状态。放进原 `_pad` 里，结构体大小不变。
pub const TCP_STATE_OPEN: u8 = 0;
/// 见过 FIN/RST：janitor 用 TCP_CLOSE_GRACE_NS 而不是 120 s 回收。
pub const TCP_STATE_CLOSING: u8 = 1;
/// 只有 SYN 能把 CLOSING 重置回 OPEN（真正的新连接）。
/// 短窗口只对"彻底静默"的流生效：CLOSING 期间每个正向/回程包都强制刷新
/// last_seen_ns，所以半关闭（client FIN 后 server 继续推数据）不会被误删。
/// janitor 每 30 s 扫一次，实际回收落在静默后的下一轮扫描。
pub const TCP_CLOSE_GRACE_NS: u64 = 5_000_000_000;

/// [方案九] 链路层类型。L2 = 以太网帧（`ARPHRD_ETHER`），L3 = 裸 IP
/// 设备（PPP / WireGuard / tun / Android 的 rmnet_data*、ccmni* 这类
/// `ARPHRD_RAWIP`）。TC 程序按挂载点区分：`*_l3` 入口在 L3 设备上运行，
/// 解析时 L3 偏移是 0、没有 MAC；转向 ant0 前要先补一个以太网头。
pub const LINK_L2: u8 = 0;
pub const LINK_L3: u8 = 1;

/// 每源每秒新流预算的默认值（0 = 关闭）。实际限额是该值乘以 CPU 数，
/// 因为计数表是 LRU per-CPU hash。
pub const NEW_FLOW_LIMIT_DEFAULT: u32 = 0;

/// Immutable parameters written by userspace before programs attach.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Param {
    /// Host-side end of the veth pair bridging into `antns`.
    pub ant0_ifindex: u32,
    /// LAN capture interface (0 = disabled).
    pub lan_ifindex: u32,
    /// WAN capture interface (0 = disabled).
    pub wan_ifindex: u32,
    /// Verdict applied when no rule matches (VERDICT_*).
    pub default_verdict: u8,
    /// Set when UDP port 53 should be steered into the userspace DNS engine.
    pub dns_hijack: u8,
    /// Non-zero when any cgroup rule is configured (skips the per-packet
    /// cgroup lookup otherwise).
    pub cgroup_rules: u8,
    /// 1 = 启用每流判决缓存（FLOW_DECISION）；0 = 每包重判，便于排查规则问题。
    pub flow_cache: u8,
    /// 每族并行 UDP 监听 socket 数（1..=UDP_LISTENER_MAX）。sk_lookup 用它
    /// 作五元组哈希的模数，必须与用户态实际发布的槽位数一致。
    pub udp_workers: u8,
    /// [方案十二] 1 = LAN ingress 用 `bpf_redirect_peer` 直接投递到
    /// ant0peer（跳过 CPU backlog）。需要内核 >= 6.8（CVE-2025-37959
    /// 修复），由用户态按内核版本决定；只用于 ingress，egress 不支持。
    pub use_redirect_peer: u8,
    /// 1 = `route:` 里有 SRC-IP-CIDR 规则，需要查 SRC_CIDR_V4/V6（否则跳过）。
    pub src_rules: u8,
    /// 1 = 配置了 `lan-bypass-ip` / `lan-bypass-mac`，LAN ingress 需要查
    /// LAN_BYPASS_* 表（否则跳过）。占用原来的填充字节，结构体大小不变。
    pub lan_bypass: u8,
    /// Non-zero when any uid rule (`bypass-user` / `user-proxy`) is configured
    /// (skips the per-packet uid lookup otherwise).
    pub uid_rules: u8,
    /// Explicit padding (Pod must have none): keeps `new_flow_limit` 4-aligned.
    pub _reserved: [u8; 3],
    /// 每源每秒新流预算（0 = 关闭）。仅作用于 LAN ingress 的缓存未命中
    /// 包，豁免 DNS 与分片；对齐 honk 的 NEW_FLOW_LIMIT_PER_CPU_SECOND。
    pub new_flow_limit: u32,
    /// Steering mark（`ebpf.steering-mark`，缺省 DEFAULT_STEERING_MARK）。
    /// 内核 tc 程序打 mark / 校验 cb[0] 都读这里，与用户态策略路由规则取
    /// 同一个值。
    pub mark: u32,
    /// ant 自己出站 socket 的 SO_MARK（顶层 `mark`）。`wan_egress` 看到
    /// skb->mark 恰好等于它就放行（防回环）；0 = 不按 mark 识别。
    pub control_mark: u32,
}

impl Param {
    pub const DEFAULT: Param = Param {
        ant0_ifindex: 0,
        lan_ifindex: 0,
        wan_ifindex: 0,
        default_verdict: VERDICT_USERSPACE,
        dns_hijack: 1,
        cgroup_rules: 0,
        flow_cache: 1,
        udp_workers: UDP_LISTENER_MAX as u8,
        use_redirect_peer: 0,
        src_rules: 0,
        lan_bypass: 0,
        uid_rules: 0,
        _reserved: [0; 3],
        new_flow_limit: NEW_FLOW_LIMIT_DEFAULT,
        mark: DEFAULT_STEERING_MARK,
        control_mark: 0,
    };
}

const _: () = assert!(core::mem::size_of::<Param>() == 36);

/// Five-tuple flow key, addresses always stored as 16 bytes
/// (IPv4 uses the v4-mapped form `::ffff:a.b.c.d`, network byte order).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    /// 从报文端口字节解析出的**数值**（`(hi << 8) | lo`），不是网络字节序
    /// 存储。内核 `Pkt::flow_key()` 与用户态 `StaticMaps::flow_verdict()`
    /// 必须用同一个数值：写成 `port.to_be()` 会在小端机上把 53 变成
    /// 13568，导致 FLOW_TRACK 永远查不中、内核按规则选出的节点被静默丢弃。
    pub sport: u16,
    /// 同上：端口数值。
    pub dport: u16,
    pub proto: u8,
    pub _pad: [u8; 7],
}

impl FlowKey {
    pub const fn zeroed() -> FlowKey {
        FlowKey {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            sport: 0,
            dport: 0,
            proto: 0,
            _pad: [0; 7],
        }
    }

    pub fn reverse(&self) -> FlowKey {
        FlowKey {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            sport: self.dport,
            dport: self.sport,
            proto: self.proto,
            _pad: [0; 7],
        }
    }

    /// Map an IPv4 address into the v4-mapped IPv6 form (network byte order in/out).
    pub fn to_v6_mapped(v4: [u8; 4]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[10] = 0xff;
        out[11] = 0xff;
        out[12..16].copy_from_slice(&v4);
        out
    }
}

/// Track entry published by the capture hooks (`lan_ingress`, `wan_egress`)
/// for every flow steered into the proxy. Consumed by `ant0_ingress` to
/// restore the original framing on replies.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrackEntry {
    /// Interface the flow was captured on (LAN TX / WAN RX-inject).
    pub ifindex: u32,
    /// 0 = flow originated from LAN (reply: restore MACs, TX).
    /// 1 = host-originated (reply: inject into WAN RX with BPF_F_INGRESS).
    pub from_wan: u8,
    /// 把这条流送进用户态的内核判决（VERDICT_USERSPACE 或
    /// `VERDICT_OUT_BASE + i`）。内核用它做 TCP 判决钉扎；用户态读它得到
    /// IP 规则指定的出站（见 `VERDICT_OUT_BASE`）。
    pub verdict: u8,
    /// [方案七] TCP_STATE_*；非 TCP 流恒为 OPEN。占用原来的 pad，ABI 大小不变。
    pub tcp_state: u8,
    /// [方案九] LINK_L2 / LINK_L3：捕获接口是否带以太网头。L3 流的
    /// smac/dmac 全 0，回程不写 MAC；`bpf_redirect` 到 L3 设备时内核会
    /// 自己剥掉以太网头（`__bpf_redirect_no_mac`）。占最后一个 pad 字节，
    /// 结构体大小不变。
    pub link: u8,
    /// Captured framing: LAN client MAC (src) and router MAC (dst).
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
    /// cgroup 强制出站：0 = 无，`i + 1` = `ebpf.cgroup-proxy` 第 i 组。
    /// 只在新建条目（SYN / 首包）时写入。占原来 last_seen_ns 前的隐式填充。
    pub forced: u8,
    pub _pad: [u8; 3],
    /// [方案五] 最近一次该流有包经过的时间（bpf_ktime_get_ns，单调时钟）。
    /// 用户态 janitor 按 CLOCK_MONOTONIC 比对后回收空闲条目，避免
    /// LruHashMap 静默驱逐活跃长连接导致回程丢帧。
    /// [方案七] 回程方向也会刷新它，单向长流（只有 server→client 数据）
    /// 不会因为正向 120 s 无包被误删。
    pub last_seen_ns: u64,
}

const _: () = assert!(core::mem::size_of::<TrackEntry>() == 32);

impl TrackEntry {
    pub const fn zeroed() -> TrackEntry {
        TrackEntry {
            ifindex: 0,
            from_wan: 0,
            verdict: 0,
            tcp_state: TCP_STATE_OPEN,
            link: LINK_L2,
            smac: [0; 6],
            dmac: [0; 6],
            forced: 0,
            _pad: [0; 3],
            last_seen_ns: 0,
        }
    }
}

/// Per-IP verdict resolved by the userspace DNS engine from domain rules.
/// DNS 条目是运行时持续发布的，故意不参与规则换代：换规则后由
/// `publish_domain_ip` 发现 verdict 变化时递增 ROUTE_GENERATION，让每流
/// 缓存整体失效即可。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DomainRouteEntry {
    /// VERDICT_* value.
    pub verdict: u8,
    pub _pad: [u8; 7],
}

/// 静态规则表（CIDR_V4 / CIDR_V6 / SRC_CIDR_V4 / SRC_CIDR_V6）的 value。
///
/// ant 写入的条目一律 `generation == 0`（始终生效）。silk 的"新世代条目
/// 先写入、再翻转 ROUTE_GENERATION"在 LPM 上不成立：LPM 只返回最长前缀
/// 那一条，一个尚未生效（或墓碑）的长前缀会把仍然生效的短前缀整个遮住，
/// 换代期间和换代之后都会漏判。所以 ant 改为按差量直接改写（先写新增 /
/// 变更，再删多余），写完再递增 ROUTE_GENERATION，让 FLOW_DECISION 每流
/// 缓存整体失效。中间态是新旧规则的混合，已建立的 TCP 不受影响（判决钉
/// 在 SYN 上）。`generation` 字段与内核的 `live_verdict` 保留，ABI 不变。
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouteEntry {
    pub verdict: u8,
    /// ROUTE_FLAG_*。
    pub flags: u8,
    pub _pad: [u8; 2],
    pub generation: u32,
}

/// 基础设施条目（保留地址、本机地址、fake-ip 段、bypass-private-ip）：
/// 优先级高于 SRC-IP-CIDR 与 DNS 发布的判决，用户规则永远覆盖不了它们。
/// 普通的编译规则（`route:` 里的 IP 规则与默认 /0）不带此位。
pub const ROUTE_FLAG_PINNED: u8 = 1;

impl RouteEntry {
    pub const fn new(verdict: u8, generation: u32) -> RouteEntry {
        RouteEntry {
            verdict,
            flags: 0,
            _pad: [0; 2],
            generation,
        }
    }

    pub const fn pinned(verdict: u8) -> RouteEntry {
        RouteEntry {
            verdict,
            flags: ROUTE_FLAG_PINNED,
            _pad: [0; 2],
            generation: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<RouteEntry>() == 8);

/// 每流判决缓存的 value：首包判一次写进去，后续包按五元组命中即用，
/// 直到 ROUTE_GENERATION 变化（规则热重载）或被 LRU 驱逐。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowDecisionEntry {
    pub verdict: u8,
    pub _pad: [u8; 3],
    pub generation: u32,
}

impl FlowDecisionEntry {
    pub const fn new(verdict: u8, generation: u32) -> FlowDecisionEntry {
        FlowDecisionEntry {
            verdict,
            _pad: [0; 3],
            generation,
        }
    }
}

/// [方案四] 一个 IP 数据报在重组期间的身份：源/目的地址、identification
/// 以及上层协议。IPv4 的 ID 只有 16 位，IPv6 Fragment header 的是 32 位，
/// 统一存成 u32。RFC 8200 只按 (src, dst, id) 重组，IPv6 后续片解析不到
/// 上层协议，所以 v6 的 l4proto 固定为 0，避免与首片不匹配。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentKey {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub id: u32,
    pub l4proto: u8,
    pub _pad: [u8; 3],
}

impl FragmentKey {
    pub const fn new(src_ip: [u8; 16], dst_ip: [u8; 16], id: u32, l4proto: u8) -> FragmentKey {
        FragmentKey {
            src_ip,
            dst_ip,
            id,
            l4proto,
            _pad: [0; 3],
        }
    }
}

const _: () = assert!(core::mem::size_of::<FragmentKey>() == 40);

/// [方案四] 首片判决被后续片继承的记录。`verdict == 0` 表示"首片放行"
///（用于清除 ID 复用留下的旧记录），其余为 VERDICT_* 值。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragmentVerdict {
    pub verdict: u8,
    pub _pad: [u8; 7],
    pub ktime_ns: u64,
}

/// [方案六] per-CPU 数据面计数。放在 PerCpuArray 里，每包的累加只写
/// 本 CPU 的槽位，零原子操作、零跨核缓存行竞争（honk OUTBOUND_STATS
/// 的同一手法）。用户态按 CPU 聚合后输出。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatsCounters {
    pub direct_pkts: u64,
    pub direct_bytes: u64,
    pub proxy_pkts: u64,
    pub proxy_bytes: u64,
    pub reply_pkts: u64,
    pub reply_bytes: u64,
    pub block_pkts: u64,
    pub frag_inherited: u64,
    pub new_flow_limited: u64,
    /// [方案七] FLOW_TRACK 是普通 HashMap，表满时 insert 会失败。以前这个
    /// 失败被静默丢弃，只表现为"某条流回程无记录"；现在计数可观测。
    pub track_insert_failed: u64,
    /// 新 SYN 复用五元组、覆盖了旧 incarnation 的 FLOW_TRACK 条目次数。
    pub tcp_syn_reset: u64,
    /// 被 FIN/RST 标记为 CLOSING 的流数量。
    pub tcp_closing: u64,
    /// [方案八] 命中 TCP/53 DNS-over-TCP 劫持、送进用户态 DNS 引擎的包数。
    /// 用来确认新路径真的生效（而不只是 UDP/53）。
    pub dns_tcp_pkts: u64,
    /// [方案十] 已代理 TCP 流的非 SYN 包直接沿用 FLOW_TRACK 里记录的判决
    /// 的次数（不再重跑规则）。规则热重载后该值上升是正常的。
    pub tcp_pinned: u64,
    /// [方案十] 新 SYN 写不进 FLOW_TRACK（表满）而被丢弃的次数。fail-closed：
    /// 没有回程记录的连接注定半通，不如让客户端重传。
    pub syn_track_full: u64,
    /// [方案九] 在 L3 设备上补以太网头（bpf_skb_change_head）失败的次数。
    pub l3_head_failed: u64,
    /// [方案九] 带 802.1Q 标签（硬件卸载 vlan_tci 或帧内标签）、交给 VLAN
    /// 子接口自己处理而被放过的包数。
    pub vlan_passed: u64,
    /// 没有 FLOW_TRACK 记录的非 SYN TCP 包被原栈放行的次数（ant 启动前就
    /// 建立的连接、本机作为服务端的回包）。对齐 dae 的 wan egress 语义。
    pub tcp_untracked: u64,
    /// 被识别为本机 / LAN 内 UDP 服务端回包（UDP_INBOUND 命中）而直连放行的包数。
    pub udp_server_reply: u64,
    /// 判 BLOCK 的 TCP 被送进用户态由 ant 立即关闭（而不是在内核里静默丢
    /// 弃、让客户端等 SYN 超时）的次数。
    pub block_tcp_userspace: u64,
    /// 命中 SRC-IP-CIDR 源地址表而送进用户态的包数。
    pub src_rule_hit: u64,
    /// LAN 黑名单（MAC / 源地址）直连放行的包数。
    pub lan_bypassed: u64,
    /// cgroup 强制出站送进用户态的包数。
    pub cgroup_forced: u64,
}

impl StatsCounters {
    pub const fn zeroed() -> StatsCounters {
        StatsCounters {
            direct_pkts: 0,
            direct_bytes: 0,
            proxy_pkts: 0,
            proxy_bytes: 0,
            reply_pkts: 0,
            reply_bytes: 0,
            block_pkts: 0,
            frag_inherited: 0,
            new_flow_limited: 0,
            track_insert_failed: 0,
            tcp_syn_reset: 0,
            tcp_closing: 0,
            dns_tcp_pkts: 0,
            tcp_pinned: 0,
            syn_track_full: 0,
            l3_head_failed: 0,
            vlan_passed: 0,
            tcp_untracked: 0,
            udp_server_reply: 0,
            block_tcp_userspace: 0,
            src_rule_hit: 0,
            lan_bypassed: 0,
            cgroup_forced: 0,
        }
    }
}

/// UDP 服务端回包识别：WAN ingress 上见到的入站 UDP（远端主动发来）按
/// "回包会是什么样"记下来。键里不含本地地址：LAN 内服务器做端口转发时，
/// 入站包在 TC ingress 上还是 DNAT 之前的 WAN 地址，回包在 LAN ingress 上
/// 已经是服务器的 LAN 地址，只有远端地址、远端端口和本地端口能对上
///（要求转发前后端口相同）。
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InboundKey {
    pub remote_ip: [u8; 16],
    /// 端口数值（与 FlowKey 相同的约定，不是网络序）。
    pub remote_port: u16,
    pub local_port: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

impl InboundKey {
    pub const fn new(remote_ip: [u8; 16], remote_port: u16, local_port: u16, proto: u8) -> Self {
        InboundKey {
            remote_ip,
            remote_port,
            local_port,
            proto,
            _pad: [0; 3],
        }
    }
}

const _: () = assert!(core::mem::size_of::<InboundKey>() == 24);

/// 入站 UDP 记录的有效期（与 conntrack 的 udp_timeout_stream 同为 180 s），
/// 每个新入站包刷新；刷新按 1 s 节流。
pub const UDP_INBOUND_TTL_NS: u64 = 180_000_000_000;
pub const UDP_INBOUND_REFRESH_NS: u64 = 1_000_000_000;

/// [方案六] 每源每秒的新流窗口。LruPerCpuHashMap 让每个 CPU 独立计数，
/// 有效限额 = count 上限 × CPU 数，且窗口切换只是一次就地写。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NewFlowWindow {
    pub second: u32,
    pub count: u32,
}

// Pod impls are only needed on the userspace side (aya map writes).
// The BPF side (aya-ebpf) has no Pod trait requirement for btf_maps.
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for Param {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowKey {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for TrackEntry {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for DomainRouteEntry {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for RouteEntry {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FlowDecisionEntry {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragmentKey {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragmentVerdict {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for StatsCounters {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for NewFlowWindow {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for InboundKey {}
