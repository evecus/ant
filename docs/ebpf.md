# ant eBPF 透明代理

`ebpf:` 是 ant 在 Linux / Android 上的第三种全局透明代理方式，和 `ip-auto-route`（nft / iptables）、`tun.auto-route` 并列且互斥。数据路径移植自 silk（honk / dae 的设计），控制面复用 ant 现有的 Router、出站和 DNS 模块。

## 架构

```
LAN ingress (TC) ┐
WAN egress  (TC) ┴─ ant-ebpf 判决
                    ├─ DIRECT    → 原栈放行，不进用户态
                    ├─ BLOCK     → 内核丢弃
                    └─ USERSPACE → 写 FLOW_TRACK，redirect 到 ant0 ──veth──> antns
                                                                    sk_lookup
                                                                       ↓
                       透明监听 socket → TPROXY 处理函数 → Router 重新判决 → 出站（宿主机命名空间）
回程：ant0 ingress 按 FLOW_TRACK 恢复原始帧，发回 LAN 客户端或注入 WAN 入口
```

- **内核只有三种判决**：DIRECT / BLOCK / USERSPACE，不记节点编号。proxy-group 切换、订阅更新、API 改选择都不用碰内核表。
- **进了用户态的流**交给 `inbound/tproxy.rs` 的现有处理函数，所以嗅探、fake-ip、`route:` 规则、proxy-group、统计全部和 TPROXY 入站一致。连接表里的 `inbound` 显示为 `ebpf`。
- **嗅探语义按 fast 模式**：IP 规则在内核落地；绕过 ant DNS 的客户端可能按 IP 判错。

## 代码布局

| 路径 | 内容 |
|---|---|
| `ant-ebpf-common/` | 内核与用户态共享的 `#[repr(C)]` ABI（no_std） |
| `ant-ebpf/` | eBPF 程序（aya-ebpf，bpfel-unknown-none，单独编译，不在 workspace 内） |
| `src/ebpf/mod.rs` | 启动 / 关闭编排、accept 循环 |
| `src/ebpf/ns.rs` `links.rs` `sysctl.rs` | `antns` 命名空间、veth、策略路由、sysctl 保存与恢复 |
| `src/ebpf/loader.rs` `maps.rs` | aya 加载 / 挂载、内核 map 写入 |
| `src/ebpf/listener.rs` | `antns` 内的透明监听 socket，发布到 sockmap |
| `src/ebpf/maintenance.rs` | FLOW_TRACK 回收与内核计数 |
| `src/ebpf/wan_watch.rs` | 动态 WAN（Android 的 Wi-Fi / 蜂窝切换） |
| `src/ebpf/cgroup.rs` | `bypass-cgroup` / `cgroup-proxy` 路径解析为 cgroup id，每 10 秒刷新 |
| `src/ebpf/compile.rs` | `route:` → 内核表的编译器（纯函数，带单元测试） |
| `src/ebpf/dns_publish.rs` | DNS 应答 → DOMAIN_ROUTE |
| `ant-ebpf/src/inbound.rs` | UDP 服务端回包识别 |

## 内核判决顺序（命中即停）

1. 准入门控未打开 → 放行
2. 已分类标记（`CLASSIFIED_MARK`）→ 放行
3. ant 自己的流量（`skb->mark == mark`，或 sk_storage 标记）→ 放行
4. cgroup 规则（仅本机流量）：`bypass-cgroup` 命中 → 放行；`cgroup-proxy` 命中 → 记下强制出站，第 14 步改判
5. 特殊目的地址（L2 广播 / 组播、0.0.0.0、255.255.255.255、组播段、veth 地址）→ 放行
5a. LAN 黑名单（`lan-bypass-ip` / `lan-bypass-mac`，仅 LAN 流量）→ 直连，包括 DNS
6. 非首片分片 → 继承首片判决（DIRECT 也继承）
7. **UDP 服务端回包**（远端先发来、WAN ingress 记过）→ 直连
8. **非 SYN 的 TCP**：FLOW_TRACK 有记录 → 沿用记录（判决钉在 SYN 上）；**没有记录 → 原栈放行**
9. 53 端口劫持（`dns-hijack`）→ USERSPACE
10. pinned CIDR：fake-ip 段 USERSPACE；本机地址、保留地址、`bypass-private-ip` DIRECT
11. SRC-IP-CIDR 源地址表命中 → USERSPACE
12. DOMAIN_ROUTE：DNS 应答按 IP 发布的判决
13. 编译后的 `route:` IP 规则，最长前缀匹配；`MATCH` 写成 `0.0.0.0/0`、`::/0`
14. `cgroup-proxy` 的流：第 10 步的 pinned 地址保持原判决，BLOCK 仍然 BLOCK，其余一律 USERSPACE（不进每流缓存）

判 BLOCK 时：UDP 在内核里丢弃；**TCP 送进用户态**，由 ant 接受后立即关闭。原因是 ant 对 TCP 的 block 本来就是这样处理的；如果在内核里静默丢 SYN，客户端会一直重传到超时，屏蔽广告时页面会卡住。

### 第 8 步：未跟踪 TCP 放行（相对 silk 的改动）

silk 会把没有记录的非 SYN TCP 重新判决。默认判决是代理时，这会造成三个问题：ant 启动前已建立的连接（包括正在用的 SSH 会话）被拽进 `antns` 后收到 RST；本机作为服务端时的回包（SYN-ACK 及之后）被当成新的出站流；LAN 内服务器做端口转发时的回包同理。

ant 改用 dae 的语义：只有 SYN 才产生判决。代价是 FLOW_TRACK 条目一旦被回收，连接就会改走原栈而断开，所以 janitor **不回收 ant 仍在转发的 TCP 连接**（`LiveFlows`），只回收已泄漏的条目。

### 第 7 步：UDP 服务端回包

UDP 没有 SYN，不能沿用 TCP 的办法。`wan_ingress`（WAN 入口上的只读程序）把远端主动发来的 UDP 记进 `UDP_INBOUND`，键是（远端地址, 远端端口, 本地端口）。capture hook 看到与之对应的回包就直连。

- 键里不含本地地址：LAN 内服务器做端口转发时，入站包在 TC ingress 上还是 DNAT 之前的 WAN 地址，回包在 LAN ingress 上已经是服务器的 LAN 地址。因此**要求转发前后端口相同**。
- 以下入站包不记录：代理回包（ant0_ingress 注入回 WAN 的包，反向在 FLOW_TRACK 里）和内核判过的出站流的回包（反向在 FLOW_DECISION 里）。否则本地端口复用时，新的出站流会被误认成服务端回包而绕过规则。
- 目的端口 53 的出站包永远不按回包处理，防止端口复用时绕过 DNS 劫持。
- 记录 180 秒过期（与 conntrack 的 UDP stream 超时一致）。表满时 LRU 淘汰，最坏情况是某个服务端的回包进一次用户态。
- 只在配置了 `ebpf.wan` 的接口上生效。`wan: none` 时没有 WAN 入口观察程序。

## 规则编译（P2，fast 模式）

`src/ebpf/compile.rs` 把 `route:` 编译成内核表，启动时编译一次；规则集热更新（`replace_ruleset`）或本机地址变化（每 30 秒检查一次）时重新编译。

**首条命中如何变成最长前缀匹配**：按规则顺序插入前缀，**已被前面条目覆盖的前缀跳过**。前面的短前缀之所以能赢，是因为后面的长前缀根本没进表；前面的长前缀赢后面的短前缀，则由 LPM 本身保证。RuleSet 内部存的是合并后的地址区间，会先拆成最少的 CIDR 块。

| 来源 | 内核表 | 判决 |
|---|---|---|
| fake-ip 段 | CIDR（pinned） | USERSPACE |
| 本机地址、保留地址、`bypass-private-ip` | CIDR（pinned） | DIRECT |
| `ipv6: false` | `::/0`（pinned） | DIRECT |
| `IP-CIDR`、RuleSet 的 IP 部分 | CIDR | 按出站 |
| `SRC-IP-CIDR` | SRC_CIDR | USERSPACE |
| `MATCH` | `0.0.0.0/0`、`::/0` | 按出站（见下） |
| `DOMAIN*`、RuleSet 的域名部分 | DOMAIN_ROUTE | 由 DNS 应答按 IP 发布（见下节） |

出站到判决的映射：`direct` → DIRECT，`block` → BLOCK，节点或 proxy-group → USERSPACE。

pinned 条目按优先级先进入同一个覆盖集合，所以用户规则永远遮不住它们。fake-ip 段优先于 `bypass-private-ip`，后者包含 198.18.0.0/15，这和 `Router::match_route_ex` 先排除 fake-ip 的行为一致。保留地址始终直连，这一点和 ip-auto-route 相同：写 `IP-CIDR,192.168.1.0/24,<节点>` 在 eBPF 模式下不生效。

**MATCH 什么时候能在内核落地**：内核只能通过 ant 见过的 DNS 应答知道域名规则。满足以下任一条件，MATCH 才写进 `/0`，否则 `/0` 写 USERSPACE，日志里会提示：

- 所有能按域名匹配的规则映射出的判决都和 MATCH 相同；
- 客户端的 DNS 确定经过 ant：开了 `dns-hijack`，并且启动后已过 `dns-warmup`（默认 600 秒，见下节）。

例子：
- `… RULE-SET,cn-ip,direct; MATCH,proxy`：MATCH 本来就是 USERSPACE，cn-ip 从启动起就在内核直连。
- `RULE-SET,gfw,proxy; MATCH,direct`：预热结束后，未命中的流量在内核直连；gfw 域名解析出的 IP 由 DOMAIN_ROUTE 送进用户态。

**换代**：silk 的两阶段换代在 LPM 上不成立。LPM 只返回最长前缀那一条，一个尚未生效（或墓碑）的长前缀会把仍然生效的短前缀整个遮住。ant 改为按差量直接改写：先写 pinned，再写新增或变更的条目，最后删除多余的，写完递增 ROUTE_GENERATION，让每流判决缓存失效。中间态是新旧规则的混合；已建立的 TCP 判决钉在 SYN 上，不受影响。提交中途失败时，用户态的差量基准仍然准确，下次提交会补齐。

容量：CIDR 每个地址族 65536 条，SRC 每个地址族 16384 条。超出时拒绝提交，内核里保留上一份规则。

## 防回环

ant 经 `app::sockopt` 创建的所有出站 socket 都带顶层 `mark`（SO_MARK）。这个值通过 `Param::control_mark` 交给内核，`wan_egress` 看到 skb->mark 等于它就放行。顶层 `mark` 未设置时自动取 255，与 ip-auto-route 和 TUN 的做法一样。

还有少数 socket 不经 `sockopt` 创建（例如 `app/http.rs` 直接 `TcpStream::connect`）。它们会被当成普通流量进入用户态，再由 Router 用带 mark 的 socket 拨出，只是多绕一圈，不会形成死循环。

## 启动与关闭

启动顺序：创建 `antns` 和 veth → 加载并挂载程序（此时准入门控关闭，所有 hook 原样放行）→ 写入静态表 → 在 `antns` 里创建监听 socket 并发布到 sockmap → 启动 accept / recv 循环 → **最后打开准入门控**。

关闭顺序：**先关准入门控** → 停止循环 → 卸载 TCX link → 删除 veth 和 `antns` → 恢复 sysctl。

收到 SIGINT 或 SIGTERM 时都会走完整关闭流程；`main.rs` 原来只处理 Ctrl-C。`fatal_exit` 会先调用 `ebpf::emergency_cleanup()` 再退出。

和 silk 不同的地方：

- 不对捕获接口执行 `tc qdisc del clsact`。TCX link 随进程释放，删除 clsact 会把别人的过滤器（SQM、其他 eBPF 程序）一起删掉。
- 不再把整个 `169.254.0.0/16` 路由进 veth，只路由对端的 `/32`，以免占用云主机的元数据地址 169.254.169.254。
- 只有配置了 `lan` 时才打开 `ip_forward`。
- 改过的 sysctl 退出时恢复原值。

## 配置

```yaml
mark: 255                # ant 出站 socket 的 SO_MARK（未设置时自动取 255）
ebpf:
  enable: true
  lan: [br-lan]          # 网关模式：捕获 LAN 转发流量（字符串或列表）
  wan: auto              # auto | dynamic | <iface> | none：捕获本机流量
  ipv6: true             # 同时要求顶层 ipv6: true；关闭时 IPv6 在内核里直接放行
  dns-hijack: true       # 省略时等于 dns.enable
  udp-workers: 4         # 1..4
  flow-cache: true
  # redirect-peer: true  # 省略时自动判断（内核 >= 6.8 才启用）
  steering-mark: 0x2027  # 不能等于 mark
  new-flow-limit: 0
  bypass-cgroup: [sshd]  # = system.slice/sshd.service
  dns-warmup: 600        # 秒；预热结束前 MATCH 不与域名规则冲突地落进内核
  lan-bypass-ip: [192.168.1.10]
  lan-bypass-mac: ["aa:bb:cc:dd:ee:ff"]
  cgroup-proxy:          # 本机进程强制走某个出站
    hy2-main: [qbittorrent]
```

配置校验：

- 与 `ip-auto-route.enable`、`tun.auto-route`、`tun.auto-redirect` 互斥。
- `lan` 和 `wan` 不能都为空。
- 显式写 `dns-hijack: true` 时必须开启 `dns.enable`。
- `steering-mark` 不能等于 `mark`，两者都不能占用 `0x10000000` 这一位（内核用它标记已分类的包）。
- 不需要配置 `tproxy-port`，透明监听 socket 不占端口。

## 构建

```sh
# 1. 内核对象（nightly + bpf-linker，bpf-linker 的 LLVM 要和 nightly 一致）
rustup component add rust-src --toolchain nightly
cd ant-ebpf && cargo +nightly build --release -Zbuild-std=core --target bpfel-unknown-none && cd ..
# 2. 用户态
cargo build --release --features ebpf --target x86_64-unknown-linux-musl
```

CI：`.github/workflows/ebpf.yml`（x86_64 / aarch64 musl，静态链接）。不加 `--features ebpf` 时构建结果和原来完全一样，Windows 和 macOS 也不会编译 aya。

运行要求：Linux >= 6.6（TCX）、root、`iproute2`（`ip` 和 `tc`）。

## DNS 联动（P3）

ant 的 DNS 模块交给客户端的每个应答（上游应答和缓存命中都算，fake-ip 应答除外），都会**在客户端收到之前**同步发布到 DOMAIN_ROUTE。这样客户端发出的第一个包就能查到判决。这就是 dae 的做法：eBPF 不看域名字符串。

```
verdict(ip) = 对所有解析到这个 ip 的域名 d，取 outbound_verdict(router.match_route(d, ip)) 后合并
```

- `match_route(domain, ip)` 同时带上域名和具体地址，跑完整的首条命中。所以排在域名规则前面的 IP 规则照样优先，结果与 Router 给一条携带该域名（嗅探出的或 fake-ip 映射回的）的连接所做的判决一致。
- **共享 IP**（CDN 前端同时服务多个域名）：多个域名的判决不一致时写 USERSPACE，由 Router 嗅探真实域名。这个状态在条目过期前不会撤销，所以正在代理中的 QUIC 流不会被另一个域名的应答改成直连。silk 用"节点优先于直连"修过同一个问题。
- 每个 IP 最多记 16 个域名，超出后丢最早的，并记下它的判决。规则变化时，信息不全的条目一律写 USERSPACE。
- **规则变化**（规则集热更新）时，所有已发布的 IP 重新计算，有变化的改写，然后递增 generation。
- 条目在最后一次应答后保留 6 小时：客户端和系统解析器常常在 TTL 过后还继续用这个地址，留着旧条目几乎总是对的，缺了反而会落到 MATCH。最多跟踪 60000 个地址，超出时淘汰最久没出现的。内核表是 LRU，判决不变的条目每 60 秒重写一次，弥补被淘汰的条目。
- **重启**：内核表一开始是空的。启动时会把 DNS 缓存（内存和 redb）中未过期的 A/AAAA 应答全部重新发布。
- **预热（`dns-warmup`）**：客户端可能还拿着 ant 没见过的应答（ant 启动前从别的解析器拿到的）。在预热结束前，MATCH 不会和域名规则冲突地落进内核，这部分流量仍由 Router 嗅探判决。明确知道客户端都在用 ant 的 DNS 时，可以设为 0。
- 新地址第一次发布不递增 generation：此前不可能有缓存了它的流（客户端还没拿到这个地址）。只有已发布地址的判决变化才会递增。

fast 模式的边界：客户端绕过 ant 的 DNS（浏览器自带 DoH、硬编码 IP）时，它用到的 IP 没有 DOMAIN_ROUTE，只能按 IP 规则和 MATCH 判决。

## 按进程与按客户端的策略（P4）

**`cgroup-proxy`**：指定的 cgroup（含子树）发出的公网流量，不管 `route:` 怎么写，都走指定的节点或 proxy-group。
- 内核在流被捕获时把组号写进 FLOW_TRACK 的 `forced` 字段（占用原来的填充字节，结构体仍是 32 字节）。ant 在 TPROXY 处理流程里 Router 判完之后查这个字段，换成对应出站，连接表里规则显示为 `CGROUP-PROXY`。
- Router 判 block 时仍然 block。保留地址、本机地址、fake-ip 段保持原判决（fake-ip 本来就进用户态，换出站照样生效）。
- 出站只能是节点或 proxy-group；`direct` 用 `bypass-cgroup`。
- 和 silk 一样只影响本机流量，转发的 LAN 流量没有 socket，也就没有 cgroup。

**cgroup 刷新**：`bypass-cgroup` 和 `cgroup-proxy` 的路径每 10 秒重新解析一次，按差量更新内核表。服务晚于 ant 启动或重启（目录 inode 变化）都会被跟上；最长 10 秒内这个服务的新连接仍按普通规则判决。

**LAN 黑名单**：`lan-bypass-ip`（地址或前缀）和 `lan-bypass-mac` 命中的 LAN 客户端完全不经代理，DNS 也不劫持。L3 链路（PPP、WireGuard 等）上没有 MAC，只能用地址。需要配置 `ebpf.lan`。

## API

`GET /ebpf`（或 `/api/ebpf`，与其他接口同样需要 `api-secret`）返回：

```json
{
  "enabled": true, "uptime_secs": 3600, "lan": ["br-lan"], "wan": "auto",
  "dns_verdicts": 1834, "match_in_kernel": true,
  "tables": { "cidr_v4": 8121, "cidr_v6": 1907, "src": 0, "cgroups": 2 },
  "counters": { "direct_pkts": 0, "userspace_pkts": 0, "...": 0 }
}
```

计数器是各 CPU 求和后的累计值。没有带 `ebpf` feature 编译时返回 `{"enabled": false, "built": false}`。Web 面板暂未展示这些数据。

## 已知限制

- **嗅探在内核落地的流上不生效**（fast 模式的取舍）：判了 DIRECT / BLOCK 的 IP 不进用户态。客户端绕过 ant 的 DNS（浏览器自带 DoH、硬编码 IP）时，域名规则只能靠进了用户态的流去匹配。
- UDP 服务端回包识别要求端口转发前后端口相同，并且需要配置 `ebpf.wan`。
- 内核态 WireGuard（`wg0`）的 socket 不属于任何 cgroup，`bypass-cgroup` 管不到它；它的服务端回包要靠第 7 步识别。
- cgroup 规则最多晚 10 秒生效。
- Web 面板还没有 eBPF 页面，只有 `/ebpf` API。
- Android 没有实机验证过。
- 不支持 mipsel。

## 后续

- Web 面板加 eBPF 页面（读 `/ebpf`）。
- Android 实机验证（fd 方式的命名空间、蜂窝网卡的 L3 入口、netd 的 mark 路由）。
