//! eBPF transparent proxy (`ebpf:`), Linux/Android, `--features ebpf`.
//!
//! Datapath ported from silk (honk/dae design):
//!
//! ```text
//! LAN ingress (TC) ┐
//! WAN egress  (TC) ┴─ ant-ebpf verdict
//!                     ├─ DIRECT    → host stack, never reaches ant
//!                     ├─ BLOCK     → dropped in the kernel
//!                     └─ USERSPACE → FLOW_TRACK + redirect into ant0 ─veth─> antns
//!                                                                  sk_lookup
//!                                                                     ↓
//!                         transparent listeners → relay.rs → Router → dialers (host ns)
//! replies: ant0 ingress restores the captured framing from FLOW_TRACK
//! ```
//!
//! P2: `route:` IP rules are compiled into the kernel (fast mode, see
//! `compile.rs`) and recompiled when a rule-provider is hot-reloaded or the
//! host's addresses change.
//!
//! P3: every DNS answer ant hands out publishes per-IP verdicts into
//! DOMAIN_ROUTE (`dns_publish.rs`), so domain rules are settled in the
//! kernel too; once clients' DNS is known to go through ant (dns-hijack +
//! warm-up), `MATCH` is settled in the kernel as well.

mod cgroup;
mod common;
mod uid;
mod compile;
mod dns_publish;
mod links;
mod listener;
mod loader;
mod maintenance;
mod maps;
mod ns;
mod relay;
mod sock;
mod sysctl;
mod wan_watch;

use crate::app::router::{Outbound, Router};
use crate::config::Config;
use sock::RawSockets;
use crate::outbound::OutboundManager;
use anyhow::{Context, Result};
use maintenance::LiveFlows;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

/// Set while a datapath is up, for [`emergency_cleanup`].
static ACTIVE: AtomicBool = AtomicBool::new(false);
static ACTIVE_CONTROL_MARK: AtomicU32 = AtomicU32::new(0);
/// fd of the SK_IDENTITY sk_storage map (-1 = datapath not loaded).
static SK_IDENTITY_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// True once sockets can be tagged with [`mark_socket`].
pub fn identity_ready() -> bool {
    SK_IDENTITY_FD.load(Ordering::Relaxed) >= 0
}

/// Tag ant's own socket in SK_IDENTITY so the kernel never captures its
/// packets, independent of `skb->mark`. On Android netd's fwmark service
/// rewrites SO_MARK on connect(), so the mark alone is not a reliable
/// loop-prevention signal. Must run before the socket sends anything.
/// Sockets created before the datapath loads are not tagged (mark only).
pub fn mark_socket(fd: std::os::fd::RawFd) {
    let map = SK_IDENTITY_FD.load(Ordering::Relaxed);
    if map < 0 {
        return;
    }
    // union bpf_attr, BPF_MAP_UPDATE_ELEM: map_fd, (pad), key, value, flags.
    #[repr(C)]
    struct Attr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let key: i32 = fd;
    let val: u32 = 1;
    let attr = Attr {
        map_fd: map as u32,
        _pad: 0,
        key: &key as *const i32 as u64,
        value: &val as *const u32 as u64,
        flags: 0, // BPF_ANY
    };
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    let r = unsafe {
        libc::syscall(libc::SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr as *const Attr, std::mem::size_of::<Attr>())
    };
    if r != 0 {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(error = %std::io::Error::last_os_error(), "ebpf: tagging own socket in SK_IDENTITY failed (falling back to SO_MARK only)");
        }
    }
}

/// `cgroup-proxy` / `user-proxy` lookup for the relay.
struct Forced {
    maps: Arc<Mutex<maps::StaticMaps>>,
    outbounds: Vec<Outbound>,
}

static FORCED: std::sync::RwLock<Option<Forced>> = std::sync::RwLock::new(None);

/// The `cgroup-proxy` outbound the kernel assigned to `client -> orig`, if
/// any (read from FLOW_TRACK, written when the flow was captured).
pub fn forced_outbound(client: std::net::SocketAddr, orig: std::net::SocketAddr, udp: bool) -> Option<Outbound> {
    let g = FORCED.read().unwrap_or_else(|e| e.into_inner());
    let f = g.as_ref()?;
    if f.outbounds.is_empty() {
        return None;
    }
    let idx = f.maps.lock().unwrap_or_else(|e| e.into_inner()).forced_of(client, orig, udp);
    if idx == 0 {
        return None;
    }
    f.outbounds.get(idx as usize - 1).cloned()
}

/// Outbound names the kernel's `VERDICT_OUT_BASE + i` verdicts index
/// (append-only while running; published before the rules that use it).
static RULE_OUTS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// The outbound an IP rule (or `MATCH`) gave `client -> orig`, as recorded by
/// the kernel when the flow was captured. `None`: no record, or the verdict
/// is not an outbound one (the Router decides).
pub fn rule_outbound(client: std::net::SocketAddr, orig: std::net::SocketAddr, udp: bool) -> Option<Outbound> {
    use crate::ebpf::common::VERDICT_OUT_BASE;
    let v = {
        let g = FORCED.read().unwrap_or_else(|e| e.into_inner());
        let f = g.as_ref()?;
        let v = f.maps.lock().unwrap_or_else(|e| e.into_inner()).verdict_of(client, orig, udp);
        v
    };
    if v < VERDICT_OUT_BASE {
        return None;
    }
    let outs = RULE_OUTS.read().unwrap_or_else(|e| e.into_inner());
    outs.get((v - VERDICT_OUT_BASE) as usize).map(|n| Outbound::Node(n.clone()))
}

/// Data behind `GET /ebpf` (API).
struct Status {
    maps: Arc<Mutex<maps::StaticMaps>>,
    publisher: Option<Arc<dns_publish::Publisher>>,
    dns_trusted: Arc<AtomicBool>,
    started: std::time::Instant,
    lan: Vec<String>,
    wan: String,
}

static STATUS: std::sync::RwLock<Option<Status>> = std::sync::RwLock::new(None);

/// Datapath state for the API: kernel counters (summed over CPUs), table
/// sizes, DNS-derived verdicts. `{"enabled": false}` when not running.
pub fn status_json() -> serde_json::Value {
    let g = STATUS.read().unwrap_or_else(|e| e.into_inner());
    let Some(s) = g.as_ref() else {
        return serde_json::json!({ "enabled": false });
    };
    let (stats, tables) = {
        let m = s.maps.lock().unwrap_or_else(|e| e.into_inner());
        (maintenance::aggregate(&m.datapath_stats), m.table_sizes())
    };
    serde_json::json!({
        "enabled": true,
        "uptime_secs": s.started.elapsed().as_secs(),
        "lan": s.lan,
        "wan": s.wan,
        "dns_verdicts": s.publisher.as_ref().map(|p| p.tracked()),
        "match_in_kernel": s.dns_trusted.load(Ordering::SeqCst),
        "tables": tables,
        "counters": maintenance::counters_json(&stats),
    })
}

/// Synchronous last-resort cleanup for paths that `exit()` without unwinding
/// (`fatal_exit`). The TCX links die with the process; the veth pair, the
/// namespace, Android rules and changed sysctls would not.
pub fn emergency_cleanup() {
    if !ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    links::cleanup_android_control_route(ACTIVE_CONTROL_MARK.load(Ordering::SeqCst));
    links::cleanup_host_routes();
    ns::cleanup(links::ANT0_HOST);
    sysctl::restore();
}

/// Runtime parameters resolved from `ebpf:` + the rest of the config.
pub(crate) struct Opts {
    pub lan: Vec<String>,
    pub wan: String,
    pub ipv6: bool,
    pub dns_hijack: bool,
    pub udp_workers: u8,
    pub flow_cache: bool,
    pub redirect_peer: Option<bool>,
    pub steering_mark: u32,
    /// ant's own SO_MARK (`mark`): skbs carrying it are never captured.
    pub control_mark: u32,
    pub new_flow_limit: u32,
    /// A TCP relay with no traffic for this long is closed (zero = never).
    pub tcp_idle: Duration,
    pub bypass_cgroup: Vec<String>,
    /// `cgroup-proxy`, in config order: (outbound, cgroup paths).
    pub cgroup_proxy: Vec<(Outbound, Vec<String>)>,
    /// `bypass-user`: socket owner uids never captured.
    pub bypass_user: Vec<u32>,
    /// `user-proxy`, in config order: (outbound, uids).
    pub user_proxy: Vec<(Outbound, Vec<u32>)>,
    pub lan_bypass_nets: Vec<ipnet::IpNet>,
    pub lan_bypass_macs: Vec<[u8; 6]>,
    pub fakeip_ranges: Vec<ipnet::IpNet>,
    /// `route:` contains SRC-IP-CIDR rules.
    pub src_rules: bool,
    /// ant's DNS module is on: publish DNS-derived verdicts.
    pub dns_publish: bool,
    pub dns_warmup: Duration,
}

impl Opts {
    fn from_config(cfg: &Config) -> Self {
        let e = &cfg.ebpf;
        let ipv6 = e.ipv6 && cfg.global.ipv6;
        let mut fakeip_ranges = Vec::new();
        if cfg.dns.enable && cfg.dns.mode == "fakeip" {
            for r in [&cfg.dns.fakeip_range, &cfg.dns.fakeip6_range].into_iter().flatten() {
                match r.trim().parse::<ipnet::IpNet>() {
                    Ok(n) if ipv6 || n.addr().is_ipv4() => fakeip_ranges.push(n.trunc()),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(range = %r, error = %e, "ebpf: unparsable fake-ip range ignored"),
                }
            }
        }
        Self {
            lan: e.lan.clone(),
            wan: e.wan.clone(),
            ipv6,
            dns_hijack: e.dns_hijack_effective(cfg.dns.enable),
            udp_workers: e.udp_workers.clamp(1, crate::ebpf::common::UDP_LISTENER_MAX as u8),
            flow_cache: e.flow_cache,
            redirect_peer: e.redirect_peer,
            steering_mark: e.steering_mark,
            control_mark: cfg.global.mark,
            new_flow_limit: e.new_flow_limit,
            tcp_idle: Duration::from_secs(e.tcp_idle_timeout),
            bypass_cgroup: e.bypass_cgroup.clone(),
            cgroup_proxy: e
                .cgroup_proxy
                .iter()
                .map(|(ob, paths)| (Outbound::from_str(ob), paths.clone()))
                .collect(),
            // Names were resolved once by Config::validate_ebpf.
            bypass_user: e.bypass_user.iter().filter_map(|s| s.resolve().ok()).collect(),
            user_proxy: e
                .user_proxy
                .iter()
                .map(|(ob, specs)| {
                    (Outbound::from_str(ob), specs.iter().filter_map(|s| s.resolve().ok()).collect())
                })
                .collect(),
            // Validated by Config::validate_ebpf.
            lan_bypass_nets: e
                .lan_bypass_ip
                .iter()
                .filter_map(|s| {
                    let s = s.trim();
                    s.parse::<ipnet::IpNet>()
                        .ok()
                        .or_else(|| s.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from))
                })
                .filter(|n| ipv6 || n.addr().is_ipv4())
                .collect(),
            lan_bypass_macs: e.lan_bypass_mac.iter().filter_map(|m| crate::config::parse_mac(m)).collect(),
            fakeip_ranges,
            src_rules: cfg
                .parsed_rules()
                .map(|rules| {
                    rules
                        .iter()
                        .any(|r| matches!(r.kind, crate::config::RuleKind::SrcIpCidr(_)))
                })
                .unwrap_or(true),
            dns_publish: cfg.dns.enable,
            dns_warmup: Duration::from_secs(e.dns_warmup),
        }
    }
}

/// A running datapath. Call [`EbpfRuntime::shutdown`] before exit; `Drop`
/// only does the synchronous part (gate, links, namespace, sysctls) as a
/// fallback for error paths.
pub struct EbpfRuntime {
    dp: Option<loader::Datapath>,
    tasks: Vec<JoinHandle<()>>,
    stop_maintenance: Arc<tokio::sync::Notify>,
    wan_watcher: Option<Arc<Mutex<wan_watch::WanWatcher>>>,
    publisher: Option<Arc<dns_publish::Publisher>>,
    control_mark: u32,
    torn_down: bool,
}

/// Bring the datapath up. On error everything created so far is removed.
pub async fn start(
    cfg: &Config,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<EbpfRuntime> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("ebpf needs root (TC, sk_lookup, netns, transparent sockets)");
    }
    let kv = loader::kernel_version();
    if kv < (6, 6) {
        anyhow::bail!(
            "ebpf needs Linux >= 6.6 (TCX attach), running {}.{}",
            kv.0,
            kv.1
        );
    }
    let opts = Opts::from_config(cfg);
    let mut rt = EbpfRuntime {
        dp: None,
        tasks: Vec::new(),
        stop_maintenance: Arc::new(tokio::sync::Notify::new()),
        wan_watcher: None,
        publisher: None,
        control_mark: opts.control_mark,
        torn_down: false,
    };
    // `rt` cleans up on drop if any step below fails.
    rt.bring_up(&opts, router, outbounds).await?;
    Ok(rt)
}

impl EbpfRuntime {
    async fn bring_up(
        &mut self,
        opts: &Opts,
        router: Arc<Router>,
        outbounds: Arc<OutboundManager>,
    ) -> Result<()> {
        // 1. Proxy namespace + veth bridge.
        ns::create_antns()?;
        links::setup_links(opts)?;

        // 2. Capture interfaces.
        let mut lan = Vec::new();
        for name in &opts.lan {
            lan.push((name.clone(), loader::ifindex(name).with_context(|| format!("ebpf.lan {name}"))?));
        }
        let dynamic_wan = opts.wan == "dynamic" || (ns::is_android() && opts.wan == "auto");
        let wan = match opts.wan.as_str() {
            "none" => None,
            _ if dynamic_wan => None,
            "auto" => {
                let n = loader::default_route_interface().context("ebpf.wan: auto (no default route)")?;
                let i = loader::ifindex(&n)?;
                Some((n, i))
            }
            name => Some((name.to_string(), loader::ifindex(name).with_context(|| format!("ebpf.wan {name}"))?)),
        };
        if !dynamic_wan {
            links::setup_android_control_route(wan.as_ref().map(|(n, _)| n.as_str()), opts.control_mark);
        }

        // 3. Load + attach. The admission gate stays closed (every hook passes
        //    packets untouched) until step 6.
        let forced_paths: Vec<Vec<String>> = opts.cgroup_proxy.iter().map(|(_, p)| p.clone()).collect();
        let cg_rules = cgroup::Rules::new(&opts.bypass_cgroup, &forced_paths);
        // user-proxy outbounds are numbered after the cgroup-proxy ones.
        let user_forced: Vec<Vec<u32>> = opts.user_proxy.iter().map(|(_, u)| u.clone()).collect();
        let uid_table = uid::build(&opts.bypass_user, &user_forced, opts.cgroup_proxy.len());
        let lan_bypass = !opts.lan_bypass_nets.is_empty() || !opts.lan_bypass_macs.is_empty();
        let mut dp = loader::load_and_attach(
            opts,
            &lan,
            wan.as_ref(),
            cg_rules.configured(),
            !uid_table.is_empty(),
            opts.src_rules,
            lan_bypass,
        )?;

        // Own sockets created from now on are tagged in SK_IDENTITY.
        SK_IDENTITY_FD.store(dp.sk_storage_fd(), Ordering::SeqCst);

        // 4. Kernel rule tables: compile `route:` and commit before admission.
        let mut m = dp.take_maps();
        m.set_lan_bypass(&opts.lan_bypass_nets, &opts.lan_bypass_macs)?;
        if lan_bypass {
            tracing::info!(
                ips = opts.lan_bypass_nets.len(),
                macs = opts.lan_bypass_macs.len(),
                "ebpf: LAN blacklist installed"
            );
        }
        if cg_rules.configured() {
            let (w, _) = m.sync_cgroups(&cg_rules.resolve());
            let missing = cg_rules.missing();
            tracing::info!(
                installed = w,
                not_running = missing.len(),
                "ebpf: cgroup rules installed (re-checked every {}s)",
                cgroup::REFRESH.as_secs()
            );
            for path in missing {
                tracing::debug!(cgroup = %path, "ebpf: cgroup not present yet");
            }
        }
        if !uid_table.is_empty() {
            m.set_uids(&uid_table)?;
            tracing::info!(
                uids = uid_table.len(),
                "ebpf: uid rules installed (host traffic only; a matching cgroup rule wins)"
            );
        }
        let maps = Arc::new(Mutex::new(m));
        if cg_rules.configured() {
            let cm = maps.clone();
            self.tasks.push(tokio::spawn(async move {
                let rules = Arc::new(cg_rules);
                let mut t = tokio::time::interval(cgroup::REFRESH);
                t.tick().await;
                loop {
                    t.tick().await;
                    let (r, m) = (rules.clone(), cm.clone());
                    let res = tokio::task::spawn_blocking(move || {
                        let want = r.resolve();
                        m.lock().unwrap_or_else(|e| e.into_inner()).sync_cgroups(&want)
                    })
                    .await;
                    if let Ok((w, r)) = res {
                        if w + r > 0 {
                            tracing::debug!(written = w, removed = r, "ebpf: cgroup rules refreshed");
                        }
                    }
                }
            }));
        }
        // Lookup used by the relay to apply `cgroup-proxy` / `user-proxy`.
        *FORCED.write().unwrap_or_else(|e| e.into_inner()) = Some(Forced {
            maps: maps.clone(),
            outbounds: opts
                .cgroup_proxy
                .iter()
                .map(|(o, _)| o.clone())
                .chain(opts.user_proxy.iter().map(|(o, _)| o.clone()))
                .collect(),
        });

        // DNS → DOMAIN_ROUTE. The hook is installed before admission so the
        // very first answered query already publishes; answers cached before
        // this start (memory or redb) are re-published now.
        let publisher = opts
            .dns_publish
            .then(|| dns_publish::Publisher::new(router.clone(), maps.clone(), opts.ipv6));
        if let Some(p) = &publisher {
            let restored = router.dns_cache().map(|c| c.address_answers()).unwrap_or_default();
            let n = restored.len();
            for (domain, body) in restored {
                p.publish(&domain, &body);
            }
            let hp = p.clone();
            let hook: crate::dns::AnswerHook = Arc::new(move |d: &str, r: &[u8]| hp.publish(d, r));
            crate::dns::set_answer_hook(Some(hook));
            tracing::info!(cached_answers = n, addresses = p.tracked(), "ebpf: DNS-derived verdicts enabled");
            let sp = p.clone();
            self.tasks.push(tokio::spawn(async move {
                let mut t = tokio::time::interval(dns_publish::SWEEP_INTERVAL);
                t.tick().await;
                loop {
                    t.tick().await;
                    let p = sp.clone();
                    if let Ok(n) = tokio::task::spawn_blocking(move || p.sweep()).await {
                        if n > 0 {
                            tracing::debug!(expired = n, "ebpf: DNS-derived verdicts expired");
                        }
                    }
                }
            }));
            self.publisher = Some(p.clone());
        }

        // MATCH may be settled in the kernel against disagreeing domain rules
        // only when clients' DNS is known to go through ant (hijacked) and
        // answers from before this start have aged out (warm-up).
        let dns_trusted = Arc::new(AtomicBool::new(false));
        let warm = Arc::new(tokio::sync::Notify::new());
        if opts.dns_publish && opts.dns_hijack {
            if opts.dns_warmup.is_zero() {
                dns_trusted.store(true, Ordering::SeqCst);
            } else {
                let (t, w, d) = (dns_trusted.clone(), warm.clone(), opts.dns_warmup);
                self.tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(d).await;
                    t.store(true, Ordering::SeqCst);
                    w.notify_one();
                }));
            }
        } else if opts.dns_publish {
            tracing::warn!(
                "ebpf: dns-hijack is off, clients may resolve elsewhere; MATCH stays in \
                 userspace while domain rules disagree with it"
            );
        }

        *STATUS.write().unwrap_or_else(|e| e.into_inner()) = Some(Status {
            maps: maps.clone(),
            publisher: publisher.clone(),
            dns_trusted: dns_trusted.clone(),
            started: std::time::Instant::now(),
            lan: opts.lan.clone(),
            wan: opts.wan.clone(),
        });
        let rc = RuleCompiler {
            router: router.clone(),
            maps: maps.clone(),
            fakeip: opts.fakeip_ranges.clone(),
            ipv6: opts.ipv6,
            dns_trusted,
            publisher,
            outs: Mutex::new(Vec::new()),
        };
        let local = compile::local_addresses();
        rc.compile_and_commit(local.clone(), "startup").context("compile route rules into the kernel")?;
        self.tasks.push(tokio::spawn(rc.watch(local, warm)));
        let live = LiveFlows::default();
        self.tasks.push(maintenance::spawn(maps.clone(), live.clone(), self.stop_maintenance.clone()));

        // 5. Listeners inside antns + the relay on top of them.
        let ls = listener::create(&mut dp, opts.ipv6, opts.udp_workers as usize)
            .context("create transparent listeners in antns")?;
        // Raw sockets route in the namespace they were created in: the UDP
        // replies must leave through ant0peer, so create them inside antns.
        let raw = Arc::new(
            ns::with_antns(|| Ok(RawSockets::for_families(true, opts.ipv6)?))
                .context("create raw reply sockets (need CAP_NET_RAW)")?,
        );
        let rctx = relay::Ctx {
            router: router.clone(),
            outbounds: outbounds.clone(),
            force_dns: opts.dns_hijack,
            tcp_idle: opts.tcp_idle,
        };
        for l in ls.tcp {
            self.tasks.push(tokio::spawn(relay::run_tcp(l, live.clone(), rctx.clone())));
        }
        let n_udp = ls.udp.len();
        for s in ls.udp {
            let (raw, rctx) = (raw.clone(), rctx.clone());
            self.tasks.push(tokio::spawn(async move {
                if let Err(e) = relay::run_udp(Arc::new(s), raw, rctx).await {
                    tracing::error!("ebpf udp listener: {e:#}");
                }
            }));
        }
        tracing::debug!(udp_listeners = n_udp, "ebpf: listeners published");

        // 6. Everything is ready: open admission.
        dp.set_ready(true)?;

        // 7. Dynamic WAN (lazy; does not block admission, like honk).
        if dynamic_wan {
            let w = Arc::new(Mutex::new(wan_watch::WanWatcher::new(dp.ebpf.clone(), opts.control_mark)));
            self.tasks.push(wan_watch::spawn(w.clone()));
            self.wan_watcher = Some(w);
        }
        self.dp = Some(dp);
        ACTIVE_CONTROL_MARK.store(opts.control_mark, Ordering::SeqCst);
        ACTIVE.store(true, Ordering::SeqCst);
        let wan_label = if dynamic_wan {
            "dynamic".to_string()
        } else {
            wan.as_ref().map(|(n, _)| n.clone()).unwrap_or_else(|| "none".into())
        };
        tracing::info!(
            lan = ?opts.lan,
            wan = %wan_label,
            ipv6 = opts.ipv6,
            dns_hijack = opts.dns_hijack,
            "ebpf: datapath up"
        );
        Ok(())
    }

    /// Orderly teardown: close the gate first so no new packet is steered
    /// into listeners that are about to disappear, then stop the loops,
    /// detach, remove links / namespace and restore sysctls.
    pub async fn shutdown(mut self) {
        if let Some(dp) = self.dp.as_mut() {
            if let Err(e) = dp.set_ready(false) {
                tracing::warn!("ebpf: closing admission failed: {e:#}");
            }
        }
        self.stop_maintenance.notify_one();
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
        }
        self.teardown();
    }

    fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        if let Some(dp) = self.dp.as_mut() {
            let _ = dp.set_ready(false);
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        *FORCED.write().unwrap_or_else(|e| e.into_inner()) = None;
        RULE_OUTS.write().unwrap_or_else(|e| e.into_inner()).clear();
        *STATUS.write().unwrap_or_else(|e| e.into_inner()) = None;
        // Stop publishing before the maps go away.
        if let Some(p) = self.publisher.take() {
            crate::dns::set_answer_hook(None);
            p.deactivate();
        }
        if let Some(w) = self.wan_watcher.take() {
            w.lock().unwrap_or_else(|e| e.into_inner()).detach_all();
        }
        SK_IDENTITY_FD.store(-1, Ordering::SeqCst);
        // Dropping the loader detaches the TCX links on the capture interfaces.
        self.dp = None;
        ACTIVE.store(false, Ordering::SeqCst);
        links::cleanup_android_control_route(self.control_mark);
        links::cleanup_host_routes();
        ns::cleanup(links::ANT0_HOST);
        sysctl::restore();
        tracing::info!("ebpf: datapath removed");
    }
}

impl Drop for EbpfRuntime {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Compiles `route:` into the kernel tables and keeps them current.
struct RuleCompiler {
    router: Arc<Router>,
    maps: Arc<Mutex<maps::StaticMaps>>,
    fakeip: Vec<ipnet::IpNet>,
    ipv6: bool,
    /// Clients' DNS goes through ant and the warm-up is over.
    dns_trusted: Arc<AtomicBool>,
    /// DNS-derived verdicts to recompute after a rule change.
    publisher: Option<Arc<dns_publish::Publisher>>,
    /// Outbound table behind the kernel's node verdicts (see `RULE_OUTS`).
    outs: Mutex<Vec<String>>,
}

/// How often the host's own addresses are re-read (DHCP / PPPoE renumbering).
const LOCAL_ADDR_POLL: Duration = Duration::from_secs(30);
/// Coalesce bursts of rule-provider reloads (several providers on one timer).
const RULES_DEBOUNCE: Duration = Duration::from_secs(1);

impl RuleCompiler {
    fn compile_and_commit(&self, local: Vec<ipnet::IpNet>, why: &str) -> Result<()> {
        let view = self.router.route_ip_view();
        let seeds = compile::Seeds { fakeip: self.fakeip.clone(), local, ipv6: self.ipv6 };
        let trusted = self.dns_trusted.load(Ordering::SeqCst);
        let c = {
            let mut outs = self.outs.lock().unwrap_or_else(|e| e.into_inner());
            let c = compile::compile_with(&view, &seeds, trusted, &mut outs);
            // Publish the table before the rules that index it: a flow can
            // never carry a slot the relay cannot resolve.
            *RULE_OUTS.write().unwrap_or_else(|e| e.into_inner()) = outs.clone();
            c
        };
        let st = self.maps.lock().unwrap_or_else(|e| e.into_inner()).commit(&c)?;
        // Domain verdicts embed IP rules too (match_route(domain, ip)).
        if why != "startup" {
            if let Some(p) = &self.publisher {
                p.recompute_all();
            }
        }
        tracing::info!(
            reason = why,
            v4 = st.v4,
            v6 = st.v6,
            src = st.src,
            shadowed = c.shadowed,
            written = st.written,
            removed = st.removed,
            generation = st.generation,
            default = verdict_label(c.default),
            "ebpf: route rules compiled into the kernel"
        );
        if c.default_demoted {
            tracing::info!(
                "ebpf: MATCH is `{}` but domain rules route elsewhere; unmatched traffic \
                 enters userspace until clients' DNS is known to go through ant \
                 (dns-hijack + dns-warmup)",
                view.final_outbound.label()
            );
        }
        Ok(())
    }

    /// Recompile on rule-provider reloads and when the host's addresses change.
    async fn watch(self, mut local: Vec<ipnet::IpNet>, warm: Arc<tokio::sync::Notify>) {
        let mut rules = self.router.subscribe_rule_changes();
        let mut warmed = self.dns_trusted.load(Ordering::SeqCst);
        let mut tick = tokio::time::interval(LOCAL_ADDR_POLL);
        tick.tick().await;
        let rc = Arc::new(self);
        loop {
            let why = tokio::select! {
                r = rules.changed() => {
                    if r.is_err() {
                        return;
                    }
                    tokio::time::sleep(RULES_DEBOUNCE).await;
                    let _ = rules.borrow_and_update();
                    "rule-provider reloaded"
                }
                _ = warm.notified(), if !warmed => {
                    warmed = true;
                    "dns warm-up finished"
                }
                _ = tick.tick() => {
                    let now = tokio::task::spawn_blocking(compile::local_addresses).await.unwrap_or_default();
                    if now == local {
                        continue;
                    }
                    local = now;
                    "local addresses changed"
                }
            };
            let (rc2, l) = (rc.clone(), local.clone());
            match tokio::task::spawn_blocking(move || rc2.compile_and_commit(l, why)).await {
                Ok(Ok(())) => {}
                // The previous tables stay in place (commit is incremental).
                Ok(Err(e)) => tracing::warn!("ebpf: recompile ({why}) failed: {e:#}"),
                Err(e) => tracing::warn!("ebpf: recompile task failed: {e}"),
            }
        }
    }
}

fn verdict_label(v: u8) -> &'static str {
    match v {
        crate::ebpf::common::VERDICT_DIRECT => "direct",
        crate::ebpf::common::VERDICT_BLOCK => "block",
        crate::ebpf::common::VERDICT_USERSPACE => "userspace",
        v if v >= crate::ebpf::common::VERDICT_OUT_BASE => "node",
        _ => "none",
    }
}

#[cfg(test)]
mod abi_tests {
    /// The kernel program carries its own copy of `common.rs`; a drifting copy
    /// would make the kernel and userspace disagree on map layouts.
    #[test]
    fn common_abi_copies_in_sync() {
        assert_eq!(
            include_str!("common.rs"),
            include_str!("../../ant-ebpf/src/common.rs"),
            "src/ebpf/common.rs and ant-ebpf/src/common.rs differ; copy one over the other \
             and rebuild src/ebpf/ant-ebpf.o"
        );
    }
}
