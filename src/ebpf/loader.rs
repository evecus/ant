//! aya load / attach and map hand-off. Ported from silk `datapath.rs`.

use super::links::{ANT0_HOST, ANT0_PEER};
use super::maps::StaticMaps;
use super::ns::{run_cmd, with_antns};
use super::Opts;
use crate::ebpf::common::Param;
use anyhow::{Context, Result};
use aya::maps::lpm_trie::LpmTrie;
use aya::maps::{HashMap, MapData, PerCpuArray, SockMap};
use aya::programs::{SchedClassifier, SkLookup, TcAttachType};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

macro_rules! include_bytes_aligned {
    ($path:expr) => {{
        #[repr(C, align(32))]
        struct Aligned<const N: usize>([u8; N]);
        static ALIGNED: Aligned<{ include_bytes!($path).len() }> = Aligned(*include_bytes!($path));
        &ALIGNED.0
    }};
}

pub struct Datapath {
    /// Taken over by the control plane at startup (None afterwards).
    pub maps: Option<StaticMaps>,
    listen_sockets: SockMap<MapData>,
    /// Owns SK_IDENTITY; kept so its fd stays valid for raw sk_storage marks.
    #[allow(dead_code)]
    sk_storage: MapData,
    /// Admission gate (DATAPATH_STATE): 0 = every TC entry passes packets
    /// untouched, 1 = rules, listeners and receive loops are ready.
    datapath_state: HashMap<MapData, u32, u32>,
    /// Keep the loader alive: programs and their TCX links live as long as it.
    pub ebpf: Arc<Mutex<aya::Ebpf>>,
}

impl Datapath {
    pub fn take_maps(&mut self) -> StaticMaps {
        self.maps.take().expect("maps already taken")
    }

    /// Open / close admission. Opened only after listeners are published and
    /// the receive loops run; closed first on shutdown, so teardown never
    /// steers packets into a vanishing sockmap.
    pub fn set_ready(&mut self, ready: bool) -> Result<()> {
        self.datapath_state
            .insert(0u32, u32::from(ready), 0)
            .context("write DATAPATH_STATE")?;
        tracing::info!(ready, "ebpf: datapath admission gate");
        Ok(())
    }

    /// Insert a listener fd into LISTEN_SOCKETS.
    pub fn publish_listener(&mut self, key: u32, fd: RawFd) -> Result<()> {
        self.listen_sockets
            .set(key, &fd, 0)
            .with_context(|| format!("publish listener slot {key}"))?;
        Ok(())
    }

    /// Raw fd of SK_IDENTITY (sk_storage), for marking sockets that cannot
    /// carry SO_MARK.
    pub fn sk_storage_fd(&self) -> RawFd {
        self.sk_storage.fd().as_fd().as_raw_fd()
    }
}

/// Link-layer type of an interface: picks `*_l3` or the plain capture entry.
/// ARPHRD_ETHER is L2; NONE / PPP / RAWIP / TUNNEL / TUNNEL6 / SIT are L3
/// (WireGuard, tun, pppoe-wan, Android rmnet_data* / ccmni*). The L3 entry
/// re-checks at runtime, so a wrong guess only costs one probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    L2,
    L3,
}

impl LinkKind {
    pub fn of(name: &str) -> LinkKind {
        const ARPHRD_ETHER: u32 = 1;
        const ARPHRD_PPP: u32 = 512;
        const ARPHRD_RAWIP: u32 = 519;
        const ARPHRD_TUNNEL: u32 = 768;
        const ARPHRD_TUNNEL6: u32 = 769;
        const ARPHRD_SIT: u32 = 776;
        const ARPHRD_NONE: u32 = 0xfffe;
        let ty = std::fs::read_to_string(format!("/sys/class/net/{name}/type"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        match ty {
            Some(ARPHRD_ETHER) | None => LinkKind::L2,
            Some(
                ARPHRD_NONE | ARPHRD_PPP | ARPHRD_RAWIP | ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT,
            ) => LinkKind::L3,
            Some(other) => {
                tracing::debug!(iface = name, arphrd = other, "unknown link type, treating as L2");
                LinkKind::L2
            }
        }
    }

    pub fn lan_program(self) -> &'static str {
        match self {
            LinkKind::L2 => "lan_ingress",
            LinkKind::L3 => "lan_ingress_l3",
        }
    }

    pub fn wan_program(self) -> &'static str {
        match self {
            LinkKind::L2 => "wan_egress",
            LinkKind::L3 => "wan_egress_l3",
        }
    }

    /// WAN ingress observer (UDP server-reply detection).
    pub fn wan_ingress_program(self) -> &'static str {
        match self {
            LinkKind::L2 => "wan_ingress",
            LinkKind::L3 => "wan_ingress_l3",
        }
    }
}

/// (major, minor) of the running kernel; (0, 0) when unreadable.
pub fn kernel_version() -> (u32, u32) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut it = release
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// `bpf_redirect_peer` on LAN ingress: kernel >= 6.8 (CVE-2025-37959 fix),
/// unless `ebpf.redirect-peer` says otherwise.
fn redirect_peer_enabled(opts: &Opts) -> bool {
    if let Some(v) = opts.redirect_peer {
        return v;
    }
    kernel_version() >= (6, 8)
}

/// Resolve an interface name to its ifindex.
pub fn ifindex(name: &str) -> Result<u32> {
    let c = std::ffi::CString::new(name)?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        anyhow::bail!("interface {name} not found");
    }
    Ok(idx)
}

/// Name of the interface carrying the main default route.
pub fn default_route_interface() -> Result<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "show", "default"])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let dev = text
        .split_whitespace()
        .skip_while(|w| *w != "dev")
        .nth(1)
        .context("no dev in default route")?;
    Ok(dev.to_string())
}

/// Load the object, write PARAM, attach every hook and hand back the maps.
/// `lan` / `wan` are (name, ifindex); `wan == None` leaves WAN attachment to
/// the dynamic watcher (or disables it).
pub fn load_and_attach(
    opts: &Opts,
    lan: &[(String, u32)],
    wan: Option<&(String, u32)>,
    cgroup_rules: bool,
    uid_rules: bool,
    src_rules: bool,
    lan_bypass: bool,
) -> Result<Datapath> {
    let ant0 = ifindex(ANT0_HOST)?;
    let param = Param {
        ant0_ifindex: ant0,
        lan_ifindex: lan.first().map(|(_, i)| *i).unwrap_or(0),
        wan_ifindex: wan.map(|(_, i)| *i).unwrap_or(0),
        // Only a fallback: MATCH is written as the 0.0.0.0/0 and ::/0 CIDR
        // entries so it can change at runtime (rule-provider updates).
        default_verdict: crate::ebpf::common::VERDICT_USERSPACE,
        dns_hijack: u8::from(opts.dns_hijack),
        cgroup_rules: u8::from(cgroup_rules),
        uid_rules: u8::from(uid_rules),
        _reserved: [0; 3],
        flow_cache: u8::from(opts.flow_cache),
        // sk_lookup hash modulus: must equal the slots listener::create publishes.
        udp_workers: opts.udp_workers,
        use_redirect_peer: u8::from(!lan.is_empty() && redirect_peer_enabled(opts)),
        src_rules: u8::from(src_rules),
        lan_bypass: u8::from(lan_bypass && !lan.is_empty()),
        new_flow_limit: opts.new_flow_limit,
        mark: opts.steering_mark,
        control_mark: opts.control_mark,
    };

    let mut ebpf = aya::EbpfLoader::new()
        .set_global("PARAM", &param, true)
        // SK_IDENTITY (sk_storage) has no aya 0.13 wrapper; Map::Unsupported
        // still hands out its fd.
        .allow_unsupported_maps()
        // Prebuilt kernel object, committed as src/ebpf/ant-ebpf.o. Rebuild it
        // with scripts/build-ebpf.sh after changing ant-ebpf/ or common.rs.
        .load(include_bytes_aligned!(
            "ant-ebpf.o"
        ))
        .context("load ant-ebpf object")?;

    // Both L2 and L3 capture entries are loaded: the dynamic WAN watcher
    // picks one per interface at runtime.
    for prog in [
        "lan_ingress",
        "lan_ingress_l3",
        "wan_egress",
        "wan_egress_l3",
        "wan_ingress",
        "wan_ingress_l3",
        "ant0_ingress",
        "ant0peer_ingress",
    ] {
        let p: &mut SchedClassifier = ebpf
            .program_mut(prog)
            .with_context(|| format!("program {prog} missing"))?
            .try_into()?;
        p.load().with_context(|| format!("load {prog} (verifier)"))?;
    }
    let sk_lookup: &mut SkLookup = ebpf
        .program_mut("tproxy_sk_lookup")
        .context("tproxy_sk_lookup missing")?
        .try_into()?;
    sk_lookup.load().context("load tproxy_sk_lookup (verifier)")?;

    for (name, _) in lan {
        let prog = LinkKind::of(name).lan_program();
        let p: &mut SchedClassifier = ebpf.program_mut(prog).context("lan program")?.try_into()?;
        p.attach(name, TcAttachType::Ingress)
            .with_context(|| format!("attach {prog} on {name}"))?;
        tracing::info!(iface = %name, program = prog, "ebpf: LAN capture attached");
    }
    if let Some((name, _)) = wan {
        let kind = LinkKind::of(name);
        for (prog, dir) in [
            (kind.wan_program(), TcAttachType::Egress),
            (kind.wan_ingress_program(), TcAttachType::Ingress),
        ] {
            let p: &mut SchedClassifier = ebpf.program_mut(prog).context("wan program")?.try_into()?;
            p.attach(name, dir)
                .with_context(|| format!("attach {prog} on {name}"))?;
        }
        tracing::info!(iface = %name, link = ?kind, "ebpf: WAN capture attached (egress + ingress observer)");
    }
    let p: &mut SchedClassifier = ebpf.program_mut("ant0_ingress").context("ant0_ingress")?.try_into()?;
    p.attach(ANT0_HOST, TcAttachType::Ingress)
        .context("attach ant0_ingress")?;

    // Proxy-namespace hooks must be attached from inside antns.
    with_antns(|| {
        let c = std::ffi::CString::new(ANT0_PEER)?;
        if unsafe { libc::if_nametoindex(c.as_ptr()) } == 0 {
            anyhow::bail!("{ANT0_PEER} not present inside antns at attach time");
        }
        let _ = run_cmd(&["tc", "qdisc", "add", "dev", ANT0_PEER, "clsact"]);
        let p: &mut SchedClassifier =
            ebpf.program_mut("ant0peer_ingress").context("ant0peer_ingress")?.try_into()?;
        p.attach(ANT0_PEER, TcAttachType::Ingress)
            .context("attach ant0peer_ingress")?;
        let s: &mut SkLookup = ebpf.program_mut("tproxy_sk_lookup").context("sk_lookup")?.try_into()?;
        let netns = super::ns::antns_fd()?;
        s.attach(&netns).context("attach tproxy_sk_lookup (antns)")?;
        Ok(())
    })?;

    let maps = StaticMaps {
        domain_route: HashMap::try_from(take_map(&mut ebpf, "DOMAIN_ROUTE")?)?,
        cgroup_rules: HashMap::try_from(take_map(&mut ebpf, "CGROUP_RULES")?)?,
        uid_rules: HashMap::try_from(take_map(&mut ebpf, "UID_RULES")?)?,
        uids_installed: 0,
        lan_bypass_v4: LpmTrie::try_from(take_map(&mut ebpf, "LAN_BYPASS_V4")?)?,
        lan_bypass_v6: LpmTrie::try_from(take_map(&mut ebpf, "LAN_BYPASS_V6")?)?,
        lan_bypass_mac: HashMap::try_from(take_map(&mut ebpf, "LAN_BYPASS_MAC")?)?,
        cgroups_installed: Default::default(),
        flow_track: HashMap::try_from(take_map(&mut ebpf, "FLOW_TRACK")?)?,
        cidr_v4: LpmTrie::try_from(take_map(&mut ebpf, "CIDR_V4")?)?,
        cidr_v6: LpmTrie::try_from(take_map(&mut ebpf, "CIDR_V6")?)?,
        src_v4: LpmTrie::try_from(take_map(&mut ebpf, "SRC_CIDR_V4")?)?,
        src_v6: LpmTrie::try_from(take_map(&mut ebpf, "SRC_CIDR_V6")?)?,
        route_generation: HashMap::try_from(take_map(&mut ebpf, "ROUTE_GENERATION")?)?,
        datapath_stats: PerCpuArray::try_from(take_map(&mut ebpf, "DATAPATH_STATS")?)?,
        installed: Default::default(),
    };
    let listen_sockets = SockMap::try_from(take_map(&mut ebpf, "LISTEN_SOCKETS")?)?;
    let sk_storage = map_data(take_map(&mut ebpf, "SK_IDENTITY")?);
    // Empty = not ready: the kernel reads "no entry" as closed.
    let datapath_state = HashMap::try_from(take_map(&mut ebpf, "DATAPATH_STATE")?)?;

    Ok(Datapath {
        maps: Some(maps),
        listen_sockets,
        sk_storage,
        datapath_state,
        ebpf: Arc::new(Mutex::new(ebpf)),
    })
}

fn take_map(ebpf: &mut aya::Ebpf, name: &str) -> Result<aya::maps::Map> {
    ebpf.take_map(name).with_context(|| format!("map {name} missing"))
}

/// Every `Map` variant wraps `MapData`; unwrap it for raw-fd access.
fn map_data(map: aya::maps::Map) -> MapData {
    use aya::maps::Map;
    match map {
        Map::Array(d)
        | Map::BloomFilter(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}
