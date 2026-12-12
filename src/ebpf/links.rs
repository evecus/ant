//! `antns` veth bridge, addressing and policy routing. Ported from silk
//! `datapath.rs`; link/route management shells out to `ip` on purpose (the
//! interesting parts — programs, maps, listeners — are in-process).

use super::ns::{exec_in_antns, run_cmd, run_ip_netns, NETNS_NAME};
use super::sysctl;
use super::Opts;
use anyhow::{Context, Result};

pub const ANT0_HOST: &str = "ant0";
pub const ANT0_PEER: &str = "ant0peer";
/// honk's link addressing (also hard-protected by `dst_is_special` in the
/// kernel): /32 each side plus a ULA /64 for v6.
const ANT0_V4: &str = "169.254.0.1/32";
const ANT0_V4_ADDR: &str = "169.254.0.1";
const ANT0PEER_V4: &str = "169.254.0.11/32";
const ANT0_V6: &str = "fd00:686f:6e6b::1/64";
const ANT0PEER_V6: &str = "fd00:686f:6e6b::2/64";
const ANT0_V6_GW: &str = "fd00:686f:6e6b::1";
/// Policy routing table inside antns: `local default dev lo`.
const ANTNS_TABLE: &str = "100";
/// Android: priority of the rule sending ant's own (marked) sockets to the
/// WAN's table.
const ANDROID_CONTROL_PRIO: &str = "40";

/// Kernel knobs, the veth pair, addresses and routes on both sides.
pub fn setup_links(opts: &Opts) -> Result<()> {
    // Forwarding is only needed when we capture LAN (gateway) traffic; a
    // desktop with only WAN capture keeps its setting.
    if !opts.lan.is_empty() {
        sysctl::set(&["net", "ipv4", "ip_forward"], "1");
        if opts.ipv6 {
            sysctl::set(&["net", "ipv6", "conf", "all", "forwarding"], "1");
        }
    }
    // Strict reverse-path filtering drops replies re-injected on the WAN
    // (BPF_F_INGRESS) and unmatched packets leaving antns. Effective value is
    // max(all, iface), so `all` has to go to 0 too.
    for ifc in ["all", "default"] {
        sysctl::set(&["net", "ipv4", "conf", ifc, "rp_filter"], "0");
    }
    for ifc in &opts.lan {
        sysctl::set(&["net", "ipv4", "conf", ifc.as_str(), "rp_filter"], "0");
    }

    // Fresh veth pair every start.
    let _ = run_cmd(&["ip", "link", "del", ANT0_HOST]);
    // Linux: create with the peer directly in the named netns. Android's `ip`
    // rejects netns names, so it goes host-create + move-by-pid.
    let direct_ok = !super::ns::is_android()
        && match run_cmd(&[
            "ip", "link", "add", ANT0_HOST, "type", "veth", "peer", "name", ANT0_PEER, "netns",
            NETNS_NAME,
        ]) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "veth create with netns name failed; trying host-then-move");
                let _ = run_cmd(&["ip", "link", "del", ANT0_HOST]);
                let _ = run_cmd(&["ip", "link", "del", ANT0_PEER]);
                false
            }
        };
    if !direct_ok {
        run_cmd(&["ip", "link", "add", ANT0_HOST, "type", "veth", "peer", "name", ANT0_PEER])
            .context("ip link add veth (host)")?;
        super::ns::move_link_to_antns(ANT0_PEER)?;
    }
    run_ip_netns(&["link", "show", ANT0_PEER])
        .with_context(|| format!("{ANT0_PEER} missing in netns {NETNS_NAME} after veth create"))?;

    run_cmd(&["ip", "addr", "add", ANT0_V4, "dev", ANT0_HOST])?;
    if opts.ipv6 {
        let _ = run_cmd(&["ip", "addr", "add", ANT0_V6, "dev", ANT0_HOST]);
    }
    run_cmd(&["ip", "link", "set", ANT0_HOST, "up"])?;
    // ant0 is ours: a clsact here is harmless (it dies with the link) and
    // lets aya fall back to netlink attach if TCX is unavailable.
    let _ = run_cmd(&["tc", "qdisc", "add", "dev", ANT0_HOST, "clsact"]);
    sysctl::set(&["net", "ipv4", "conf", ANT0_HOST, "rp_filter"], "0");
    sysctl::set(&["net", "ipv4", "conf", ANT0_HOST, "accept_local"], "1");

    let ant0_mac = link_mac(ANT0_HOST)?;
    run_ip_netns(&["link", "set", "lo", "up"])?;
    run_ip_netns(&["addr", "add", ANT0PEER_V4, "dev", ANT0_PEER])?;
    if opts.ipv6 {
        let _ = run_ip_netns(&["addr", "add", ANT0PEER_V6, "dev", ANT0_PEER]);
    }
    run_ip_netns(&["link", "set", ANT0_PEER, "up"])?;

    // Like honk: no reverse-path filtering and accept "local" sources inside
    // antns, otherwise redirected packets can be dropped before the
    // transparent listeners see them. These live and die with antns.
    for key in [
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.all.accept_local=1",
        "net.ipv4.conf.all.route_localnet=1",
        "net.ipv4.conf.ant0peer.rp_filter=0",
        "net.ipv4.conf.ant0peer.accept_local=1",
        "net.ipv4.conf.ant0peer.route_localnet=1",
        "net.ipv4.conf.lo.accept_local=1",
        "net.ipv4.conf.lo.route_localnet=1",
    ] {
        let _ = exec_in_antns(&["sysctl", "-w", key]);
    }
    let _ = exec_in_antns(&["tc", "qdisc", "add", "dev", ANT0_PEER, "clsact"]);

    // Host -> peer reachability. Only the peer's /32: silk routed the whole
    // 169.254.0.0/16 into its veth, which also swallows cloud metadata
    // (169.254.169.254) and any other link-local use on the host.
    let _ = run_cmd(&["ip", "route", "replace", ANT0PEER_V4, "dev", ANT0_HOST, "src", ANT0_V4_ADDR]);

    // Replies leave antns via ant0peer. Addresses are /32, so the gateway is
    // not in any subnet: `onlink` accepts it, and the static neighbour entry
    // makes it resolvable without ARP. `replace` keeps restarts idempotent.
    run_ip_netns(&["route", "replace", "default", "via", ANT0_V4_ADDR, "dev", ANT0_PEER, "onlink"])?;
    if opts.ipv6 {
        let _ = run_ip_netns(&["-6", "route", "replace", "default", "via", ANT0_V6_GW, "dev", ANT0_PEER, "onlink"]);
    }
    run_ip_netns(&[
        "neigh", "replace", ANT0_V4_ADDR, "lladdr", &ant0_mac, "dev", ANT0_PEER, "nud", "permanent",
    ])?;

    // Steered packets are delivered to local transparent sockets: a "local
    // default" route on lo, selected by the steering mark.
    let mark = format!("{:#x}", opts.steering_mark);
    let _ = run_ip_netns(&["rule", "del", "fwmark", &mark, "table", ANTNS_TABLE]);
    run_ip_netns(&["rule", "add", "fwmark", &mark, "table", ANTNS_TABLE])?;
    run_ip_netns(&["route", "replace", "local", "default", "dev", "lo", "table", ANTNS_TABLE])?;
    if opts.ipv6 {
        let _ = run_ip_netns(&["-6", "rule", "del", "fwmark", &mark, "table", ANTNS_TABLE]);
        let _ = run_ip_netns(&["-6", "rule", "add", "fwmark", &mark, "table", ANTNS_TABLE]);
        let _ = run_ip_netns(&["-6", "route", "replace", "local", "default", "dev", "lo", "table", ANTNS_TABLE]);
    }
    Ok(())
}

fn link_mac(name: &str) -> Result<String> {
    let out = std::process::Command::new("ip")
        .args(["-o", "link", "show", name])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mac = text
        .split_whitespace()
        .skip_while(|w| *w != "link/ether")
        .nth(1)
        .context("no mac")?;
    Ok(mac.to_string())
}

/// Android routes by fwmark: netd's rules match the low 16 bits as a netId.
/// ant's SO_MARK is not a real netId, so marked sockets (node dials, DNS
/// upstream) fall through to `unreachable`. Send exactly-`mark` traffic to
/// the table of the WAN interface instead. No-op off Android.
pub fn setup_android_control_route(wan: Option<&str>, control_mark: u32) {
    if !super::ns::is_android() {
        return;
    }
    let Some(wan) = wan else { return };
    let mark = format!("{control_mark:#x}/0xffffffff");
    let table = android_table_for(wan).unwrap_or_else(|| wan.to_string());
    for fam in [None, Some("-6")] {
        let mut del: Vec<&str> = vec!["ip"];
        let mut add: Vec<&str> = vec!["ip"];
        if let Some(f) = fam {
            del.push(f);
            add.push(f);
        }
        del.extend(["rule", "del", "fwmark", &mark, "priority", ANDROID_CONTROL_PRIO]);
        add.extend(["rule", "add", "fwmark", &mark, "lookup", &table, "priority", ANDROID_CONTROL_PRIO]);
        while run_cmd(&del).is_ok() {}
        if let Err(e) = run_cmd(&add) {
            tracing::warn!(error = %format!("{e:#}"), family = ?fam, "android control-socket rule failed");
        }
    }
    tracing::debug!(%table, %wan, "android: ant's sockets (mark {mark}) routed via wan table");
}

/// Remove the Android control-socket rules installed above.
pub fn cleanup_android_control_route(control_mark: u32) {
    if !super::ns::is_android() {
        return;
    }
    let mark = format!("{control_mark:#x}/0xffffffff");
    for fam in [None, Some("-6")] {
        let mut a: Vec<&str> = vec!["ip"];
        if let Some(f) = fam {
            a.push(f);
        }
        a.extend(["rule", "del", "fwmark", &mark, "priority", ANDROID_CONTROL_PRIO]);
        while run_cmd(&a).is_ok() {}
    }
}

/// Find the routing table Android assigned to `iface` (name or number, exactly
/// as `ip` prints it, so it can be fed back to `ip rule ... lookup`).
fn android_table_for(iface: &str) -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if !line.starts_with("default") {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        if !w.windows(2).any(|p| p[0] == "dev" && p[1] == iface) {
            continue;
        }
        if let Some(i) = w.iter().position(|x| *x == "table") {
            if let Some(t) = w.get(i + 1) {
                return Some((*t).to_string());
            }
        }
    }
    None
}

/// Remove host-side routes (the veth itself is deleted by `ns::cleanup`,
/// which takes its routes and addresses with it).
pub fn cleanup_host_routes() {
    let _ = run_cmd(&["ip", "route", "del", ANT0PEER_V4, "dev", ANT0_HOST]);
}
