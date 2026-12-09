//! Dynamic WAN capture (`ebpf.wan: dynamic`, and `auto` on Android).
//! Ported from silk `wan_watch.rs`.
//!
//! A phone switches between wlan0 and rmnet_data*/ccmni* at will, so a single
//! fixed `wan_egress` attachment only works on one of them. This watcher polls
//! the routing tables (Android keeps default routes in per-network tables),
//! attaches the WAN program to every interface that currently has a default
//! route, detaches from ones that vanished or were re-created (new ifindex),
//! and keeps the Android control-socket rule on the primary network's table.

use super::links::setup_android_control_route;
use super::loader::LinkKind;
use anyhow::{Context, Result};
use aya::programs::{tc::SchedClassifierLinkId, SchedClassifier, TcAttachType};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct WanWatcher {
    ebpf: Arc<Mutex<aya::Ebpf>>,
    control_mark: u32,
    /// name -> (ifindex, [(program, link id)]): egress capture + ingress
    /// observer. Detach needs the same program.
    attached: HashMap<String, (u32, Vec<(&'static str, SchedClassifierLinkId)>)>,
    primary: Option<String>,
}

impl WanWatcher {
    pub fn new(ebpf: Arc<Mutex<aya::Ebpf>>, control_mark: u32) -> Self {
        Self { ebpf, control_mark, attached: HashMap::new(), primary: None }
    }

    /// Reconcile attachments with the interfaces that currently have a default route.
    pub fn sync(&mut self) {
        let ifaces = active_interfaces();

        let stale: Vec<String> = self
            .attached
            .iter()
            .filter(|(n, (idx, _))| !ifaces.iter().any(|(m, j)| m == *n && j == idx))
            .map(|(n, _)| n.clone())
            .collect();
        for n in stale {
            if let Some((_, links)) = self.attached.remove(&n) {
                for (prog, id) in links {
                    self.detach_link(prog, id);
                }
                tracing::info!(iface = %n, "ebpf: WAN capture detached (interface gone or re-created)");
            }
        }

        for (name, idx) in &ifaces {
            if self.attached.contains_key(name) {
                continue;
            }
            let kind = LinkKind::of(name);
            let egress = kind.wan_program();
            let id = match self.attach(egress, name, TcAttachType::Egress) {
                Ok(id) => id,
                Err(e) => {
                    tracing::warn!(iface = %name, program = egress, error = %format!("{e:#}"), "ebpf: attach WAN capture failed");
                    continue;
                }
            };
            let mut links = vec![(egress, id)];
            // The ingress observer is best-effort: without it only UDP
            // server-reply detection is lost on this interface.
            let ingress = kind.wan_ingress_program();
            match self.attach(ingress, name, TcAttachType::Ingress) {
                Ok(id) => links.push((ingress, id)),
                Err(e) => tracing::warn!(iface = %name, program = ingress, error = %format!("{e:#}"), "ebpf: attach WAN ingress observer failed"),
            }
            tracing::info!(iface = %name, ifindex = idx, link = ?kind, "ebpf: WAN capture attached");
            self.attached.insert(name.clone(), (*idx, links));
        }

        let primary = pick_primary(&ifaces);
        if primary != self.primary {
            tracing::info!(from = ?self.primary, to = ?primary, "ebpf: primary network changed");
            self.primary = primary.clone();
            setup_android_control_route(primary.as_deref(), self.control_mark);
        }
    }

    fn attach(&self, prog: &str, name: &str, dir: TcAttachType) -> Result<SchedClassifierLinkId> {
        let mut ebpf = self.ebpf.lock().unwrap_or_else(|e| e.into_inner());
        let p: &mut SchedClassifier = ebpf
            .program_mut(prog)
            .with_context(|| format!("{prog} missing"))?
            .try_into()?;
        Ok(p.attach(name, dir)?)
    }

    fn detach_link(&self, prog: &str, id: SchedClassifierLinkId) {
        let mut ebpf = self.ebpf.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prog) = ebpf.program_mut(prog) {
            if let Ok(p) = TryInto::<&mut SchedClassifier>::try_into(prog) {
                let _ = p.detach(id);
            }
        }
    }

    /// Detach everything (shutdown).
    pub fn detach_all(&mut self) {
        let all: Vec<_> = self.attached.drain().collect();
        for (_, (_, links)) in all {
            for (prog, id) in links {
                self.detach_link(prog, id);
            }
        }
    }
}

pub fn spawn(w: Arc<Mutex<WanWatcher>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let w2 = w.clone();
            let _ = tokio::task::spawn_blocking(move || {
                w2.lock().unwrap_or_else(|e| e.into_inner()).sync();
            })
            .await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
}

/// Interfaces (name, ifindex) that currently carry a default route in any table.
fn active_interfaces() -> Vec<(String, u32)> {
    let Ok(out) = std::process::Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        if !line.starts_with("default") {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        let Some(n) = w.iter().position(|x| *x == "dev").and_then(|i| w.get(i + 1)) else {
            continue;
        };
        let n = n.to_string();
        if n == "lo"
            || ["ant", "tun", "dummy", "docker", "veth", "br-", "virbr"]
                .iter()
                .any(|p| n.starts_with(p))
        {
            continue;
        }
        if !names.contains(&n) {
            names.push(n);
        }
    }
    names
        .into_iter()
        .filter_map(|n| {
            let idx = super::loader::ifindex(&n).ok()?;
            Some((n, idx))
        })
        .collect()
}

/// Android prefers Wi-Fi/ethernet over cellular; mirror that.
fn pick_primary(ifaces: &[(String, u32)]) -> Option<String> {
    for prefix in ["wlan", "eth"] {
        if let Some((n, _)) = ifaces.iter().find(|(n, _)| n.starts_with(prefix)) {
            return Some(n.clone());
        }
    }
    ifaces.first().map(|(n, _)| n.clone())
}
