//! Persistent cache backed by [redb](https://github.com/cberner/redb).
//!
//! Enabled only when top-level `cache: true` (default false).
//!
//! Tables:
//! - `selected` — proxy-group select choices (group → member)
//! - `dns`      — DNS response cache (domain|qtype → body + expiry)
//! - `fakeip`   — domain → ip string, and `ip:`+ip → domain reverse index
//!
//! Rule-providers always use files and are not stored here.

use anyhow::{Context, Result};
use redb::{Database, Durability, ReadableTable, TableDefinition};
use std::collections::HashMap;
use std::sync::Mutex;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info};

const SELECTED: TableDefinition<'_, &str, &str> = TableDefinition::new("selected");
/// value layout: 8-byte BE expiry unix secs + body bytes
const DNS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("dns");
/// key = domain or "ip:<addr>"; value = ip string or domain
const FAKEIP: TableDefinition<'_, &str, &str> = TableDefinition::new("fakeip");

/// Shared on-disk cache.
pub struct AppCache {
    db: Database,
    /// Write-behind buffers: DNS answers / fake-ip mappings are queued here and
    /// committed together in one transaction, instead of one fsync'd commit per
    /// DNS query (hammers flash storage on routers / phones).
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    dns: HashMap<String, Vec<u8>>,
    fakeip: Vec<(String, String)>,
}

/// Flush interval of the background writer.
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
/// Flush early once this many entries are queued.
const FLUSH_THRESHOLD: usize = 512;

impl AppCache {
    pub fn open(path: impl AsRef<Path>) -> Result<Arc<Self>> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create cache dir {parent:?}"))?;
            }
        }
        let db = Database::create(path)
            .with_context(|| format!("open redb cache at {path:?}"))?;
        {
            let txn = db.begin_write().context("redb begin_write (init)")?;
            {
                let _ = txn.open_table(SELECTED)?;
                let _ = txn.open_table(DNS)?;
                let _ = txn.open_table(FAKEIP)?;
            }
            txn.commit().context("redb commit (init)")?;
        }
        info!(path = %path.display(), "app cache ready (redb)");
        let this = Arc::new(Self { db, pending: Mutex::new(Pending::default()) });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&this);
            handle.spawn(async move {
                let mut tick = tokio::time::interval(FLUSH_INTERVAL);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(c) = weak.upgrade() else { break };
                    let _ = tokio::task::spawn_blocking(move || c.flush()).await;
                }
            });
        }
        Ok(this)
    }

    /// Commit all queued DNS / fake-ip writes in a single transaction.
    pub fn flush(&self) {
        let batch = match self.pending.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => return,
        };
        if batch.dns.is_empty() && batch.fakeip.is_empty() {
            return;
        }
        let res = (|| -> Result<()> {
            let mut txn = self.db.begin_write().context("redb begin_write")?;
            // Pure cache: a lost tail after a crash is fine, skip the fsync.
            txn.set_durability(Durability::Eventual);
            {
                let mut t = txn.open_table(DNS)?;
                for (k, v) in &batch.dns {
                    t.insert(k.as_str(), v.as_slice())?;
                }
                let mut f = txn.open_table(FAKEIP)?;
                for (domain, ip) in &batch.fakeip {
                    f.insert(domain.as_str(), ip.as_str())?;
                    f.insert(format!("ip:{ip}").as_str(), domain.as_str())?;
                }
            }
            txn.commit()?;
            Ok(())
        })();
        match res {
            Ok(()) => debug!(dns = batch.dns.len(), fakeip = batch.fakeip.len(), "cache flushed"),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "cache flush failed"),
        }
    }

    fn queue_len_after<F: FnOnce(&mut Pending)>(&self, f: F) -> usize {
        match self.pending.lock() {
            Ok(mut g) => {
                f(&mut g);
                g.dns.len() + g.fakeip.len()
            }
            Err(_) => 0,
        }
    }

    // ── select ─────────────────────────────────────────────────────

    pub fn get_selected(&self, group: &str) -> Option<String> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(SELECTED).ok()?;
        match table.get(group) {
            Ok(Some(v)) => Some(v.value().to_string()),
            _ => None,
        }
    }

    pub fn put_selected(&self, group: &str, member: &str) -> Result<()> {
        let txn = self.db.begin_write().context("redb begin_write")?;
        {
            let mut table = txn.open_table(SELECTED)?;
            table.insert(group, member)?;
        }
        txn.commit()?;
        debug!(group, selected = %member, "select cache stored");
        Ok(())
    }

    pub fn get(&self, group: &str) -> Option<String> {
        self.get_selected(group)
    }

    pub fn put(&self, group: &str, member: &str) -> Result<()> {
        self.put_selected(group, member)
    }

    // ── DNS response cache ─────────────────────────────────────────

    fn dns_key(domain: &str, qtype: u16) -> String {
        format!("{}|{qtype}", domain.to_ascii_lowercase())
    }

    pub fn dns_get(&self, domain: &str, qtype: u16) -> Option<Vec<u8>> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(DNS).ok()?;
        let key = Self::dns_key(domain, qtype);
        let v = table.get(key.as_str()).ok()??;
        let data = v.value();
        if data.len() < 8 {
            return None;
        }
        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&data[..8]);
        let exp = u64::from_be_bytes(exp_bytes);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs();
        if now >= exp {
            return None;
        }
        Some(data[8..].to_vec())
    }

    pub fn dns_put(&self, domain: &str, qtype: u16, body: &[u8], ttl: Duration) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let exp = now.saturating_add(ttl.as_secs().max(1));
        let mut val = Vec::with_capacity(8 + body.len());
        val.extend_from_slice(&exp.to_be_bytes());
        val.extend_from_slice(body);
        let key = Self::dns_key(domain, qtype);
        if self.queue_len_after(|p| {
            p.dns.insert(key, val);
        }) >= FLUSH_THRESHOLD
        {
            self.flush();
        }
        Ok(())
    }

    /// Every unexpired DNS answer on disk: (domain, qtype, body). Used by the
    /// eBPF datapath to re-publish per-IP verdicts after a restart (the
    /// kernel maps start empty). Pending write-behind entries are flushed
    /// first so nothing just answered is missed.
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn dns_load_all(&self) -> Vec<(String, u16, Vec<u8>)> {
        self.flush();
        let mut out = Vec::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let Ok(txn) = self.db.begin_read() else {
            return out;
        };
        let Ok(table) = txn.open_table(DNS) else {
            return out;
        };
        let Ok(iter) = table.iter() else {
            return out;
        };
        for item in iter.flatten() {
            let key = item.0.value();
            let data = item.1.value();
            let Some((domain, qtype)) = key.rsplit_once('|') else {
                continue;
            };
            let Ok(qtype) = qtype.parse::<u16>() else {
                continue;
            };
            if data.len() < 8 {
                continue;
            }
            let mut exp = [0u8; 8];
            exp.copy_from_slice(&data[..8]);
            if now >= u64::from_be_bytes(exp) {
                continue;
            }
            out.push((domain.to_string(), qtype, data[8..].to_vec()));
        }
        out
    }

    // ── Fake-IP ────────────────────────────────────────────────────

    /// Load all domain↔ip mappings. Returns (domain, ip_str) pairs.
    pub fn fakeip_load_all(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let txn = match self.db.begin_read() {
            Ok(t) => t,
            Err(_) => return out,
        };
        let table = match txn.open_table(FAKEIP) {
            Ok(t) => t,
            Err(_) => return out,
        };
        let iter = match table.iter() {
            Ok(i) => i,
            Err(_) => return out,
        };
        for item in iter.flatten() {
            let k = item.0.value().to_string();
            if k.starts_with("ip:") {
                continue;
            }
            let v = item.1.value().to_string();
            out.push((k, v));
        }
        out
    }

    pub fn fakeip_put(&self, domain: &str, ip: &str) -> Result<()> {
        if self.queue_len_after(|p| p.fakeip.push((domain.to_string(), ip.to_string())))
            >= FLUSH_THRESHOLD
        {
            self.flush();
        }
        Ok(())
    }
}

impl Drop for AppCache {
    fn drop(&mut self) {
        self.flush();
    }
}
