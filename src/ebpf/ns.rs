//! Proxy namespace (`antns`) ownership. Ported from silk `ns.rs`.
//!
//! Android reality (AOSP iproute2):
//! - `/run` and `/var/run` usually do not exist or are unusable.
//! - Android's `ip` is compiled with a ROM-specific NETNS_RUN_DIR, so
//!   `ip ... netns antns` / `ip -n antns` fail with "Invalid netns value".
//! - On Android the namespace is therefore held by fd only (unshare), and
//!   every later operation addresses it by fd / pid, never by name.

use anyhow::{Context, Result};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

static ANTNS: OnceLock<OwnedFd> = OnceLock::new();
static ENTER_LOCK: Mutex<()> = Mutex::new(());

pub const NETNS_NAME: &str = "antns";

/// Best-effort Android detection (root daemon on phone).
pub fn is_android() -> bool {
    cfg!(target_os = "android")
        || Path::new("/system/build.prop").exists()
        || Path::new("/system/bin/app_process").exists()
        || std::env::var_os("ANDROID_ROOT").is_some()
}

/// A fresh fd referring to the proxy namespace (for aya `SkLookup::attach`).
pub fn antns_fd() -> Result<OwnedFd> {
    let ns = ANTNS.get().context("antns not created")?;
    Ok(ns.try_clone()?)
}

/// Create the proxy namespace and retain its fd for the process lifetime.
pub fn create_antns() -> Result<()> {
    if is_android() {
        create_antns_fd()
    } else {
        create_antns_named()
    }
}

/// Linux: standard named netns under /run/netns.
fn create_antns_named() -> Result<()> {
    // A stale namespace from a crashed run would keep old links/routes.
    let _ = run_cmd(&["ip", "netns", "del", NETNS_NAME]);
    run_cmd(&["ip", "netns", "add", NETNS_NAME]).context("ip netns add antns")?;
    let path = find_netns_file(NETNS_NAME)
        .context("ip netns add succeeded but the netns file could not be found")?;
    tracing::debug!(path = %path.display(), "found netns file");
    let f = std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let fd: OwnedFd = f.into();
    if is_host_ns(fd.as_raw_fd())? {
        anyhow::bail!("opened {} but it is the host netns (inode match)", path.display());
    }
    ANTNS.set(fd).ok().context("antns already created")?;
    Ok(())
}

/// Android: fd-based namespace (no name).
fn create_antns_fd() -> Result<()> {
    let _ = run_cmd(&["ip", "netns", "del", NETNS_NAME]); // stale leftovers, best effort
    let fd = unshare_netns_fd().context("unshare(CLONE_NEWNET) failed")?;
    if is_host_ns(fd.as_raw_fd())? {
        anyhow::bail!("unshare produced the host netns (inode match)");
    }
    ANTNS.set(fd).ok().context("antns already created")?;
    tracing::info!("antns ready (fd-based, no netns name)");
    Ok(())
}

/// Open a new network namespace from a throw-away thread: `unshare` only
/// affects the calling thread, which then exits while the opened nsfs fd
/// keeps the namespace alive. (silk passed the fd over a socketpair; a
/// thread's return value is enough.)
fn unshare_netns_fd() -> Result<OwnedFd> {
    std::thread::spawn(|| -> Result<OwnedFd> {
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            anyhow::bail!("unshare(CLONE_NEWNET): {}", std::io::Error::last_os_error());
        }
        let f = std::fs::File::open("/proc/thread-self/ns/net").context("open thread-self ns/net")?;
        Ok(f.into())
    })
    .join()
    .map_err(|_| anyhow::anyhow!("unshare thread panicked"))?
}

/// Spawn `args` as a child process whose network namespace is `antns`.
fn antns_command(args: &[&str]) -> Result<std::process::Command> {
    use std::os::unix::process::CommandExt;
    let raw = ANTNS.get().context("antns not created")?.as_raw_fd();
    let mut cmd = std::process::Command::new(args[0]);
    cmd.args(&args[1..]);
    unsafe {
        cmd.pre_exec(move || {
            if libc::setns(raw, libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

/// Run a command (e.g. `ip ...`, `sysctl ...`) inside antns, by fd.
fn run_in_antns(args: &[&str]) -> Result<()> {
    tracing::debug!(cmd = %args.join(" "), "exec in antns");
    let out = antns_command(args)?
        .output()
        .with_context(|| format!("spawn {} in antns", args[0]))?;
    if !out.status.success() {
        anyhow::bail!(
            "`{}` (in antns) failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Move an existing host link into antns. Android's `ip` cannot resolve netns
/// names, so it gets the pid of a helper process living in antns instead.
pub fn move_link_to_antns(dev: &str) -> Result<()> {
    if !is_android() {
        return run_cmd(&["ip", "link", "set", dev, "netns", NETNS_NAME])
            .with_context(|| format!("ip link set {dev} netns {NETNS_NAME}"));
    }
    let mut child = antns_command(&["sleep", "30"])?
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("spawn helper process inside antns")?;
    let pid = child.id().to_string();
    let res = run_cmd(&["ip", "link", "set", dev, "netns", &pid]);
    let _ = child.kill();
    let _ = child.wait();
    res.with_context(|| format!("ip link set {dev} netns <pid {pid}>"))
}

fn find_netns_file(name: &str) -> Result<PathBuf> {
    for p in [
        format!("/run/netns/{name}"),
        format!("/var/run/netns/{name}"),
        format!("/mnt/run/netns/{name}"),
        format!("/mnt/vendor/netns/{name}"),
        format!("/data/vendor/var/run/netns/{name}"),
    ] {
        let path = Path::new(&p);
        if path.exists() {
            return Ok(path.to_path_buf());
        }
    }
    anyhow::bail!("netns file for {name} not found")
}

fn is_host_ns(fd: RawFd) -> Result<bool> {
    let f = std::fs::File::open("/proc/thread-self/ns/net")?;
    Ok(ns_inode(fd)? == ns_inode(f.as_raw_fd())?)
}

fn ns_inode(fd: RawFd) -> Result<u64> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        anyhow::bail!("fstat ns: {}", std::io::Error::last_os_error());
    }
    Ok(st.st_ino as u64)
}

/// Run `f` inside `antns`, restoring the caller's namespace on all paths.
/// Never call this around an `.await` point: setns(2) is per-thread.
pub fn with_antns<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let ns = ANTNS.get().context("antns not created")?.as_raw_fd();
    let _guard = ENTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: OwnedFd = std::fs::File::open("/proc/thread-self/ns/net")
        .context("open current ns")?
        .into();
    if unsafe { libc::setns(ns, libc::CLONE_NEWNET) } != 0 {
        anyhow::bail!("setns antns: {}", std::io::Error::last_os_error());
    }
    let out = f();
    if unsafe { libc::setns(saved.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        // Continuing in the wrong namespace would send every later socket of
        // this thread into antns.
        tracing::error!("failed to restore host netns; aborting");
        std::process::abort();
    }
    out
}

pub fn run_cmd(args: &[&str]) -> Result<()> {
    tracing::debug!(cmd = %args.join(" "), "exec");
    let out = std::process::Command::new(args[0])
        .args(&args[1..])
        .output()
        .with_context(|| format!("spawn {}", args[0]))?;
    if !out.status.success() {
        anyhow::bail!(
            "`{}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// `ip <args>` inside antns.
pub fn run_ip_netns(args: &[&str]) -> Result<()> {
    let mut full: Vec<&str> = vec!["ip"];
    if is_android() {
        full.extend_from_slice(args);
        run_in_antns(&full)
    } else {
        full.extend_from_slice(&["-n", NETNS_NAME]);
        full.extend_from_slice(args);
        run_cmd(&full)
    }
}

/// Run an arbitrary command (sysctl, tc, ...) inside antns on either platform.
pub fn exec_in_antns(args: &[&str]) -> Result<()> {
    if is_android() {
        run_in_antns(args)
    } else {
        let mut full: Vec<&str> = vec!["ip", "netns", "exec", NETNS_NAME];
        full.extend_from_slice(args);
        run_cmd(&full)
    }
}

/// Remove the veth pair and the namespace. TC programs on the capture
/// interfaces are TCX links owned by the loaded `Ebpf`; they go away when it
/// is dropped (or the process exits), so no `tc qdisc del` on interfaces we
/// do not own — that would also wipe other users' filters (SQM, other eBPF).
pub fn cleanup(proxy_link: &str) {
    if let Err(e) = run_cmd(&["ip", "link", "del", proxy_link]) {
        tracing::debug!("cleanup link {proxy_link}: {e:#}");
    }
    if let Err(e) = run_cmd(&["ip", "netns", "del", NETNS_NAME]) {
        tracing::debug!("cleanup netns: {e:#}");
    }
}
