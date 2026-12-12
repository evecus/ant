//! Transparent TCP/UDP listeners created inside `antns` and published into
//! the LISTEN_SOCKETS sockmap that the sk_lookup program assigns packets to.
//! Ported from silk `listener.rs`; every fd is non-blocking because ant's
//! the relay (relay.rs, tokio) consumes them directly.
//!
//! UDP: one group of parallel sockets per family; sk_lookup pins each flow to
//! one of them by 5-tuple hash, so each socket can own its session table.

use super::loader::Datapath;
use super::ns::with_antns;
use crate::ebpf::common::{KEY_TCP4, KEY_TCP6, KEY_UDP4_BASE, KEY_UDP6_BASE, UDP_LISTENER_MAX};
use anyhow::Result;
use std::os::fd::{FromRawFd, RawFd};

const IP_TRANSPARENT: i32 = 19;
const IPV6_TRANSPARENT: i32 = 75;
const IP_RECVORIGDSTADDR: i32 = 20;
const IPV6_RECVORIGDSTADDR: i32 = 74;

pub struct Listeners {
    pub tcp: Vec<tokio::net::TcpListener>,
    pub udp: Vec<tokio::net::UdpSocket>,
}

/// Create the listeners inside antns and register them in the sockmap.
/// `workers` must equal `Param::udp_workers` (the sk_lookup hash modulus).
pub fn create(dp: &mut Datapath, v6: bool, workers: usize) -> Result<Listeners> {
    let workers = workers.clamp(1, UDP_LISTENER_MAX as usize);
    let (tcp4, udp4) = with_antns(|| Ok((tcp_listen(false)?, udp_listen_group(false, workers)?)))?;
    let (tcp6, udp6) = if v6 {
        with_antns(|| Ok((Some(tcp_listen(true)?), udp_listen_group(true, workers)?)))?
    } else {
        (None, Vec::new())
    };

    dp.publish_listener(KEY_TCP4, tcp4)?;
    if let Some(fd) = tcp6 {
        dp.publish_listener(KEY_TCP6, fd)?;
    }
    for (i, fd) in udp4.iter().enumerate() {
        dp.publish_listener(KEY_UDP4_BASE + i as u32, *fd)?;
    }
    for (i, fd) in udp6.iter().enumerate() {
        dp.publish_listener(KEY_UDP6_BASE + i as u32, *fd)?;
    }

    let mut tcp = Vec::new();
    for fd in std::iter::once(tcp4).chain(tcp6) {
        let std = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        tcp.push(tokio::net::TcpListener::from_std(std)?);
    }
    let mut udp = Vec::new();
    for fd in udp4.into_iter().chain(udp6) {
        let std = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        udp.push(tokio::net::UdpSocket::from_std(std)?);
    }
    Ok(Listeners { tcp, udp })
}

fn setsockopt_int(fd: RawFd, level: i32, opt: i32, val: libc::c_int) -> std::io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// New non-blocking, close-on-exec socket with IP(V6)_TRANSPARENT set.
fn transparent_socket(v6: bool, ty: i32) -> Result<RawFd> {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let fd = unsafe { libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        anyhow::bail!("socket: {}", std::io::Error::last_os_error());
    }
    if let Err(e) = set_transparent_opts(fd, v6) {
        unsafe { libc::close(fd) };
        anyhow::bail!("transparent socket setup (need CAP_NET_ADMIN): {e}");
    }
    Ok(fd)
}

fn set_transparent_opts(fd: RawFd, v6: bool) -> std::io::Result<()> {
    if v6 {
        setsockopt_int(fd, libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1)?;
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    } else {
        setsockopt_int(fd, libc::IPPROTO_IP, IP_TRANSPARENT, 1)?;
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)
}

fn set_udp_opts(fd: RawFd, v6: bool) -> std::io::Result<()> {
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    if v6 {
        setsockopt_int(fd, libc::IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1)
    } else {
        setsockopt_int(fd, libc::IPPROTO_IP, IP_RECVORIGDSTADDR, 1)
    }
}

/// Bind to the wildcard address, port 0: sk_lookup assigns the socket
/// explicitly (bpf_sk_assign), bypassing the port-based lookup.
fn bind_any(fd: RawFd, v6: bool) -> std::io::Result<()> {
    let addr4 = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    let addr6 = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
        sin6_scope_id: 0,
    };
    let (ptr, len) = if v6 {
        (
            &addr6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    } else {
        (
            &addr4 as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if unsafe { libc::bind(fd, ptr, len) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn tcp_listen(v6: bool) -> Result<RawFd> {
    let fd = transparent_socket(v6, libc::SOCK_STREAM)?;
    let res = bind_any(fd, v6).and_then(|_| {
        if unsafe { libc::listen(fd, 1024) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    });
    if let Err(e) = res {
        unsafe { libc::close(fd) };
        anyhow::bail!("tcp{} listener: {e}", if v6 { "6" } else { "4" });
    }
    Ok(fd)
}

/// A group of transparent UDP sockets with RECVORIGDSTADDR (the handlers
/// read the original destination from the cmsg). SO_REUSEPORT lets the group
/// share the wildcard bind.
fn udp_listen_group(v6: bool, workers: usize) -> Result<Vec<RawFd>> {
    let mut out: Vec<RawFd> = Vec::with_capacity(workers);
    for _ in 0..workers {
        let fd = match transparent_socket(v6, libc::SOCK_DGRAM) {
            Ok(fd) => fd,
            Err(e) => {
                out.iter().for_each(|fd| unsafe {
                    libc::close(*fd);
                });
                return Err(e);
            }
        };
        if let Err(e) = set_udp_opts(fd, v6).and_then(|_| bind_any(fd, v6)) {
            unsafe { libc::close(fd) };
            out.iter().for_each(|fd| unsafe {
                libc::close(*fd);
            });
            anyhow::bail!("udp{} listener: {e}", if v6 { "6" } else { "4" });
        }
        out.push(fd);
    }
    Ok(out)
}
