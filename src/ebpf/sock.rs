//! Socket plumbing of the eBPF datapath's relay: reading the original
//! destination of transparent UDP datagrams and sending replies whose source
//! address is that destination (raw sockets created inside `antns`).
//!
//! Deliberately independent of `inbound::tproxy`: the eBPF datapath shares no
//! code with the TPROXY inbound.

use anyhow::{Context, Result};
use etherparse::PacketBuilder;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use tokio::net::UdpSocket;

/// Raw sockets used to spoof the reply source address, one per family. Raw
/// sockets route in the namespace they were created in, so the datapath
/// creates them inside `antns` (replies must leave through `ant0peer`).
pub struct RawSockets {
    v4: Option<Socket>,
    v6: Option<Socket>,
}

fn new_raw_socket(v6: bool) -> io::Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
    socket.set_nonblocking(true)?;
    if v6 {
        // IPV6_HDRINCL
        let opt: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                36,
                &opt as *const _ as *const libc::c_void,
                std::mem::size_of_val(&opt) as libc::socklen_t,
            );
        }
    }
    Ok(socket)
}

impl RawSockets {
    pub fn for_families(v4: bool, v6: bool) -> io::Result<Self> {
        Ok(Self {
            v4: if v4 { Some(new_raw_socket(false)?) } else { None },
            v6: if v6 { Some(new_raw_socket(true)?) } else { None },
        })
    }

    /// Send `buf` to `dst` as a UDP datagram whose source is `src`.
    pub fn send_from(&self, buf: &[u8], dst: SocketAddr, src: SocketAddr) -> Result<()> {
        let socket = match dst {
            SocketAddr::V4(_) => self.v4.as_ref(),
            SocketAddr::V6(_) => self.v6.as_ref(),
        }
        .context("no raw socket for this address family")?;
        let packet = match (src, dst) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                let b = PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64).udp(s.port(), d.port());
                let mut p = Vec::with_capacity(b.size(buf.len()));
                b.write(&mut p, buf).map_err(|e| anyhow::anyhow!("build udp v4 packet: {e}"))?;
                p
            }
            (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                let b = PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64).udp(s.port(), d.port());
                let mut p = Vec::with_capacity(b.size(buf.len()));
                b.write(&mut p, buf).map_err(|e| anyhow::anyhow!("build udp v6 packet: {e}"))?;
                p
            }
            _ => anyhow::bail!("udp reply family mismatch src={src} dst={dst}"),
        };
        let dst_sa = socket2::SockAddr::from(dst);
        let ret = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                dst_sa.as_ptr(),
                dst_sa.len(),
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock {
                return Err(err.into());
            }
        }
        Ok(())
    }
}

/// Next datagram of a transparent socket: (length, client, original
/// destination). `try_io` clears the readiness on WouldBlock; a bare
/// `readable().await` would spin one core.
pub async fn recv_origdst(sock: &UdpSocket, buf: &mut [u8]) -> Result<(usize, SocketAddr, SocketAddr)> {
    use tokio::io::Interest;
    loop {
        let ready = sock.ready(Interest::READABLE).await?;
        if !ready.is_readable() {
            continue;
        }
        match sock.try_io(Interest::READABLE, || recvmsg_origdst(sock.as_raw_fd(), buf)) {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn recvmsg_origdst(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    unsafe {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
        let mut cmsg_buf = [0u8; 256];
        let mut src: libc::sockaddr_storage = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src as *mut _ as *mut _;
        msg.msg_namelen = std::mem::size_of_val(&src) as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg_buf.len() as _;

        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = sockaddr_to_socket_addr(&src, msg.msg_namelen)
            .map(crate::app::sockopt::canonical)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad peer addr"))?;

        let mut dest = peer;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_IP && (*cmsg).cmsg_type == libc::IP_RECVORIGDSTADDR {
                let sa = *(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in);
                dest = SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)).into(),
                    u16::from_be(sa.sin_port),
                );
                break;
            }
            // IPV6_RECVORIGDSTADDR == IPV6_ORIGDSTADDR == 74
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6 && (*cmsg).cmsg_type == 74 {
                let sa = *(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6);
                dest = SocketAddr::new(
                    std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr).into(),
                    u16::from_be(sa.sin6_port),
                );
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok((n as usize, peer, dest))
    }
}

fn sockaddr_to_socket_addr(ss: &libc::sockaddr_storage, len: u32) -> Option<SocketAddr> {
    unsafe {
        match ss.ss_family as i32 {
            libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)).into(),
                    u16::from_be(sa.sin_port),
                ))
            }
            libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in6);
                Some(SocketAddr::new(
                    std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr).into(),
                    u16::from_be(sa.sin6_port),
                ))
            }
            _ => None,
        }
    }
}
