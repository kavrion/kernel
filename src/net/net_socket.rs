//! UDP/TCP/UNIX union behind [`crate::fd::FdObject::Socket`].
//!
//! The concrete types live in their own modules ([`UdpSocket`] in [`super`],
//! [`TcpSocket`] in [`super::tcp_socket`] and [`UnixSocket`] in
//! [`super::unix_socket`]); this enum only dispatches the common descriptor
//! semantics. Accepted handles are created with [`super::TcpSocket::from_accepted`]
//! or the `AF_UNIX` accept queue and installed through
//! [`crate::fd::fd_tcp_accepted`].

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::{KernelError, KernelResult};

use kernel_net::unix::{UnixAddr, UnixSocketType};

use super::{
    IcmpSocket, Ipv4Addr, NetlinkSocket, SockOptValue, TcpSocket, TimestampState, UdpSocket,
    UnixSocket,
};

/// Network socket behind one descriptor: UDP datagrams, a TCP stream, a
/// local `AF_UNIX` socket or an `AF_NETLINK` socket.
pub enum NetSocket {
    /// Datagram socket.
    Udp(UdpSocket),
    /// ICMP ping (`SOCK_DGRAM`) or raw (`SOCK_RAW`) socket.
    Icmp(IcmpSocket),
    /// Stream socket (client, listener or accepted connection).
    Tcp(TcpSocket),
    /// Local socket (pair, datagram or stream listener/connection).
    Unix(UnixSocket),
    /// Netlink socket (route or kobject uevent).
    Netlink(NetlinkSocket),
}

/// A connection returned by [`NetSocket::accept`].
///
/// The completion path of `Pending::NetAccept` is shared by TCP and UNIX; the
/// enum keeps the concrete handle typed while `peer_addr()` preserves the
/// `(IPv4, port)` shape that path already writes for TCP. UNIX peers report
/// the placeholder `0.0.0.0:0`; the syscall layer branches on the family and
/// writes a real `sockaddr_un` when it installs the descriptor immediately.
pub enum AcceptedSocket {
    /// Accepted TCP connection.
    Tcp(TcpSocket),
    /// Accepted UNIX stream connection.
    Unix(UnixSocket),
}

impl AcceptedSocket {
    /// Connected peer for the TCP completion path.
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Tcp(socket) => socket.peer_addr(),
            Self::Unix(_) => Some((Ipv4Addr::ANY, 0)),
        }
    }

    /// UNIX peer address, `None` for an unnamed peer.
    pub fn peer_unix(&self) -> Option<UnixAddr> {
        match self {
            Self::Tcp(_) => None,
            Self::Unix(socket) => socket.peer_addr(),
        }
    }

    /// Convert into the object stored behind the new descriptor.
    pub fn into_net_socket(self) -> NetSocket {
        match self {
            Self::Tcp(socket) => NetSocket::Tcp(socket),
            Self::Unix(socket) => NetSocket::Unix(socket),
        }
    }
}

impl From<TcpSocket> for AcceptedSocket {
    fn from(socket: TcpSocket) -> Self {
        Self::Tcp(socket)
    }
}

impl From<UnixSocket> for AcceptedSocket {
    fn from(socket: UnixSocket) -> Self {
        Self::Unix(socket)
    }
}

impl NetSocket {
    /// Stream/datagram read with [`crate::fd::fd_read`] semantics.
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Udp(socket) => match socket.recv(buf)? {
                Some((_, _, len)) => Ok(len),
                None => Err(KernelError::WouldBlock),
            },
            Self::Icmp(socket) => match socket.recv(buf)? {
                Some((_, _, len)) => Ok(len),
                None => Err(KernelError::WouldBlock),
            },
            Self::Tcp(socket) => socket.read(buf),
            Self::Unix(socket) => socket.read(buf),
            Self::Netlink(socket) => socket.recv(buf),
        }
    }

    /// UDP datagram with its source; `EOPNOTSUPP` on TCP/UNIX.
    ///
    /// UNIX `recvfrom` uses [`recv_unix_from`](Self::recv_unix_from) because
    /// its source address is a `sockaddr_un`, not an IPv4 pair.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        match self {
            Self::Udp(socket) => socket.recv_from(buf),
            Self::Icmp(socket) => socket.recv_from(buf),
            Self::Tcp(_) | Self::Unix(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
        }
    }

    /// UDP/ICMP datagram with its source, honoring `MSG_DONTWAIT`.
    pub fn recv_from_nonblock(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        match self {
            Self::Udp(socket) => socket.recv_from_nonblock(buf),
            Self::Icmp(socket) => socket.recv_from(buf),
            Self::Tcp(_) | Self::Unix(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
        }
    }

    /// UNIX message with its optional source address.
    pub fn recv_unix_from(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Option<UnixAddr>, usize)>> {
        match self {
            Self::Unix(socket) => socket.recv_from(buf),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
        }
    }

    /// Put a stream socket in passive mode; `EOPNOTSUPP` on datagrams.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        match self {
            Self::Udp(_) | Self::Icmp(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
            Self::Tcp(socket) => socket.listen(backlog),
            Self::Unix(socket) => socket.listen(backlog),
        }
    }

    /// Pop an accepted connection; `EOPNOTSUPP` on datagrams.
    pub fn accept(&self, nonblock: bool) -> KernelResult<Option<AcceptedSocket>> {
        match self {
            Self::Udp(_) | Self::Icmp(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
            Self::Tcp(socket) => socket
                .accept(nonblock)
                .map(|accepted| accepted.map(AcceptedSocket::Tcp)),
            Self::Unix(socket) => match socket.accept(nonblock)? {
                Some(accepted) => {
                    // `accept4`'s SOCK_NONBLOCK applies to the new socket; a
                    // non-blocking listener alone does not make it inherit
                    // the flag (Linux resets file-status flags on accept).
                    accepted.set_nonblock(nonblock);
                    Ok(Some(AcceptedSocket::Unix(accepted)))
                }
                None => Ok(None),
            },
        }
    }

    /// Stream/datagram write with [`crate::fd::fd_write`] semantics.
    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        match self {
            Self::Udp(socket) => {
                socket.send(data)?;
                Ok(data.len())
            }
            Self::Icmp(socket) => socket.send(data),
            Self::Tcp(socket) => socket.send(data),
            Self::Unix(socket) => socket.write(data),
            Self::Netlink(socket) => {
                socket.send(data)?;
                Ok(data.len())
            }
        }
    }

    /// UNIX datagram send to an explicit `sockaddr_un`.
    pub fn send_unix_to(&self, addr: &UnixAddr, data: &[u8]) -> KernelResult<usize> {
        match self {
            Self::Unix(socket) => socket.send_to(addr, data),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => {
                Err(KernelError::Abi(Errno::EOPNOTSUPP))
            }
        }
    }

    /// `shutdown(2)` dispatched to the concrete socket.
    pub fn shutdown(&self, how: u64) -> KernelResult<()> {
        match self {
            Self::Udp(_) | Self::Icmp(_) | Self::Netlink(_) => Ok(()),
            Self::Tcp(socket) => socket.shutdown(how),
            Self::Unix(socket) => socket.shutdown(how),
        }
    }

    /// Read readiness.
    pub fn readable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.readable(),
            Self::Icmp(socket) => socket.readable(),
            Self::Tcp(socket) => socket.readable(),
            Self::Unix(socket) => socket.readable(),
            Self::Netlink(socket) => socket.readable(),
        }
    }

    /// Write readiness.
    pub fn writable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.writable(),
            Self::Icmp(socket) => socket.writable(),
            Self::Tcp(socket) => socket.writable(),
            Self::Unix(socket) => socket.writable(),
            Self::Netlink(socket) => socket.writable(),
        }
    }

    /// Monotonic activity generation for edge-triggered `epoll`.
    pub fn edge_activity(&self) -> Option<u64> {
        match self {
            Self::Tcp(socket) => socket.edge_activity(),
            Self::Udp(_) | Self::Icmp(_) | Self::Unix(_) | Self::Netlink(_) => None,
        }
    }

    /// `POLLHUP` readiness; only local streams report a peer close.
    pub fn hangup(&self) -> bool {
        match self {
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => false,
            Self::Unix(socket) => socket.hangup(),
        }
    }

    /// Bound local address (IPv4 sockets only).
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Icmp(socket) => socket.local_addr(),
            Self::Tcp(socket) => socket.local_addr(),
            Self::Unix(_) | Self::Netlink(_) => None,
        }
    }

    /// Connected peer (IPv4 sockets only).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.peer_addr(),
            Self::Icmp(socket) => socket.peer_addr(),
            Self::Tcp(socket) => socket.peer_addr(),
            Self::Unix(_) | Self::Netlink(_) => None,
        }
    }

    /// Bound local `sockaddr_un`, `None` for other families.
    pub fn local_unix(&self) -> Option<UnixAddr> {
        match self {
            Self::Unix(socket) => socket.local_addr(),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => None,
        }
    }

    /// Connected peer `sockaddr_un`, `None` for other families or unnamed.
    pub fn peer_unix(&self) -> Option<UnixAddr> {
        match self {
            Self::Unix(socket) => socket.peer_addr(),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => None,
        }
    }

    /// Whether a local socket completed a connection.
    pub fn is_connected(&self) -> bool {
        match self {
            Self::Udp(_) | Self::Netlink(_) => false,
            Self::Icmp(socket) => socket.peer_addr().is_some(),
            Self::Tcp(socket) => socket.peer_addr().is_some(),
            Self::Unix(socket) => socket.is_connected(),
        }
    }

    /// Whether a stream socket is listening.
    pub fn is_listening(&self) -> bool {
        match self {
            Self::Udp(_) | Self::Icmp(_) | Self::Netlink(_) => false,
            Self::Tcp(socket) => socket.is_listening(),
            Self::Unix(socket) => socket.is_listening(),
        }
    }

    /// UNIX socket type, `None` for the IP families.
    pub fn unix_kind(&self) -> Option<UnixSocketType> {
        match self {
            Self::Unix(socket) => Some(socket.kind()),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => None,
        }
    }

    /// Stored non-blocking state.
    pub fn nonblock(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.nonblock(),
            Self::Tcp(socket) => socket.nonblock(),
            Self::Unix(socket) => socket.nonblock(),
            Self::Icmp(socket) => socket.nonblock(),
            Self::Netlink(socket) => socket.nonblock(),
        }
    }

    /// Store `O_NONBLOCK`/`SOCK_NONBLOCK` on the shared socket description.
    pub fn set_nonblock(&self, nonblock: bool) {
        match self {
            Self::Udp(socket) => socket.set_nonblock(nonblock),
            Self::Tcp(socket) => socket.set_nonblock(nonblock),
            Self::Unix(socket) => socket.set_nonblock(nonblock),
            Self::Icmp(socket) => socket.set_nonblock(nonblock),
            Self::Netlink(socket) => socket.set_nonblock(nonblock),
        }
    }

    /// Store one `setsockopt` value on the concrete socket.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        match self {
            Self::Udp(socket) => socket.set_option(level, optname, value),
            Self::Icmp(socket) => socket.set_option(level, optname, value),
            Self::Tcp(socket) => socket.set_option(level, optname, value),
            Self::Unix(socket) => socket.set_option(level, optname, value),
            Self::Netlink(socket) => socket.set_option(level, optname, value),
        }
    }

    /// Read one stored `getsockopt` value from the concrete socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        match self {
            Self::Udp(socket) => socket.get_option(level, optname),
            Self::Icmp(socket) => socket.get_option(level, optname),
            Self::Tcp(socket) => socket.get_option(level, optname),
            Self::Unix(socket) => socket.get_option(level, optname),
            Self::Netlink(socket) => socket.get_option(level, optname),
        }
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        match self {
            Self::Udp(socket) => socket.timestamp_state(),
            Self::Icmp(socket) => socket.timestamp_state(),
            Self::Tcp(socket) => socket.timestamp_state(),
            Self::Unix(socket) => socket.timestamp_state(),
            Self::Netlink(socket) => socket.timestamp_state(),
        }
    }

    /// Whether `SCM_CREDENTIALS` delivery is enabled on this family.
    pub fn passcred(&self) -> bool {
        match self {
            Self::Unix(socket) => socket.passcred(),
            Self::Netlink(socket) => socket.passcred(),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) => false,
        }
    }

    /// Take the asynchronous socket error (`SO_ERROR`) as a positive errno.
    pub fn take_error(&self) -> i32 {
        match self {
            Self::Tcp(socket) => socket.take_error().map_or(0, |errno| errno.as_i32()),
            Self::Udp(socket) => socket.take_error().map_or(0, |errno| errno.as_i32()),
            Self::Unix(_) | Self::Icmp(_) | Self::Netlink(_) => 0,
        }
    }

    /// `SO_PEERCRED` credentials on `AF_UNIX`, `None` for other families.
    pub fn peer_cred(&self) -> Option<Ucred> {
        match self {
            Self::Unix(socket) => Some(socket.peer_cred()),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => None,
        }
    }

    /// `SO_PEERGROUPS` supplementary groups of the connected `AF_UNIX` peer.
    pub fn peer_groups(&self) -> Option<alloc::vec::Vec<u32>> {
        match self {
            Self::Unix(socket) => socket.peer_groups(),
            Self::Udp(_) | Self::Icmp(_) | Self::Tcp(_) | Self::Netlink(_) => None,
        }
    }
}

impl core::fmt::Debug for NetSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Udp(_) => f.write_str("NetSocket::Udp"),
            Self::Icmp(_) => f.write_str("NetSocket::Icmp"),
            Self::Tcp(_) => f.write_str("NetSocket::Tcp"),
            Self::Unix(_) => f.write_str("NetSocket::Unix"),
            Self::Netlink(_) => f.write_str("NetSocket::Netlink"),
        }
    }
}
