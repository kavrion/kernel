//! UDP/TCP union behind [`crate::fd::FdObject::Socket`].
//!
//! The concrete types live in their own modules ([`UdpSocket`] in [`super`]
//! and [`TcpSocket`] in [`super::tcp_socket`]); this enum only dispatches the
//! common descriptor semantics. Accepted handles are created with
//! [`super::TcpSocket::from_accepted`] and installed through
//! [`crate::fd::fd_tcp_accepted`].

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::{Ipv4Addr, SockOptValue, TcpSocket, UdpSocket};

/// Network socket behind one descriptor: UDP datagrams or a TCP stream.
pub enum NetSocket {
    /// Datagram socket.
    Udp(UdpSocket),
    /// Stream socket (client, listener or accepted connection).
    Tcp(TcpSocket),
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
            Self::Tcp(socket) => socket.read(buf),
        }
    }

    /// UDP datagram with its source; `EOPNOTSUPP` on TCP.
    ///
    /// Complements [`read`](Self::read) for `recvfrom`: the
    /// [`crate::process::Pending::NetRead`] completion uses this method to
    /// write the sender `sockaddr_in`.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        match self {
            Self::Udp(socket) => socket.recv_from(buf),
            Self::Tcp(_) => Err(KernelError::Abi(Errno::EOPNOTSUPP)),
        }
    }

    /// Put a TCP socket in passive mode; `EOPNOTSUPP` on UDP.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        match self {
            Self::Udp(_) => Err(KernelError::Abi(Errno::EOPNOTSUPP)),
            Self::Tcp(socket) => socket.listen(backlog),
        }
    }

    /// Pop an accepted connection; `EOPNOTSUPP` on UDP.
    pub fn accept(&self, nonblock: bool) -> KernelResult<Option<TcpSocket>> {
        match self {
            Self::Udp(_) => Err(KernelError::Abi(Errno::EOPNOTSUPP)),
            Self::Tcp(socket) => socket.accept(nonblock),
        }
    }

    /// Stream/datagram write with [`crate::fd::fd_write`] semantics.
    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        match self {
            Self::Udp(socket) => {
                socket.send(data)?;
                Ok(data.len())
            }
            Self::Tcp(socket) => socket.send(data),
        }
    }

    /// Read readiness.
    pub fn readable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.readable(),
            Self::Tcp(socket) => socket.readable(),
        }
    }

    /// Write readiness.
    pub fn writable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.writable(),
            Self::Tcp(socket) => socket.writable(),
        }
    }

    /// Bound local address.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Tcp(socket) => socket.local_addr(),
        }
    }

    /// Connected peer.
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.peer_addr(),
            Self::Tcp(socket) => socket.peer_addr(),
        }
    }

    /// Store one `setsockopt` value on the concrete UDP/TCP socket.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        match self {
            Self::Udp(socket) => socket.set_option(level, optname, value),
            Self::Tcp(socket) => socket.set_option(level, optname, value),
        }
    }

    /// Read one stored `getsockopt` value from the concrete UDP/TCP socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        match self {
            Self::Udp(socket) => socket.get_option(level, optname),
            Self::Tcp(socket) => socket.get_option(level, optname),
        }
    }
}

impl core::fmt::Debug for NetSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Udp(_) => f.write_str("NetSocket::Udp"),
            Self::Tcp(_) => f.write_str("NetSocket::Tcp"),
        }
    }
}
