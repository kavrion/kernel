//! Descriptor-facing `AF_UNIX` socket.
//!
//! [`kernel_net::unix`] owns the queues and the pathname/abstract registry;
//! this wrapper adds the descriptor contract the syscall layer needs: the
//! stored socket options, `O_NONBLOCK`/`SOCK_NONBLOCK` to `EAGAIN` mapping and
//! the wake-ups that tell blocked readers, acceptors and `poll`/`epoll`
//! waiters that the local socket changed.
//!
//! Wakes run only from operations that can satisfy a waiter (`write`,
//! `send_to`, `connect`, `shutdown`) and never from `Drop`, so a descriptor
//! close cannot take `PROCESSES` while the completion path already holds it.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use kernel_net::unix::{UnixAddr, UnixSocket as CoreUnixSocket, UnixSocketType};

use super::{SockOptValue, SockOptions};

/// One end of an `AF_UNIX` socket pair or named socket.
pub struct UnixSocket {
    socket: CoreUnixSocket,
    options: SpinLock<SockOptions>,
}

impl UnixSocket {
    /// Create an unbound socket of `kind`.
    pub fn new(kind: UnixSocketType) -> Self {
        Self {
            socket: CoreUnixSocket::new(kind),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Create a connected pair for `socketpair(2)`.
    pub fn pair(kind: UnixSocketType) -> (Self, Self) {
        let (first, second) = CoreUnixSocket::pair(kind);
        (
            Self {
                socket: first,
                options: SpinLock::new(SockOptions::new()),
            },
            Self {
                socket: second,
                options: SpinLock::new(SockOptions::new()),
            },
        )
    }

    /// Socket semantics selected by `socket(2)`.
    pub fn kind(&self) -> UnixSocketType {
        self.socket.kind()
    }

    /// Stored non-blocking flag.
    pub fn nonblock(&self) -> bool {
        self.socket.nonblock()
    }

    /// Store the descriptor's `O_NONBLOCK`/`SOCK_NONBLOCK` state.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.socket.set_nonblock(nonblock);
    }

    /// Bind a pathname or abstract address.
    pub fn bind(&self, addr: UnixAddr) -> KernelResult<()> {
        self.socket.bind(addr)
    }

    /// Put a bound stream socket in passive mode.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        self.socket.listen(backlog)
    }

    /// Connect to a bound address and wake waiting acceptors.
    pub fn connect(&self, addr: &UnixAddr) -> KernelResult<()> {
        let result = self.socket.connect(addr);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Pop a completed connection.
    ///
    /// `nonblock` is the caller's `accept4` flag; the listener's stored
    /// `SOCK_NONBLOCK` also turns an empty queue into `EAGAIN`.
    pub fn accept(&self, nonblock: bool) -> KernelResult<Option<Self>> {
        match self.socket.accept()? {
            Some(socket) => Ok(Some(Self {
                socket,
                options: SpinLock::new(SockOptions::new()),
            })),
            None if nonblock || self.socket.nonblock() => Err(KernelError::Abi(Errno::EAGAIN)),
            None => Ok(None),
        }
    }

    /// Stream/datagram read with [`crate::fd::fd_read`] semantics.
    ///
    /// A would-block on a non-blocking socket is returned as `EAGAIN` so the
    /// generic `read(2)` path, which only special-cases `WouldBlock`, honours
    /// `O_NONBLOCK` without changes.
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        match self.socket.recv(buf) {
            Ok(Some(read)) => Ok(read),
            Ok(None) if self.socket.nonblock() => Err(KernelError::Abi(Errno::EAGAIN)),
            Ok(None) => Err(KernelError::WouldBlock),
            Err(error) => Err(error),
        }
    }

    /// Stream/datagram write, waking blocked readers on success.
    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        let result = self.socket.send(data);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Datagram send to an explicit address.
    pub fn send_to(&self, addr: &UnixAddr, data: &[u8]) -> KernelResult<usize> {
        let result = self.socket.send_to(addr, data);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Receive one message plus its optional source address.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Option<UnixAddr>, usize)>> {
        self.socket.recv_from(buf)
    }

    /// `shutdown(2)`; wakes blocked peers and local readiness waiters.
    pub fn shutdown(&self, how: u64) -> KernelResult<()> {
        let how = u8::try_from(how).map_err(|_| KernelError::InvalidArgument)?;
        let result = self.socket.shutdown(how);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Bound local address, if any.
    pub fn local_addr(&self) -> Option<UnixAddr> {
        self.socket.local_addr()
    }

    /// Peer address recorded by `connect`/`accept`.
    pub fn peer_addr(&self) -> Option<UnixAddr> {
        self.socket.peer_addr()
    }

    /// Whether the socket completed a connection.
    pub fn is_connected(&self) -> bool {
        self.socket.is_connected()
    }

    /// Whether the socket is in passive mode.
    pub fn is_listening(&self) -> bool {
        self.socket.is_listening()
    }

    /// Read readiness, including EOF after a peer close.
    pub fn readable(&self) -> bool {
        self.socket.readable()
    }

    /// Write readiness.
    pub fn writable(&self) -> bool {
        self.socket.writable()
    }

    /// Whether the stream peer closed or shut down its write side.
    pub fn hangup(&self) -> bool {
        self.socket.hangup()
    }

    /// Store one `setsockopt` value on this socket.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, false)
    }

    /// Answer one stored `getsockopt` value on this socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, false)
    }
}
