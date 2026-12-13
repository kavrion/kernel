//! `AF_NETLINK` socket object behind [`crate::fd::FdObject::Socket`].
//!
//! `kernel-net` owns the protocol state: family and protocol decoding, bind
//! bookkeeping, the auto-assigned port id and the discard-only send path.
//! This wrapper adds the per-descriptor `setsockopt` storage used by the
//! syscall layer and forwards readiness to `poll`/`epoll`.
//!
//! No uevent is emitted yet: [`NetlinkSocket::readable`] is always false and
//! receives return `EAGAIN` in both blocking and non-blocking mode, so a
//! poll-driven systemd/udev never parks forever on a netlink descriptor.

use kernel_abi::Errno;
use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;

use kernel_net::netlink::{NetlinkProtocol, NetlinkSocket as RawNetlinkSocket, NetlinkSocketType};

use super::{SockOptValue, SockOptions};

/// Netlink socket stored by [`super::NetSocket::Netlink`].
pub struct NetlinkSocket {
    inner: RawNetlinkSocket,
    options: SpinLock<SockOptions>,
}

impl NetlinkSocket {
    /// Create an unbound netlink socket for `protocol`.
    pub fn new(protocol: NetlinkProtocol, socket_type: NetlinkSocketType) -> Self {
        Self {
            inner: RawNetlinkSocket::new(protocol, socket_type),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Protocol selected at creation.
    pub fn protocol(&self) -> NetlinkProtocol {
        self.inner.protocol()
    }

    /// `SOCK_RAW`/`SOCK_DGRAM` selected at creation.
    pub fn socket_type(&self) -> NetlinkSocketType {
        self.inner.socket_type()
    }

    /// Bind a `sockaddr_nl` pid/group pair; zero `pid` is auto-assigned.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        self.inner.bind(pid, groups)
    }

    /// Bound `(pid, groups)`, or `None` before `bind`.
    pub fn local_addr(&self) -> Option<(u32, u32)> {
        self.inner.local_addr()
    }

    /// Stored `O_NONBLOCK`/`SOCK_NONBLOCK` state.
    pub fn nonblock(&self) -> bool {
        self.inner.nonblock()
    }

    /// Store the descriptor's non-blocking flag.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.set_nonblock(nonblock);
    }

    /// Validate the destination and discard the datagram.
    pub fn send_to(&self, pid: u32, groups: u32) -> KernelResult<()> {
        self.inner.send_to(pid, groups)
    }

    /// No event source exists yet; always `WouldBlock`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.inner.recv(buf)
    }

    /// Never readable while uevent delivery is unimplemented.
    pub fn readable(&self) -> bool {
        self.inner.readable()
    }

    /// Always writable: sends are accepted and discarded.
    pub fn writable(&self) -> bool {
        self.inner.writable()
    }

    /// Store one `setsockopt` value; queue sizes and timeouts stay hints.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, false)
    }

    /// Answer one stored `getsockopt` value.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, false)
    }
}
