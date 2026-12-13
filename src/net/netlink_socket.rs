//! `AF_NETLINK` socket object behind [`crate::fd::FdObject::Socket`].
//!
//! `kernel-net` owns the protocol state: family and protocol decoding, bind
//! bookkeeping, the auto-assigned port id, the bounded uevent queue and the
//! multicast registry. This wrapper adds the per-descriptor `setsockopt`
//! storage used by the syscall layer, forwards readiness to `poll`/`epoll` and
//! replays the device inventory when a `NETLINK_KOBJECT_UEVENT` socket binds
//! the kernel group.
//!
//! `NETLINK_ROUTE` stays receive-empty: `recv` returns `EAGAIN` and sends are
//! validated and discarded. `NETLINK_KOBJECT_UEVENT` queues raw uevent payloads
//! (no `nlmsghdr`) and reports readable while the queue is not empty; an empty
//! queue is `EAGAIN` in both blocking and non-blocking mode, so a poll-driven
//! systemd/udev never parks forever on a descriptor that cannot make progress.

use kernel_abi::Errno;
use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;

use kernel_net::netlink::{
    KOBJECT_UEVENT_KERNEL_GROUP, NetlinkProtocol, NetlinkSocket as RawNetlinkSocket,
    NetlinkSocketType,
};

use super::{SockOptValue, SockOptions, uevent};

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
    ///
    /// A successful `NETLINK_KOBJECT_UEVENT` bind to the kernel group replays
    /// the current device inventory as `add` uevents on this socket. The
    /// snapshot is per socket, so two descriptors that bind receive their own
    /// copies. Failed binds queue nothing.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        self.inner.bind(pid, groups)?;
        if self.inner.protocol() == NetlinkProtocol::KobjectUevent
            && groups & KOBJECT_UEVENT_KERNEL_GROUP != 0
        {
            uevent::push_snapshot(&self.inner);
        }
        Ok(())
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

    /// Pop one queued uevent payload; an empty queue is `EAGAIN`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.inner.recv(buf)
    }

    /// Whether the per-socket queue has a datagram ready.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Collect every datagram currently queued on `socket`.
    fn drain(socket: &NetlinkSocket) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        let mut messages = alloc::vec::Vec::new();
        let mut buffer = [0u8; 512];
        while let Ok(read) = socket.recv(&mut buffer) {
            messages.push(buffer[..read].to_vec());
        }
        messages
    }

    fn contains(messages: &[alloc::vec::Vec<u8>], needle: &[u8]) -> bool {
        messages
            .iter()
            .any(|message| message.windows(needle.len()).any(|window| window == needle))
    }

    #[test]
    fn netlink_route_bind_is_never_readable() {
        let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
        socket.bind(0, 0x1).unwrap();
        assert!(!socket.readable());
        assert!(socket.writable());
        assert!(matches!(
            socket.recv(&mut [0u8; 8]),
            Err(kernel_core::KernelError::WouldBlock)
        ));
    }

    #[test]
    fn netlink_uevent_bind_rejects_foreign_groups() {
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        assert_eq!(
            socket.bind(0, 0x2).err().unwrap(),
            kernel_core::KernelError::InvalidArgument
        );
        assert!(!socket.readable());
    }

    #[test]
    fn netlink_uevent_bind_replays_independent_snapshots() {
        let first = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        let second = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        first.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
        second.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
        assert!(first.readable());
        assert!(second.readable());

        let first_messages = drain(&first);
        let second_messages = drain(&second);
        let tty = b"DEVPATH=/devices/virtual/tty/ttyS0\0";
        assert!(contains(&first_messages, tty));
        assert!(contains(&second_messages, tty));
        for message in &first_messages {
            assert_eq!(message.last(), Some(&0));
        }
    }

    #[test]
    fn netlink_uevent_group_zero_queues_nothing() {
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        socket.bind(0, 0).unwrap();
        assert!(!socket.readable());
    }
}
