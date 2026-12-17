//! `AF_NETLINK` socket object behind [`crate::fd::FdObject::Socket`].
//!
//! `kernel-net` owns the protocol state: family and protocol decoding, bind
//! bookkeeping, the auto-assigned port id, the bounded queue with sender
//! metadata and the bound-socket registry for unicast/multicast delivery.
//! This wrapper adds the per-descriptor `setsockopt` storage used by the
//! syscall layer, forwards readiness to `poll`/`epoll` and replays the device
//! inventory when a `NETLINK_KOBJECT_UEVENT` socket binds the kernel group 1.
//!
//! Kernel uevents are delivered to group 1 only, matching Linux and systemd's
//! `MONITOR_GROUP_KERNEL`; group 2 (`MONITOR_GROUP_UDEV`) is the userspace
//! udev broadcast group and receives only messages sent to it. `NETLINK_ROUTE`
//! shares the same bind/send machinery. `recv` returns `EAGAIN` on an empty
//! queue in both blocking and non-blocking mode, so poll-driven callers retry.

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;

use kernel_net::netlink::{
    KOBJECT_UEVENT_KERNEL_GROUP, NetlinkProtocol, NetlinkReceived,
    NetlinkSocket as RawNetlinkSocket, NetlinkSocketType,
};

use super::{SockOptValue, SockOptions, TimestampState, uevent};

/// Netlink socket stored by [`super::NetSocket::Netlink`].
pub struct NetlinkSocket {
    inner: RawNetlinkSocket,
    options: SpinLock<SockOptions>,
}

impl NetlinkSocket {
    /// Create an unbound netlink socket for `protocol`.
    pub fn new(protocol: NetlinkProtocol, socket_type: NetlinkSocketType) -> Self {
        if protocol == NetlinkProtocol::KobjectUevent {
            uevent::init();
        }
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
    /// A successful `NETLINK_KOBJECT_UEVENT` bind whose mask includes the
    /// kernel group 1 replays the current device inventory as `add` uevents on
    /// this socket. Group 2 is accepted for udev processed events and gets no
    /// kernel snapshot. The snapshot is per socket, so two descriptors that
    /// bind receive their own copies. Failed binds queue nothing.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        self.inner.bind(pid, groups)?;
        if self.inner.protocol() == NetlinkProtocol::KobjectUevent
            && groups & KOBJECT_UEVENT_KERNEL_GROUP != 0
        {
            uevent::push_snapshot(&self.inner);
        }
        Ok(())
    }

    /// Join or leave one multicast group by 1-based group number.
    pub fn set_membership(&self, group: u32, add: bool) -> KernelResult<()> {
        self.inner.set_membership(group, add)
    }

    /// Current multicast group mask for `NETLINK_LIST_MEMBERSHIPS`.
    pub fn groups_mask(&self) -> u32 {
        self.inner.groups_mask()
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

    /// Send a datagram to a port id and/or group mask with explicit sender
    /// credentials for `SCM_CREDENTIALS`.
    pub fn send_message(
        &self,
        pid: u32,
        groups: u32,
        data: &[u8],
        creds: Ucred,
    ) -> KernelResult<usize> {
        let sent = self.inner.send_message(pid, groups, data, creds)?;
        if pid != 0
            || groups != 0
            || matches!(
                self.inner.protocol(),
                NetlinkProtocol::Route | NetlinkProtocol::Generic
            )
        {
            crate::process::wake_net_waiters();
        }
        Ok(sent)
    }

    /// Send to the kernel default peer (`pid = 0`, no groups), used by
    /// `write(2)` on a netlink descriptor.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        let sent = self.inner.send_message(0, 0, data, Ucred::default())?;
        if matches!(
            self.inner.protocol(),
            NetlinkProtocol::Route | NetlinkProtocol::Generic
        ) {
            crate::process::wake_net_waiters();
        }
        Ok(sent)
    }

    /// Copy the next queued datagram without consuming it.
    pub fn peek_message(&self, buf: &mut [u8]) -> KernelResult<NetlinkReceived> {
        self.inner.peek_message(buf)
    }

    /// Pop one queued datagram and return its source metadata and credentials.
    pub fn recv_message(&self, buf: &mut [u8]) -> KernelResult<NetlinkReceived> {
        self.inner.recv_message(buf)
    }

    /// Store a supported boolean `SOL_NETLINK` option.
    pub fn set_netlink_option(&self, optname: u32, value: bool) -> KernelResult<()> {
        self.inner.set_option_flag(optname, value)
    }

    /// Read a supported boolean `SOL_NETLINK` option.
    pub fn netlink_option(&self, optname: u32) -> KernelResult<bool> {
        self.inner.option_flag(optname)
    }

    /// Whether `NETLINK_PKTINFO` delivery is enabled.
    pub fn pktinfo(&self) -> bool {
        self.inner.pktinfo()
    }

    /// Length of the next queued datagram without consuming it.
    pub fn peek_len(&self) -> Option<usize> {
        self.inner.peek_len()
    }

    /// Pop one queued uevent payload; an empty queue is `EAGAIN`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.inner.recv(buf)
    }

    /// Whether the per-socket queue has a datagram ready.
    pub fn readable(&self) -> bool {
        self.inner.readable()
    }

    /// Always writable: sends are non-blocking.
    pub fn writable(&self) -> bool {
        self.inner.writable()
    }

    /// Whether `SO_PASSCRED` is enabled for `recvmsg(2)`.
    pub fn passcred(&self) -> bool {
        self.options.lock().passcred()
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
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
    use kernel_net::netlink::{
        KOBJECT_UEVENT_GROUPS, KOBJECT_UEVENT_UDEV_GROUP, NetlinkReceived, broadcast_uevent,
    };

    /// Collect every datagram currently queued on `socket`.
    fn drain(socket: &NetlinkSocket) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        let mut messages = alloc::vec::Vec::new();
        let mut buffer = [0u8; 512];
        while let Ok(read) = socket.recv(&mut buffer) {
            messages.push(buffer[..read].to_vec());
        }
        messages
    }

    fn drain_messages(
        socket: &NetlinkSocket,
    ) -> alloc::vec::Vec<(alloc::vec::Vec<u8>, NetlinkReceived)> {
        let mut messages = alloc::vec::Vec::new();
        let mut buffer = [0u8; 512];
        while let Ok(received) = socket.recv_message(&mut buffer) {
            messages.push((buffer[..received.len].to_vec(), received));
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
        let _guard = crate::vfs::TEST_LOCK.lock();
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
    fn netlink_uevent_bind_accepts_udev_groups_and_rejects_foreign_bits() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        assert_eq!(
            socket.bind(0, 0x4).err().unwrap(),
            kernel_core::KernelError::InvalidArgument
        );
        socket.bind(0, KOBJECT_UEVENT_UDEV_GROUP).unwrap();
        assert_eq!(socket.local_addr().unwrap().1, 2);
        assert!(!socket.readable(), "group 2 gets no kernel snapshot");
        let combined = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        combined.bind(0, KOBJECT_UEVENT_GROUPS).unwrap();
        assert!(combined.readable());
    }

    #[test]
    fn netlink_uevent_bind_replays_independent_snapshots() {
        let _guard = crate::vfs::TEST_LOCK.lock();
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
        let _guard = crate::vfs::TEST_LOCK.lock();
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        socket.bind(0, 0).unwrap();
        assert!(!socket.readable());
    }

    #[test]
    fn kernel_uevent_snapshot_has_kernel_source_group_and_credentials() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        socket.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
        let messages = drain_messages(&socket);
        assert!(!messages.is_empty());
        for (_, received) in messages {
            assert_eq!(received.source_pid, 0);
            assert_eq!(received.source_groups, KOBJECT_UEVENT_KERNEL_GROUP);
            assert_eq!(received.creds, Ucred::default());
        }
    }

    #[test]
    fn kernel_broadcast_reaches_group_one_not_group_two() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let one = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        let two = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        one.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
        two.bind(0, KOBJECT_UEVENT_UDEV_GROUP).unwrap();
        let _ = drain(&one);
        let event = b"add@/devices/virtual/net/eth0\0ACTION=add\0";
        assert!(broadcast_uevent(event) >= 1);
        let mut buffer = [0u8; 64];
        let received = one.recv_message(&mut buffer).unwrap();
        assert_eq!(&buffer[..received.len], event);
        assert_eq!(received.source_pid, 0);
        assert_eq!(received.source_groups, KOBJECT_UEVENT_KERNEL_GROUP);
        assert!(!two.readable());
    }
}
