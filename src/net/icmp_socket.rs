//! Descriptor-facing ICMP ping/raw socket.
//!
//! [`kernel_net::stack`] owns the ICMP socket table and the echo/checksum
//! handling; this wrapper adds the descriptor contract: lazy stack handle,
//! automatic ping-id allocation, `SO_RCVTIMEO`-agnostic blocking through
//! `Pending::NetRead`, connected-peer filtering and the stored `SOL_SOCKET`
//! options.
//!
//! Unprivileged `SOCK_DGRAM` ping sockets are allowed for groups inside the
//! kernel's `ping_group_range`. The range defaults to `0..=2^31-1`, matching
//! the value Arch's systemd `50-default.conf` writes to
//! `/proc/sys/net/ipv4/ping_group_range`. The procfs sysctl updates the range
//! through [`ping_group_range`] and [`set_ping_group_range`]; Linux uses
//! `low > high` to deny every group.

use kernel_abi::Errno;
use kernel_abi::caps::CAP_NET_RAW;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use kernel_net::Ipv4Addr;
use kernel_net::stack::IcmpKind;

use super::{
    SockOptValue, SockOptions, icmp_bind, icmp_close, icmp_open, icmp_readable, icmp_recv, is_up,
    local_ip, send_icmp_with_arp_retry,
};

/// Largest GID accepted by `net.ipv4.ping_group_range` (positive `gid_t`).
pub const PING_GROUP_RANGE_MAX: u32 = 0x7fff_ffff;
/// Default `net.ipv4.ping_group_range` (the Arch/systemd default).
pub const PING_GROUP_RANGE: (u32, u32) = (0, PING_GROUP_RANGE_MAX);

static PING_GROUP_RANGE_STATE: SpinLock<(u32, u32)> = SpinLock::new(PING_GROUP_RANGE);
#[cfg(test)]
pub(crate) static RANGE_TEST_LOCK: SpinLock<()> = SpinLock::new(());

/// Current `net.ipv4.ping_group_range`.
pub fn ping_group_range() -> (u32, u32) {
    *PING_GROUP_RANGE_STATE.lock()
}

/// Replace `net.ipv4.ping_group_range`.
///
/// Both endpoints must be in `0..=0x7fffffff`; `low > high` is valid and
/// disables unprivileged ping sockets, matching Linux.
pub fn set_ping_group_range(low: u32, high: u32) -> KernelResult<()> {
    if low > PING_GROUP_RANGE_MAX || high > PING_GROUP_RANGE_MAX {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    *PING_GROUP_RANGE_STATE.lock() = (low, high);
    Ok(())
}

/// Whether `gid` (effective or supplementary) falls in `low..=high`.
pub(crate) fn ping_group_in_range(egid: u32, groups: &[u32], low: u32, high: u32) -> bool {
    if low > high {
        return false;
    }
    groups_in_range(
        core::iter::once(egid).chain(groups.iter().copied()),
        low,
        high,
    )
}

fn groups_in_range(groups: impl Iterator<Item = u32>, low: u32, high: u32) -> bool {
    groups.into_iter().any(|gid| (low..=high).contains(&gid))
}

/// Linux ping-socket permission: `CAP_NET_RAW` or a group in range.
pub(crate) fn ping_dgram_allowed(creds: &crate::process::Credentials) -> bool {
    if creds.has_cap_effective(CAP_NET_RAW) {
        return true;
    }
    let (low, high) = ping_group_range();
    ping_group_in_range(creds.egid, creds.groups(), low, high)
}

/// Raw ICMP sockets require `CAP_NET_RAW`.
pub(crate) fn raw_icmp_allowed(creds: &crate::process::Credentials) -> bool {
    creds.has_cap_effective(CAP_NET_RAW)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpState {
    handle: Option<u32>,
    id: Option<u16>,
    bound_ip: Option<Ipv4Addr>,
    peer: Option<Ipv4Addr>,
    nonblock: bool,
}

/// Descriptor-facing ICMP socket (`SOCK_DGRAM` ping or `SOCK_RAW`).
pub struct IcmpSocket {
    kind: IcmpKind,
    state: SpinLock<IcmpState>,
    options: SpinLock<SockOptions>,
}

impl IcmpSocket {
    /// Create an ICMP socket of `kind`; the stack handle is opened lazily when
    /// the stack is not available yet.
    pub fn new(kind: IcmpKind) -> Self {
        let handle = icmp_open(kind).ok();
        Self {
            kind,
            state: SpinLock::new(IcmpState {
                handle,
                id: None,
                bound_ip: None,
                peer: None,
                nonblock: false,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// `SOCK_DGRAM` ping or `SOCK_RAW` semantics.
    pub fn kind(&self) -> IcmpKind {
        self.kind
    }

    /// Stored non-blocking state.
    pub fn nonblock(&self) -> bool {
        self.state.lock().nonblock
    }

    /// Store `O_NONBLOCK`/`SOCK_NONBLOCK`.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().nonblock = nonblock;
    }

    fn ensure_handle(&self, state: &mut IcmpState) -> KernelResult<u32> {
        if let Some(handle) = state.handle {
            return Ok(handle);
        }
        let handle = icmp_open(self.kind)?;
        state.handle = Some(handle);
        Ok(handle)
    }

    fn ensure_bound(state: &mut IcmpState, handle: u32, kind: IcmpKind) -> KernelResult<()> {
        if kind == IcmpKind::Datagram && state.id.is_none() {
            let id = icmp_bind(handle, Ipv4Addr::ANY, 0)?;
            state.bound_ip = Some(Ipv4Addr::ANY);
            state.id = Some(id);
        }
        Ok(())
    }

    /// Bind the socket to `ip` and (for ping sockets) echo id `port`.
    ///
    /// Port zero lets the stack choose an ephemeral id; raw sockets ignore the
    /// port. A second bind is `EINVAL`, a non-local address `EADDRNOTAVAIL`.
    pub fn bind(&self, ip: Ipv4Addr, port: u16) -> KernelResult<()> {
        if !ip.is_unspecified() && ip != local_ip() && !ip.is_loopback() {
            return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
        }
        let mut state = self.state.lock();
        if state.bound_ip.is_some() || (self.kind == IcmpKind::Datagram && state.id.is_some()) {
            return Err(KernelError::InvalidArgument);
        }
        let handle = self.ensure_handle(&mut state)?;
        let id = icmp_bind(handle, ip, port)?;
        state.bound_ip = Some(ip);
        if self.kind == IcmpKind::Datagram {
            state.id = Some(id);
        }
        Ok(())
    }

    /// Record the default destination; binds an ephemeral ping id when needed.
    pub fn connect(&self, dst: Ipv4Addr) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let mut state = self.state.lock();
        let handle = self.ensure_handle(&mut state)?;
        Self::ensure_bound(&mut state, handle, self.kind)?;
        state.peer = Some(dst);
        Ok(())
    }

    /// Send one ICMP message to `dst`.
    pub fn send_to(&self, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
        let handle = self.send_handle()?;
        send_icmp_with_arp_retry(handle, dst, data)
    }

    /// Send to the peer fixed by [`connect`](Self::connect).
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        let (handle, peer) = {
            if !is_up() {
                return Err(KernelError::Abi(Errno::ENETDOWN));
            }
            let mut state = self.state.lock();
            let handle = self.ensure_handle(&mut state)?;
            Self::ensure_bound(&mut state, handle, self.kind)?;
            (handle, state.peer)
        };
        let dst = peer.ok_or(KernelError::Abi(Errno::ENOTCONN))?;
        send_icmp_with_arp_retry(handle, dst, data)
    }

    fn send_handle(&self) -> KernelResult<u32> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let mut state = self.state.lock();
        let handle = self.ensure_handle(&mut state)?;
        Self::ensure_bound(&mut state, handle, self.kind)?;
        Ok(handle)
    }

    /// Receive one message with source, copied length and original length.
    pub fn recv_from_detail(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, usize, usize)>> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let handle = self.state.lock().handle;
        let Some(handle) = handle else {
            return Ok(None);
        };
        if !crate::process::completion_active() {
            crate::net::poll();
        }
        icmp_recv(handle, buf)
    }

    /// Receive one message filtering by the connected peer when set.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        let peer = self.state.lock().peer;
        loop {
            let Some((src, copied, _)) = self.recv_from_detail(buf)? else {
                return Ok(None);
            };
            if peer.is_none_or(|ip| ip == src) {
                return Ok(Some((src, 0, copied)));
            }
        }
    }

    /// Receive one message without peer filtering.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        let Some((src, copied, _)) = self.recv_from_detail(buf)? else {
            return Ok(None);
        };
        Ok(Some((src, 0, copied)))
    }

    /// Bound local address and echo id (zero id for raw sockets).
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        let state = self.state.lock();
        if state.bound_ip.is_none() && state.id.is_none() {
            return None;
        }
        Some((
            state.bound_ip.unwrap_or(Ipv4Addr::ANY),
            state.id.unwrap_or(0),
        ))
    }

    /// Connected peer address (port zero).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().peer.map(|ip| (ip, 0))
    }

    /// Readiness: queued ICMP message.
    pub fn readable(&self) -> bool {
        if !is_up() {
            return false;
        }
        let handle = self.state.lock().handle;
        let Some(handle) = handle else {
            return false;
        };
        if !crate::process::completion_active() {
            crate::net::poll();
        }
        icmp_readable(handle)
    }

    /// Readiness: the stack exists and sends only need ARP resolution.
    pub fn writable(&self) -> bool {
        is_up()
    }

    /// Store one `setsockopt` value.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, false)
    }

    /// Answer one `getsockopt` value.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, false)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> super::TimestampState {
        self.options.lock().timestamp_state()
    }
}

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        let handle = self.state.lock().handle.take();
        if let Some(handle) = handle {
            icmp_close(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::Credentials;
    use kernel_abi::caps::CAP_NET_RAW;

    fn creds_without_caps(egid: u32, groups: &[u32]) -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.gid = egid;
        creds.egid = egid;
        creds.caps.effective = 0;
        creds.caps.permitted = 0;
        creds.caps.bounding = 0;
        creds.set_groups(groups).unwrap();
        creds
    }

    #[test]
    fn group_range_covers_effective_and_supplementary_groups() {
        assert!(ping_group_in_range(1000, &[], 0, 0x7fff_ffff));
        assert!(!ping_group_in_range(1000, &[5, 6], 2000, 3000));
        assert!(ping_group_in_range(1000, &[2500], 2000, 3000));
        assert!(!ping_group_in_range(0, &[], 1, 0));
        assert!(ping_group_in_range(1000, &[], 1000, 1000));
    }

    #[test]
    fn dgram_allows_range_members_or_cap_net_raw() {
        let _guard = RANGE_TEST_LOCK.lock();
        let member = creds_without_caps(1000, &[10, 20]);
        assert!(ping_dgram_allowed(&member));
        assert!(!raw_icmp_allowed(&member));

        let mut privileged = creds_without_caps(1000, &[]);
        privileged.caps.effective = 1u64 << CAP_NET_RAW;
        assert!(ping_dgram_allowed(&privileged));
        assert!(raw_icmp_allowed(&privileged));
    }

    #[test]
    fn ping_group_range_update_controls_dgram_permission() {
        let _guard = RANGE_TEST_LOCK.lock();
        let previous = ping_group_range();
        let member = creds_without_caps(1000, &[]);
        assert!(ping_dgram_allowed(&member));

        set_ping_group_range(2000, 3000).unwrap();
        assert_eq!(ping_group_range(), (2000, 3000));
        assert!(!ping_dgram_allowed(&member));
        assert!(ping_dgram_allowed(&creds_without_caps(2500, &[])));

        set_ping_group_range(1000, 1000).unwrap();
        assert!(ping_dgram_allowed(&member));
        assert!(!ping_dgram_allowed(&creds_without_caps(1001, &[])));

        // Linux uses low > high to deny every group.
        set_ping_group_range(1, 0).unwrap();
        assert!(!ping_dgram_allowed(&member));
        assert!(!ping_dgram_allowed(&creds_without_caps(0, &[])));

        assert_eq!(
            set_ping_group_range(0, PING_GROUP_RANGE_MAX + 1),
            Err(KernelError::Abi(Errno::EINVAL))
        );
        set_ping_group_range(previous.0, previous.1).unwrap();
    }

    #[test]
    fn socket_without_a_stack_reports_enetdown() {
        let socket = IcmpSocket::new(IcmpKind::Datagram);
        assert_eq!(socket.local_addr(), None);
        assert_eq!(socket.peer_addr(), None);
        assert!(!socket.readable());
        // The host has no published NIC stack.
        assert!(!socket.writable());
        assert_eq!(
            socket.send_to(Ipv4Addr::LOOPBACK, &[8, 0, 0, 0, 0, 0, 0, 0]),
            Err(KernelError::Abi(Errno::ENETDOWN))
        );
        assert_eq!(
            socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0),
            Err(KernelError::Abi(Errno::EADDRNOTAVAIL))
        );
    }
}
