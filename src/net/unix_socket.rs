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

use alloc::string::String;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use kernel_net::unix::{
    UnixAddr, UnixReceived, UnixRights, UnixSocket as CoreUnixSocket, UnixSocketType,
};

use super::{SockOptValue, SockOptions, current_groups, current_ucred};

/// Canonical logical path used as the registry key for an `AF_UNIX` pathname.
///
/// The kernel VFS walker resolves intermediate symlinks (`/var/run -> ../run`)
/// and the global chroot prefix; `root_relative_global` strips that prefix so
/// userspace still observes paths as seen inside its root. If the walk fails
/// (for example a missing parent or a non-existent path), the original string
/// is kept so the core layer reports its usual `ECONNREFUSED`/`ENOENT`.
fn canonical_unix_path(path: &str) -> Option<String> {
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    let global = crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, false).ok()?;
    crate::vfs::root_relative_global(root.as_str(), &global).ok()
}

/// Resolve the filesystem pathname of `addr` when it has one.
fn canonical_unix_addr(addr: &UnixAddr) -> UnixAddr {
    match addr {
        UnixAddr::Path(path) => match canonical_unix_path(path) {
            Some(resolved) => UnixAddr::Path(resolved),
            None => addr.clone(),
        },
        UnixAddr::Abstract(_) => addr.clone(),
    }
}

/// One end of an `AF_UNIX` socket pair or named socket.
pub struct UnixSocket {
    socket: CoreUnixSocket,
    options: SpinLock<SockOptions>,
}

impl UnixSocket {
    /// Create an unbound socket of `kind`.
    pub fn new(kind: UnixSocketType) -> Self {
        let socket = CoreUnixSocket::new(kind);
        socket.set_owner_creds(current_ucred());
        socket.set_owner_groups(&current_groups());
        Self {
            socket,
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Create a connected pair for `socketpair(2)`.
    pub fn pair(kind: UnixSocketType) -> (Self, Self) {
        let (first, second) = CoreUnixSocket::pair(kind);
        let creds = current_ucred();
        let groups = current_groups();
        first.set_owner_creds(creds);
        second.set_owner_creds(creds);
        first.set_owner_groups(&groups);
        second.set_owner_groups(&groups);
        first.set_peer_identity(creds, &groups);
        second.set_peer_identity(creds, &groups);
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
        let addr = canonical_unix_addr(&addr);
        let result = self.socket.bind(addr);
        if result.is_ok() {
            self.socket.set_owner_creds(current_ucred());
            self.socket.set_owner_groups(&current_groups());
        }
        result
    }

    /// Bind a pathname address and materialise its VFS socket inode.
    ///
    /// `node_path` is the canonical global path resolved by the syscall layer
    /// (chroot/cwd aware). The socket inode is created before the registry
    /// entry; if registration fails the node is removed again so a failed bind
    /// leaves no stale pathname. An already bound/connected socket surfaces
    /// the core `EINVAL` without touching the filesystem.
    pub(crate) fn bind_path(&self, addr: UnixAddr, node_path: &str) -> KernelResult<()> {
        let addr = canonical_unix_addr(&addr);
        if self.local_addr().is_some() || self.is_connected() || self.is_listening() {
            return self.bind(addr);
        }
        crate::vfs::create_socket_node(node_path)?;
        match self.bind(addr) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = crate::vfs::unlink(node_path);
                Err(error)
            }
        }
    }

    /// Put a bound stream socket in passive mode.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        self.socket.listen(backlog)?;
        if let Some(UnixAddr::Path(path)) = self.socket.local_addr() {
            crate::fd::notify_create(&path, false);
        }
        Ok(())
    }

    /// Connect to a bound address and wake waiting acceptors.
    pub fn connect(&self, addr: &UnixAddr) -> KernelResult<()> {
        let target = canonical_unix_addr(addr);
        let result =
            self.socket
                .connect_with_creds_and_groups(&target, current_ucred(), &current_groups());
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Pop a completed connection.
    ///
    /// An empty queue returns `Ok(None)`; the caller decides whether that is
    /// `EAGAIN` from the listener's own `O_NONBLOCK`. `nonblock` is the
    /// `accept4` flag applied to the accepted descriptor only, as on Linux.
    pub fn accept(&self, nonblock: bool) -> KernelResult<Option<Self>> {
        match self.socket.accept()? {
            Some(socket) => {
                let accepted = Self {
                    socket,
                    options: SpinLock::new(SockOptions::new()),
                };
                if nonblock {
                    accepted.set_nonblock(true);
                }
                Ok(Some(accepted))
            }
            None => Ok(None),
        }
    }

    /// Wake waiters after a receive frees stream capacity.
    ///
    /// The completion path already holds `PROCESSES`, so it must not call
    /// `wake_net_waiters` recursively; the scheduler re-evaluates readiness on
    /// the next poll/epoll wait. Normal syscall reads run outside completion.
    fn wake_after_read(&self) {
        if !crate::process::completion_active() {
            crate::process::wake_net_waiters();
        }
    }

    /// Stream/datagram read with [`crate::fd::fd_read`] semantics.
    ///
    /// A would-block on a non-blocking socket is returned as `EAGAIN` so the
    /// generic `read(2)` path, which only special-cases `WouldBlock`, honours
    /// `O_NONBLOCK` without changes.
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        match self.socket.recv(buf) {
            Ok(Some(read)) => {
                if read > 0
                    && matches!(
                        self.kind(),
                        UnixSocketType::Stream | UnixSocketType::Seqpacket
                    )
                {
                    self.wake_after_read();
                }
                Ok(read)
            }
            Ok(None) if self.socket.nonblock() => Err(KernelError::Abi(Errno::EAGAIN)),
            Ok(None) => Err(KernelError::WouldBlock),
            Err(error) => Err(error),
        }
    }

    /// Stream/datagram write, waking blocked readers on success.
    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        let result = self.socket.send_with_creds(data, current_ucred());
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Datagram send to an explicit address.
    pub fn send_to(&self, addr: &UnixAddr, data: &[u8]) -> KernelResult<usize> {
        self.send_to_with_rights(addr, data, alloc::vec::Vec::new())
    }

    /// Connected send carrying optional `SCM_RIGHTS` handles.
    pub fn send_with_rights(
        &self,
        data: &[u8],
        rights: alloc::vec::Vec<UnixRights>,
    ) -> KernelResult<usize> {
        self.send_with_rights_and_creds(data, current_ucred(), rights)
    }

    /// Connected send carrying explicit credentials and optional rights.
    pub fn send_with_rights_and_creds(
        &self,
        data: &[u8],
        creds: Ucred,
        rights: alloc::vec::Vec<UnixRights>,
    ) -> KernelResult<usize> {
        let result = self.socket.send_with_creds_rights(data, creds, rights);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Datagram send to an explicit address carrying optional rights.
    pub fn send_to_with_rights(
        &self,
        addr: &UnixAddr,
        data: &[u8],
        rights: alloc::vec::Vec<UnixRights>,
    ) -> KernelResult<usize> {
        self.send_to_with_rights_and_creds(addr, data, current_ucred(), rights)
    }

    /// Datagram send to an explicit address with credentials and rights.
    pub fn send_to_with_rights_and_creds(
        &self,
        addr: &UnixAddr,
        data: &[u8],
        creds: Ucred,
        rights: alloc::vec::Vec<UnixRights>,
    ) -> KernelResult<usize> {
        let target = canonical_unix_addr(addr);
        let result = self
            .socket
            .send_to_with_creds_rights(&target, data, creds, rights);
        if result.is_ok() {
            crate::process::wake_net_waiters();
        }
        result
    }

    /// Copy queued data without consuming it (`MSG_PEEK`).
    pub fn peek(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        self.socket.peek(buf)
    }

    /// Receive one message plus its optional source address.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Option<UnixAddr>, usize)>> {
        self.socket.recv_from(buf)
    }

    /// Receive one message with source address and sender credentials.
    pub fn recv_from_with_creds(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Option<UnixAddr>, Ucred, usize)>> {
        self.socket.recv_from_with_creds(buf)
    }

    /// Receive one message with source, credentials, rights and truncation.
    pub fn recv_with_metadata(&self, buf: &mut [u8]) -> KernelResult<Option<UnixReceived>> {
        let received = self.socket.recv_with_metadata(buf)?;
        if received.as_ref().is_some_and(|received| received.len > 0)
            && matches!(
                self.kind(),
                UnixSocketType::Stream | UnixSocketType::Seqpacket
            )
        {
            self.wake_after_read();
        }
        Ok(received)
    }

    /// `SO_PEERCRED` credentials of the connected peer (zero when unknown).
    pub fn peer_cred(&self) -> Ucred {
        self.socket.peer_creds()
    }

    /// `SO_PEERGROUPS` supplementary groups of the known peer.
    pub fn peer_groups(&self) -> Option<alloc::vec::Vec<u32>> {
        self.socket.peer_groups()
    }

    #[cfg(test)]
    pub(crate) fn set_peer_identity_for_test(&self, creds: Ucred, groups: &[u32]) {
        self.socket.set_peer_identity(creds, groups);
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

    /// Whether `SO_PASSCRED` is enabled for `recvmsg(2)`.
    pub fn passcred(&self) -> bool {
        self.options.lock().passcred()
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> super::TimestampState {
        self.options.lock().timestamp_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs;

    #[test]
    fn pathname_bind_creates_vfs_socket_node_and_unlink_allows_rebind() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        vfs::init().unwrap();
        let path = "/run/unix-node-test.sock";
        let socket = UnixSocket::new(UnixSocketType::Stream);
        socket
            .bind_path(UnixAddr::Path(String::from(path)), path)
            .unwrap();
        let meta = vfs::stat_path(path).unwrap();
        assert_eq!(meta.mode & kernel_fs::vfs::S_IFMT, kernel_fs::vfs::S_IFSOCK);
        assert_eq!(meta.mode & 0o777, 0o755);

        // chmod works on the materialised socket inode.
        vfs::chmod(path, kernel_abi::types::Mode::new(0o777)).unwrap();
        assert_eq!(vfs::stat_path(path).unwrap().mode & 0o777, 0o777);

        // Opening a socket path with open(2) fails with ENXIO.
        assert_eq!(
            vfs::open(
                path,
                kernel_abi::flags::OpenFlags::RDONLY,
                kernel_abi::types::Mode::new(0)
            )
            .unwrap_err()
            .as_errno(),
            Errno::ENXIO
        );

        // A second bind on the existing pathname is EADDRINUSE.
        let other = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(
            other
                .bind_path(UnixAddr::Path(String::from(path)), path)
                .unwrap_err(),
            KernelError::Abi(Errno::EADDRINUSE)
        );

        // unlink removes the node and clears the registry name so even a live
        // old socket no longer blocks rebinding.
        vfs::unlink(path).unwrap();
        assert_eq!(vfs::stat_path(path).unwrap_err(), KernelError::NotFound);
        let rebound = UnixSocket::new(UnixSocketType::Stream);
        rebound
            .bind_path(UnixAddr::Path(String::from(path)), path)
            .unwrap();
        vfs::unlink(path).unwrap();
        drop(socket);
        drop(rebound);
    }

    #[test]
    fn pathname_symlink_parent_resolves_to_the_registry_key() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        vfs::init().unwrap();
        let _ = vfs::unlink("/run/unix-symlink-test.sock");
        vfs::mkdir("/var", kernel_abi::types::Mode::new(0o755)).unwrap();
        let _ = vfs::unlink("/var/run");
        vfs::symlink("../run", "/var/run").unwrap();

        let server = UnixSocket::new(UnixSocketType::Stream);
        server
            .bind_path(
                UnixAddr::Path(String::from("/run/unix-symlink-test.sock")),
                "/run/unix-symlink-test.sock",
            )
            .unwrap();
        server.listen(4).unwrap();

        // A client reaching the socket through /var/run resolves the same
        // canonical key instead of returning ECONNREFUSED.
        let client = UnixSocket::new(UnixSocketType::Stream);
        client
            .connect(&UnixAddr::Path(String::from(
                "/var/run/unix-symlink-test.sock",
            )))
            .unwrap();
        assert!(client.peer_addr().is_some());
        assert!(server.accept(false).unwrap().is_some());

        vfs::unlink("/run/unix-symlink-test.sock").unwrap();
        let _ = vfs::unlink("/var/run");
        drop(client);
        drop(server);
    }

    #[test]
    fn abstract_bind_creates_no_vfs_node_and_missing_parent_is_enoent() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        vfs::init().unwrap();
        let socket = UnixSocket::new(UnixSocketType::Datagram);
        socket
            .bind(UnixAddr::Abstract(b"node-test-abstract".to_vec()))
            .unwrap();
        assert_eq!(
            vfs::stat_path("/run/node-test-abstract").unwrap_err(),
            KernelError::NotFound
        );

        let missing_parent = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(
            missing_parent
                .bind_path(
                    UnixAddr::Path(String::from("/no-such-dir/s.sock")),
                    "/no-such-dir/s.sock",
                )
                .unwrap_err(),
            KernelError::NotFound
        );
        let not_dir = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(
            not_dir
                .bind_path(
                    UnixAddr::Path(String::from("/hello.txt/x.sock")),
                    "/hello.txt/x.sock",
                )
                .unwrap_err()
                .as_errno(),
            Errno::ENOTDIR
        );
    }
}
