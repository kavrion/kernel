//! Descriptors for accepted TCP and UNIX sockets.
//!
//! `accept(2)` obtains a [`TcpSocket`] or [`UnixSocket`] already connected to
//! its peer; this module installs it as [`FdObject::Socket`] in the lowest free
//! descriptor of the process. Keeping the install here avoids another circular
//! dependency in `ops.rs` and preserves the lock order documented in
//! [`super`]: accept completion runs with `PROCESSES` held and only touches
//! `FD_TABLES` afterwards.

use alloc::sync::Arc;

use kernel_core::KernelResult;

use crate::net::{AcceptedSocket, NetSocket};

use super::table::{FdObject, fd_insert, fd_insert_with_nofile};

/// Install an arbitrary connected socket in `slot`.
///
/// Used by `socketpair(2)`, `accept(2)` and `accept4(2)`. `cloexec` mirrors
/// the `SOCK_CLOEXEC` flag. If no descriptor is free the socket is destroyed
/// and its `Drop` releases the connection and any bound name.
pub fn fd_socket_install(slot: usize, socket: NetSocket, cloexec: bool) -> KernelResult<u64> {
    fd_insert(slot, FdObject::Socket(Arc::new(socket)), cloexec)
}

/// Install a socket with a pre-read `RLIMIT_NOFILE` limit (completion path).
pub fn fd_tcp_accepted_with_limit(
    slot: usize,
    accepted: impl Into<AcceptedSocket>,
    cloexec: bool,
    nofile: u64,
) -> KernelResult<u64> {
    fd_insert_with_nofile(
        slot,
        FdObject::Socket(Arc::new(accepted.into().into_net_socket())),
        cloexec,
        nofile,
    )
}

/// Install an accepted connection in `slot`.
///
/// `cloexec` mirrors `accept4`'s `SOCK_CLOEXEC`. The argument accepts either a
/// bare [`TcpSocket`] (older callers) or the [`AcceptedSocket`] returned by
/// [`NetSocket::accept`].
pub fn fd_tcp_accepted(
    slot: usize,
    accepted: impl Into<AcceptedSocket>,
    cloexec: bool,
) -> KernelResult<u64> {
    fd_socket_install(slot, accepted.into().into_net_socket(), cloexec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Ipv4Addr, TcpAccepted, TcpSocket};

    #[test]
    fn accepted_socket_keeps_the_wire_port_and_peer() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(0).unwrap();

        let accepted = TcpAccepted {
            handle: 49_200,
            remote_ip: Ipv4Addr::new(10, 0, 2, 2),
            remote_port: 40_000,
        };
        let socket = TcpSocket::from_accepted(accepted, 45_679, true);
        assert_eq!(
            socket.local_addr(),
            Some((Ipv4Addr::new(10, 0, 2, 15), 45_679))
        );
        assert_eq!(
            socket.peer_addr(),
            Some((Ipv4Addr::new(10, 0, 2, 2), 40_000))
        );

        let fd = fd_tcp_accepted(0, socket, true).unwrap();
        assert!(crate::fd::fd_get_cloexec(0, fd).unwrap());
        assert!(matches!(
            crate::fd::fd_socket(0, fd),
            Ok(socket) if matches!(&*socket, NetSocket::Tcp(_))
        ));
        crate::fd::fd_close(0, fd).unwrap();
    }
}
