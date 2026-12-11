//! Descriptors for accepted TCP sockets.
//!
//! `accept(2)` obtains a [`TcpSocket`] already bound to the handle returned by
//! `kernel-net`; this module installs it as [`FdObject::Socket`] in the lowest
//! free descriptor of the process. Keeping the install here avoids another
//! circular dependency in `ops.rs` and preserves the lock order documented in
//! [`super`]: accept completion runs with `PROCESSES` held and only touches
//! `FD_TABLES` afterwards.

use alloc::sync::Arc;

use kernel_core::KernelResult;

use crate::net::{NetSocket, TcpSocket};

use super::table::{FdObject, fd_insert};

/// Install an accepted connection in `slot`.
///
/// `cloexec` mirrors `accept4`'s `SOCK_CLOEXEC`. If no descriptor is free, the
/// [`TcpSocket`] is destroyed and its `Drop` releases the accepted handle.
pub fn fd_tcp_accepted(slot: usize, socket: TcpSocket, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Tcp(socket))),
        cloexec,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Ipv4Addr, TcpAccepted};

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
