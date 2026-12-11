//! Blocking wait registration for `accept(2)`.
//!
//! The syscall already tried to pop a connection from the listener queue and
//! found it empty. It stores [`super::Pending::NetAccept`] with the socket
//! `Arc`, the user pointers and the `accept4` flags; a processed frame wakes
//! the slot and completion retries the accept with the process address space
//! active.

use alloc::sync::Arc;

use kernel_core::KernelResult;

use crate::net::NetSocket;

use super::{Pending, block_on_io};

/// Block the current process until the listener has a completed handshake.
///
/// User pointers are only stored here, never dereferenced. Completion
/// revalidates them and writes the peer `sockaddr_in`.
pub(crate) fn block_on_net_accept(
    socket: Arc<NetSocket>,
    addr: u64,
    addrlen_ptr: u64,
    cloexec: bool,
    nonblock: bool,
) -> KernelResult<()> {
    block_on_io(Pending::NetAccept {
        socket,
        addr,
        addrlen_ptr,
        cloexec,
        nonblock,
    })
}
