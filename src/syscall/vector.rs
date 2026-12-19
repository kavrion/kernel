//! Vectorized descriptor I/O (`readv`/`writev`) with socket message semantics.
//!
//! Non-socket descriptors keep the scatter/gather implementation in
//! [`super::io`]. Socket descriptors are handled here so one `writev(2)` call
//! sends one message and one `readv(2)` call receives one message, matching
//! Linux `vfs_writev`/`vfs_readv` on a socket:
//!
//! - `writev` gathers every non-empty iovec into a single datagram for
//!   `SOCK_DGRAM` and `SOCK_SEQPACKET`, as `sendmsg(2)` would. Sending each
//!   iovec separately broke systemd's PID 1 user lookup channel: the executor
//!   sends `uid`, `gid` and the unit name in three iovecs on an `AF_UNIX`
//!   datagram socketpair, and PID 1 received the four-byte `uid` datagram as
//!   a "too short user lookup message".
//! - `readv` reads one message into a contiguous staging buffer and scatters
//!   it across the iovecs, so a datagram is never split across iovecs.
//!
//! Message-oriented sockets reject payloads above their ABI limit with
//! `EMSGSIZE`; stream sockets stage at most the channel capacity (UNIX) or
//! the syscall staging cap (TCP) and return the accepted partial count.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_net::unix::{
    UNIX_DATAGRAM_SIZE, UNIX_SEQPACKET_MAX_MESSAGE, UNIX_STREAM_CAPACITY, UnixSocketType,
};

use crate::net::NetSocket;

/// Upper bound for one staged vectorized socket transfer.
///
/// Matches the `recvmsg`/`sendmsg` staging bound; larger message-oriented
/// payloads are rejected with `EMSGSIZE` and streams return a short count.
const VECTOR_MAX_BYTES: usize = 256 * 1024;

fn slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

enum WriteBound {
    /// The complete vector must fit in this many bytes (`EMSGSIZE` otherwise).
    Exact(usize),
    /// Only this many leading bytes are staged (stream partial write).
    Prefix(usize),
}

fn write_bound(socket: &NetSocket) -> WriteBound {
    match socket {
        NetSocket::Unix(unix) => match unix.kind() {
            UnixSocketType::Datagram => WriteBound::Exact(UNIX_DATAGRAM_SIZE),
            UnixSocketType::Seqpacket => WriteBound::Exact(UNIX_SEQPACKET_MAX_MESSAGE),
            UnixSocketType::Stream => WriteBound::Prefix(UNIX_STREAM_CAPACITY),
        },
        NetSocket::Tcp(_) => WriteBound::Prefix(VECTOR_MAX_BYTES),
        NetSocket::Udp(_) | NetSocket::Netlink(_) | NetSocket::Icmp(_) => {
            WriteBound::Exact(VECTOR_MAX_BYTES)
        }
    }
}

/// Sum the validated iovec lengths, rejecting arithmetic overflow.
fn iovec_total(iov_ptr: u64, count: usize) -> Result<usize, Errno> {
    let mut total = 0usize;
    for index in 0..count {
        let (_, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        total = total.checked_add(len).ok_or(Errno::EINVAL)?;
    }
    Ok(total)
}

/// Gather `take` leading bytes from the iovec vector into one buffer.
fn gather_payload(iov_ptr: u64, count: usize, take: usize) -> Result<Vec<u8>, Errno> {
    let mut payload = Vec::with_capacity(take);
    let mut remaining = take;
    for index in 0..count {
        if remaining == 0 {
            break;
        }
        let (base, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        let take = len.min(remaining);
        if take == 0 {
            continue;
        }
        let bytes = super::user::user_slice(base, take).ok_or(Errno::EFAULT)?;
        payload.extend_from_slice(bytes);
        remaining -= take;
    }
    Ok(payload)
}

/// `writev(fd, iov, iovcnt)` with message-preserving socket writes.
pub(super) fn sys_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = match super::io::iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    // Only sockets need the vector-coalescing path; every other descriptor
    // keeps the existing scatter logic and its validation order.
    let socket = match crate::fd::fd_socket(slot(), fd) {
        Ok(socket) => socket,
        Err(_) => return super::io::sys_writev(fd, iov_ptr, iovcnt),
    };
    if let Err(errno) = super::io::validate_iovecs(iov_ptr, count, false) {
        return errno.as_i64();
    }
    let total = match iovec_total(iov_ptr, count) {
        Ok(total) => total,
        Err(errno) => return errno.as_i64(),
    };
    let take = match write_bound(&socket) {
        WriteBound::Exact(limit) => {
            if total > limit {
                return Errno::EMSGSIZE.as_i64();
            }
            total
        }
        WriteBound::Prefix(limit) => total.min(limit),
    };
    if take == 0 {
        return 0;
    }
    let payload = match gather_payload(iov_ptr, count, take) {
        Ok(payload) => payload,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::write(fd, &payload) {
        Ok(written) => match i64::try_from(written) {
            Ok(written) => written,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `readv(fd, iov, iovcnt)` with one-message-per-call socket receives.
pub(super) fn sys_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = match super::io::iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    let socket = match crate::fd::fd_socket(slot(), fd) {
        Ok(socket) => socket,
        Err(_) => return super::io::sys_readv(fd, iov_ptr, iovcnt),
    };
    if let Err(errno) = super::io::validate_iovecs(iov_ptr, count, true) {
        return errno.as_i64();
    }
    let total = match iovec_total(iov_ptr, count) {
        Ok(total) => total,
        Err(errno) => return errno.as_i64(),
    };
    if total == 0 {
        return 0;
    }
    let capacity = total.min(VECTOR_MAX_BYTES);
    let mut buffer = alloc::vec![0u8; capacity];
    let read = match socket.read(&mut buffer) {
        Ok(read) => read.min(capacity),
        Err(KernelError::WouldBlock) => return Errno::EAGAIN.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    };
    let mut copied = 0usize;
    for index in 0..count {
        if copied == read {
            break;
        }
        let (base, len) = match super::io::read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        let len = match usize::try_from(len) {
            Ok(len) => len,
            Err(_) => return Errno::EINVAL.as_i64(),
        };
        let take = len.min(read - copied);
        if take == 0 {
            continue;
        }
        let Some(destination) = super::user::user_slice_mut(base, take) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(source) = buffer.get(copied..copied + take) else {
            return Errno::EFAULT.as_i64();
        };
        destination.copy_from_slice(source);
        copied += take;
    }
    match i64::try_from(copied) {
        Ok(copied) => copied,
        Err(_) => Errno::EOVERFLOW.as_i64(),
    }
}
