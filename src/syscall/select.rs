//! `select` and `pselect6` for terminals and descriptors.
//!
//! The kernel already exposes readiness through `fd_poll`; these calls translate
//! the legacy `fd_set` bitmaps into polling queries. The syscall is
//! non-blocking for now: callers that need to sleep should use `poll`/`epoll`.
//! This is enough for readline's readiness probe on a PTY.

use core::mem::size_of;

use kernel_abi::Errno;

use super::user::{user_slice, user_slice_mut};
use crate::fd::{FD_MAX, fd_poll};

/// Bytes in a Linux `fd_set` (1024 descriptors).
const FD_SET_BYTES: usize = 128;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLNVAL: i16 = 0x0020;

/// Copy one user `fd_set`; a null pointer means an empty set.
fn read_set(ptr: u64) -> Result<[u8; FD_SET_BYTES], Errno> {
    let mut set = [0u8; FD_SET_BYTES];
    if ptr != 0 {
        let bytes = user_slice(ptr, FD_SET_BYTES).ok_or(Errno::EFAULT)?;
        set.copy_from_slice(bytes);
    }
    Ok(set)
}

fn bit(set: &[u8; FD_SET_BYTES], fd: usize) -> bool {
    set[fd / 8] & (1 << (fd % 8)) != 0
}

fn set_bit(set: &mut [u8; FD_SET_BYTES], fd: usize) {
    set[fd / 8] |= 1 << (fd % 8);
}

/// Translate `fd_set`s into readiness queries and write the results back.
fn scan(nfds: u64, read: u64, write: u64, except: u64) -> i64 {
    let nfds = match usize::try_from(nfds) {
        Ok(nfds) if nfds <= FD_MAX * 8 => nfds,
        _ => return Errno::EINVAL.as_i64(),
    };
    let Ok(read_in) = read_set(read) else {
        return Errno::EFAULT.as_i64();
    };
    let Ok(write_in) = read_set(write) else {
        return Errno::EFAULT.as_i64();
    };
    let Ok(except_in) = read_set(except) else {
        return Errno::EFAULT.as_i64();
    };
    let Some(slot) = crate::process::current_index() else {
        return Errno::EAGAIN.as_i64();
    };

    let mut read_out = [0u8; FD_SET_BYTES];
    let mut write_out = [0u8; FD_SET_BYTES];
    let except_out = [0u8; FD_SET_BYTES];
    let mut ready = 0i64;
    for fd in 0..nfds {
        let wants_read = bit(&read_in, fd);
        let wants_write = bit(&write_in, fd);
        let wants_except = bit(&except_in, fd);
        if !wants_read && !wants_write && !wants_except {
            continue;
        }
        if fd >= FD_MAX {
            return Errno::EBADF.as_i64();
        }
        let revents = if wants_read {
            fd_poll(slot, fd as u64, POLLIN)
        } else {
            0
        } | if wants_write {
            fd_poll(slot, fd as u64, POLLOUT)
        } else {
            0
        };
        if revents & POLLNVAL != 0 {
            return Errno::EBADF.as_i64();
        }
        let mut hit = false;
        if wants_read && revents & POLLIN != 0 {
            set_bit(&mut read_out, fd);
            hit = true;
        }
        if wants_write && revents & POLLOUT != 0 {
            set_bit(&mut write_out, fd);
            hit = true;
        }
        if wants_except {
            // The kernel has no exceptional conditions; keep the bit clear.
        }
        if hit {
            ready += 1;
        }
    }

    if read != 0 {
        let Some(buffer) = user_slice_mut(read, FD_SET_BYTES) else {
            return Errno::EFAULT.as_i64();
        };
        buffer.copy_from_slice(&read_out);
    }
    if write != 0 {
        let Some(buffer) = user_slice_mut(write, FD_SET_BYTES) else {
            return Errno::EFAULT.as_i64();
        };
        buffer.copy_from_slice(&write_out);
    }
    if except != 0 {
        let Some(buffer) = user_slice_mut(except, FD_SET_BYTES) else {
            return Errno::EFAULT.as_i64();
        };
        buffer.copy_from_slice(&except_out);
    }
    ready
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub(super) fn sys_select(nfds: u64, read: u64, write: u64, except: u64, _timeout: u64) -> i64 {
    scan(nfds, read, write, except)
}

/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)`.
pub(super) fn sys_pselect6(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    _timeout: u64,
    _sigmask: u64,
) -> i64 {
    let _ = size_of::<u64>();
    scan(nfds, read, write, except)
}
