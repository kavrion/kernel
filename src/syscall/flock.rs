//! `flock` advisory locks.

use kernel_abi::Errno;
use kernel_core::KernelError;

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;

/// `flock(fd, operation)`.
pub(super) fn sys_flock(fd: u64, operation: u64) -> i64 {
    if operation & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let kind = operation & (LOCK_SH | LOCK_EX | LOCK_UN);
    if kind != LOCK_SH && kind != LOCK_EX && kind != LOCK_UN {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_index().unwrap_or(0);
    let (key, owner) = match crate::vfs::fd_flock_target(slot, fd) {
        Ok(target) => target,
        Err(error) => return error.as_errno().as_i64(),
    };
    if kind == LOCK_UN {
        return match crate::vfs::fd_flock_unlock(slot, fd) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let exclusive = kind == LOCK_EX;
    match crate::fd::flock_try_lock(key, owner, exclusive) {
        Ok(()) => 0,
        Err(KernelError::WouldBlock) if operation & LOCK_NB != 0 => Errno::EAGAIN.as_i64(),
        Err(KernelError::WouldBlock) => match crate::process::block_on_flock(key, owner, exclusive)
        {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}
