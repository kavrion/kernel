//! Priority-inheritance futex owner operations (`LOCK_PI`/`UNLOCK_PI`).
//!
//! The PI word stores the owner TID in the low 30 bits plus `FUTEX_WAITERS`
//! and `FUTEX_OWNER_DIED`. Contention blocks through the shared
//! `Pending::Futex` queue; `UNLOCK_PI` transfers ownership to the lowest
//! blocked slot so the wake helper hands the CPU to the owner it selected.

use kernel_abi::Errno;
use kernel_core::arch::monotonic_nanos;
use kernel_core::task::TaskState;

use crate::process::{FutexKey, Pending, pending, process_snapshot};
use crate::syscall::user::{read_user, write_user};

use super::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS, read_futex_timeout};

/// Owner TID stored in a PI futex word.
pub(super) const fn pi_owner(value: u32) -> u32 {
    value & FUTEX_TID_MASK
}

/// Owner TID of the calling thread in PI futex encoding.
pub(super) fn current_pi_tid() -> u32 {
    (crate::process::current_pid() as u32) & FUTEX_TID_MASK
}

/// Lowest-slot blocked PI waiter of `(tgid, uaddr)` and the total count.
///
/// The wake helper walks pending slots in ascending order, so choosing the
/// lowest matching slot keeps the owner transferred to the thread that
/// `wake_futex` actually wakes.
fn pi_waiters(tgid: u64, uaddr: u64) -> (Option<(usize, u32)>, usize) {
    let key = FutexKey::new(tgid, uaddr);
    let snapshot = process_snapshot();
    let mut first = None;
    let mut count = 0usize;
    for (slot, info) in snapshot.iter().enumerate() {
        let Some(info) = info else {
            continue;
        };
        if info.state != TaskState::Blocked {
            continue;
        }
        let Some(Pending::Futex { key: candidate, .. }) = pending(slot) else {
            continue;
        };
        if candidate != key {
            continue;
        }
        count += 1;
        if first.is_none() {
            first = Some((slot, (info.pid as u32) & FUTEX_TID_MASK));
        }
    }
    (first, count)
}

/// Try to acquire an unlocked PI futex word for `tid`.
///
/// Returns `Ok(true)` when ownership was taken, `Ok(false)` when the word is
/// owned by another thread, `Err(Errno::EDEADLK)` when the caller already owns
/// it and the user-memory errno otherwise.
fn pi_try_acquire(uaddr: u64, tid: u32) -> Result<bool, Errno> {
    let value = read_user::<u32>(uaddr)?;
    let owner = pi_owner(value);
    if owner == tid {
        return Err(Errno::EDEADLK);
    }
    if owner == 0 || value & FUTEX_OWNER_DIED != 0 {
        let waiters = value & FUTEX_WAITERS;
        let new = tid | waiters;
        if write_user(uaddr, new) != 0 {
            return Err(Errno::EFAULT);
        }
        return Ok(true);
    }
    Ok(false)
}

/// `FUTEX_LOCK_PI`/`FUTEX_LOCK_PI2` implementation.
pub(super) fn futex_lock_pi(uaddr: u64, timeout: u64, clock_realtime: bool) -> i64 {
    let tid = current_pi_tid();
    match pi_try_acquire(uaddr, tid) {
        Ok(true) => return 0,
        Err(errno) => return errno.as_i64(),
        Ok(false) => {}
    }
    let now_ns = monotonic_nanos();
    let deadline = match read_futex_timeout(timeout, false, clock_realtime, now_ns) {
        Ok(deadline) => deadline,
        Err(errno) => return errno.as_i64(),
    };
    if deadline.is_some_and(|deadline| now_ns >= deadline) {
        return Errno::ETIMEDOUT.as_i64();
    }
    match read_user::<u32>(uaddr) {
        Ok(value) => {
            if write_user(uaddr, value | FUTEX_WAITERS) != 0 {
                return Errno::EFAULT.as_i64();
            }
        }
        Err(errno) => return errno.as_i64(),
    }
    match crate::process::block_on_futex(uaddr, deadline) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `FUTEX_UNLOCK_PI` implementation with ownership hand-off to the lowest
/// blocked waiter.
pub(super) fn futex_unlock_pi(uaddr: u64) -> i64 {
    let value = match read_user::<u32>(uaddr) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let tid = current_pi_tid();
    if pi_owner(value) != tid {
        return Errno::EPERM.as_i64();
    }
    let tgid = crate::process::current_tgid();
    let (waiter, count) = pi_waiters(tgid, uaddr);
    let new_value = match waiter {
        Some((_, next_tid)) => {
            if count > 1 {
                next_tid | FUTEX_WAITERS
            } else {
                next_tid
            }
        }
        None => 0,
    };
    if write_user(uaddr, new_value) != 0 {
        return Errno::EFAULT.as_i64();
    }
    if waiter.is_some() {
        let _ = crate::process::wake_futex(uaddr, 1);
    }
    0
}

/// `FUTEX_TRYLOCK_PI` implementation.
pub(super) fn futex_trylock_pi(uaddr: u64) -> i64 {
    match pi_try_acquire(uaddr, current_pi_tid()) {
        Ok(true) => 0,
        Ok(false) => Errno::EAGAIN.as_i64(),
        Err(errno) => errno.as_i64(),
    }
}
