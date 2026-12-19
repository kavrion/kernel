//! Private futex and robust-list syscalls.
//!
//! Scope: the private `FUTEX_WAIT`/`FUTEX_WAKE` pair, `FUTEX_WAIT_BITSET`/
//! `FUTEX_WAKE_BITSET` (the bitset is accepted but wakes still match the whole
//! key), real timeouts and the priority-inheritance owner operations
//! (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI` and
//! `FUTEX_UNLOCK_PI`). A waiter is keyed by `(tgid, uaddr)`, so all threads of
//! a process share the futex domain; `fork` gives the child a new tgid and a
//! copy of the pages, so parent/child continue as independent domains. Shared
//! futexes across unrelated address spaces, PI requeue/condvar operations and
//! `FUTEX_REQUEUE`/`FUTEX_CMP_REQUEUE`/`FUTEX_WAKE_OP`/`FUTEX_FD` remain
//! `ENOSYS`.
//!
//! Timeouts use absolute monotonic nanosecond deadlines stored in
//! [`Pending::Futex`](crate::process::Pending::Futex): `FUTEX_WAIT` accepts a
//! relative `timespec` and `FUTEX_WAIT_BITSET` an absolute `CLOCK_MONOTONIC`
//! deadline (or `CLOCK_REALTIME` with `FUTEX_CLOCK_REALTIME`). Expiry wakes the
//! slot through the timer deadline scanner and completion returns `ETIMEDOUT`;
//! a wake that happened first wins over the deadline.
//!
//! `set_robust_list` stores the user `struct robust_list_head` pointer and its
//! ABI length in the process; `get_robust_list` returns them. The list is not
//! walked on exit yet, so robust mutexes are not released when a process dies.

use kernel_abi::Errno;
use kernel_abi::structs::Timespec;
use kernel_core::arch::monotonic_nanos;

use super::user::{read_user, user_slice, user_slice_mut, write_user_u64};
use crate::process::ROBUST_LIST_HEAD_SIZE;

mod pi;
#[cfg(test)]
mod tests;

/// `FUTEX_WAIT`: compare the word and sleep while it still matches.
const FUTEX_WAIT: u64 = 0;
/// `FUTEX_WAKE`: mark matching waiters runnable.
const FUTEX_WAKE: u64 = 1;
/// `FUTEX_WAIT_BITSET`: wait with a bitset (glibc condvars).
const FUTEX_WAIT_BITSET: u64 = 9;
/// `FUTEX_WAKE_BITSET`: wake with a bitset (glibc condvars).
const FUTEX_WAKE_BITSET: u64 = 10;
/// `FUTEX_LOCK_PI`: acquire a priority-inheritance mutex.
const FUTEX_LOCK_PI: u64 = 6;
/// `FUTEX_UNLOCK_PI`: release a priority-inheritance mutex.
const FUTEX_UNLOCK_PI: u64 = 7;
/// `FUTEX_TRYLOCK_PI`: non-blocking `FUTEX_LOCK_PI`.
const FUTEX_TRYLOCK_PI: u64 = 8;
/// `FUTEX_LOCK_PI2`: `FUTEX_LOCK_PI` with a selectable clock.
const FUTEX_LOCK_PI2: u64 = 13;
/// `FUTEX_WAITERS`: waiters are queued on the PI futex word.
const FUTEX_WAITERS: u32 = 0x8000_0000;
/// `FUTEX_OWNER_DIED`: the previous owner exited without unlocking.
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
/// Mask of the owner TID in a PI futex word.
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// Mask of the operation field; the remaining bits are flags.
const FUTEX_CMD_MASK: u64 = 0x7f;
/// `FUTEX_PRIVATE_FLAG`: the caller's own address space, the only mode here.
const FUTEX_PRIVATE_FLAG: u64 = 0x80;
/// `FUTEX_CLOCK_REALTIME`: accepted and ignored for `WAIT_BITSET`.
const FUTEX_CLOCK_REALTIME: u64 = 0x100;

/// Outcome of the pure `WAIT` value comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitDecision {
    /// The word still holds the expected value: block the process.
    Block,
    /// The word changed before the kernel looked at it.
    Again,
}

/// Pure `FUTEX_WAIT` comparison, testable without touching user memory.
fn futex_wait_on(value: u32, expected: u32) -> WaitDecision {
    if value == expected {
        WaitDecision::Block
    } else {
        WaitDecision::Again
    }
}

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// Convert one futex `timespec` into an absolute monotonic deadline.
///
/// `relative` selects the `FUTEX_WAIT` duration form; otherwise the value is
/// absolute in `CLOCK_MONOTONIC` or, with `clock_realtime`, in
/// `CLOCK_REALTIME` (mapped back onto the monotonic timeline with the boot
/// epoch). Invalid or overflowing values return `EINVAL`.
fn futex_deadline(
    timespec: Timespec,
    relative: bool,
    clock_realtime: bool,
    now_ns: u64,
) -> Result<u64, Errno> {
    let nanos = super::timespec_to_nanos(timespec)?;
    if relative {
        return now_ns.checked_add(nanos).ok_or(Errno::EINVAL);
    }
    if !clock_realtime {
        return Ok(nanos);
    }
    let target = i128::from(nanos);
    let epoch = i128::from(kernel_core::time::realtime_epoch());
    let now_realtime = (epoch * NANOS_PER_SEC + i128::from(now_ns)).max(0);
    if target <= now_realtime {
        return Ok(now_ns);
    }
    let remaining = u64::try_from(target - now_realtime).map_err(|_| Errno::EINVAL)?;
    Ok(now_ns.saturating_add(remaining))
}

/// Read and convert an optional user timeout pointer.
fn read_futex_timeout(
    timeout: u64,
    relative: bool,
    clock_realtime: bool,
    now_ns: u64,
) -> Result<Option<u64>, Errno> {
    if timeout == 0 {
        return Ok(None);
    }
    let timespec = read_user::<Timespec>(timeout)?;
    futex_deadline(timespec, relative, clock_realtime, now_ns).map(Some)
}

/// `futex(uaddr, op, val, timeout, uaddr2, val3)`.
///
/// `FUTEX_WAIT` reads the 32-bit word at `uaddr` (bad or unmapped-window
/// pointers are `EFAULT`); a mismatch is `EAGAIN`, an expired relative timeout
/// is `ETIMEDOUT`, otherwise the process blocks with
/// [`Pending::Futex`](crate::process::Pending::Futex) and returns 0 once a wake
/// marks it runnable or `ETIMEDOUT` when the deadline passes. `FUTEX_WAIT_BITSET`
/// uses an absolute monotonic deadline (or realtime with
/// `FUTEX_CLOCK_REALTIME`) and requires a non-zero bitset. `FUTEX_WAKE` never
/// dereferences `uaddr`: it counts and wakes up to `val` blocked waiters of
/// this address space (`val == 0` wakes none). PI owner operations
/// (`LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`) exchange the owner TID in
/// the low 30 bits and use the pending futex wait to block on contention; the
/// remaining commands stay `ENOSYS`.
pub(super) fn sys_futex(
    uaddr: u64,
    op: u64,
    val: u64,
    timeout: u64,
    _uaddr2: u64,
    _val3: u64,
) -> i64 {
    if op & !(FUTEX_CMD_MASK | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME) != 0 {
        return Errno::ENOSYS.as_i64();
    }
    let clock_realtime = op & FUTEX_CLOCK_REALTIME != 0;
    match op & FUTEX_CMD_MASK {
        FUTEX_WAIT => {
            if clock_realtime {
                return Errno::EINVAL.as_i64();
            }
            let now_ns = monotonic_nanos();
            let deadline = match read_futex_timeout(timeout, true, false, now_ns) {
                Ok(deadline) => deadline,
                Err(errno) => return errno.as_i64(),
            };
            let value = match read_user::<u32>(uaddr) {
                Ok(value) => value,
                Err(errno) => return errno.as_i64(),
            };
            if futex_wait_on(value, val as u32) == WaitDecision::Again {
                return Errno::EAGAIN.as_i64();
            }
            if deadline.is_some_and(|deadline| monotonic_nanos() >= deadline) {
                return Errno::ETIMEDOUT.as_i64();
            }
            match crate::process::block_on_futex(uaddr, deadline) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => i64::from(crate::process::wake_futex(uaddr, val as u32)),
        FUTEX_WAIT_BITSET => {
            if _val3 == 0 {
                return Errno::EINVAL.as_i64();
            }
            let now_ns = monotonic_nanos();
            let deadline = match read_futex_timeout(timeout, false, clock_realtime, now_ns) {
                Ok(deadline) => deadline,
                Err(errno) => return errno.as_i64(),
            };
            let value = match read_user::<u32>(uaddr) {
                Ok(value) => value,
                Err(errno) => return errno.as_i64(),
            };
            if futex_wait_on(value, val as u32) == WaitDecision::Again {
                return Errno::EAGAIN.as_i64();
            }
            if deadline.is_some_and(|deadline| monotonic_nanos() >= deadline) {
                return Errno::ETIMEDOUT.as_i64();
            }
            match crate::process::block_on_futex(uaddr, deadline) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        FUTEX_LOCK_PI => pi::futex_lock_pi(uaddr, timeout, true),
        FUTEX_LOCK_PI2 => pi::futex_lock_pi(uaddr, timeout, clock_realtime),
        FUTEX_UNLOCK_PI => pi::futex_unlock_pi(uaddr),
        FUTEX_TRYLOCK_PI => pi::futex_trylock_pi(uaddr),
        _ => Errno::ENOSYS.as_i64(),
    }
}

/// `set_robust_list(head, len)`: remember the user list head and length.
///
/// `len` must be the x86_64 `struct robust_list_head` size (24). A null `head`
/// is accepted (the list is unset); otherwise the 24 bytes must lie inside the
/// user window. The list is stored only: it is not processed on exit yet.
pub(super) fn sys_set_robust_list(head: u64, len: u64) -> i64 {
    if len != ROBUST_LIST_HEAD_SIZE as u64 {
        return Errno::EINVAL.as_i64();
    }
    if head != 0 && user_slice(head, ROBUST_LIST_HEAD_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    match crate::process::set_current_robust_list(head, len) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `get_robust_list(pid, head_ptr, len_ptr)`: report the stored list.
///
/// Only the calling process (`pid == 0` or its own PID) is supported, because
/// there are no threads or ptrace. Both output pointers must be writable
/// 8-byte cells; they are validated before either is written.
pub(super) fn sys_get_robust_list(pid: u64, head_ptr: u64, len_ptr: u64) -> i64 {
    let pid = super::decode_pid(pid);
    let current = crate::process::current_pid();
    if pid != 0 && (pid < 0 || pid as u64 != current) {
        return Errno::ESRCH.as_i64();
    }
    if head_ptr == 0
        || len_ptr == 0
        || user_slice_mut(head_ptr, 8).is_none()
        || user_slice_mut(len_ptr, 8).is_none()
    {
        return Errno::EFAULT.as_i64();
    }
    let (head, len) = match crate::process::current_robust_list() {
        Ok(list) => list,
        Err(error) => return error.as_errno().as_i64(),
    };
    let written = write_user_u64(head_ptr, head);
    if written != 0 {
        return written;
    }
    write_user_u64(len_ptr, len)
}
