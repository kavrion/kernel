//! Private futex and robust-list syscalls.
//!
//! Scope: the private `FUTEX_WAIT`/`FUTEX_WAKE` pair, `FUTEX_WAIT_BITSET`/
//! `FUTEX_WAKE_BITSET` (the bitset is accepted but wakes still match the whole
//! key) and real timeouts. A waiter is keyed by `(tgid, uaddr)`, so all threads
//! of a process share the futex domain; `fork` gives the child a new tgid and a
//! copy of the pages, so parent/child continue as independent domains. Shared
//! futexes across unrelated address spaces, `FUTEX_REQUEUE`,
//! `FUTEX_CMP_REQUEUE`, `FUTEX_WAKE_OP`, `FUTEX_FD` and priority inheritance
//! remain `ENOSYS`.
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

/// `FUTEX_WAIT`: compare the word and sleep while it still matches.
const FUTEX_WAIT: u64 = 0;
/// `FUTEX_WAKE`: mark matching waiters runnable.
const FUTEX_WAKE: u64 = 1;
/// `FUTEX_WAIT_BITSET`: wait with a bitset (glibc condvars).
const FUTEX_WAIT_BITSET: u64 = 9;
/// `FUTEX_WAKE_BITSET`: wake with a bitset (glibc condvars).
const FUTEX_WAKE_BITSET: u64 = 10;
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
/// this address space (`val == 0` wakes none). Every other command is `ENOSYS`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::syscall::nr;
    use kernel_core::arch::x86_64::exceptions::InterruptFrame;
    use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
    use kernel_core::task::TaskState;

    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::process::{
        FutexKey, MAX_PROCESSES, PENDING_TEST_LOCK, Pending, RobustList, clear_pending,
        has_pending, pending, set_pending, take_pending,
    };
    use crate::signals::{SIGKILL_BIT, SIGTERM, signal_bit};
    use crate::syscall::dispatch;

    fn lock_tests() -> (
        kernel_core::sync::SpinLockGuard<'static, ()>,
        kernel_core::sync::SpinLockGuard<'static, ()>,
    ) {
        let table = TABLE_TEST_LOCK.lock();
        let pending = PENDING_TEST_LOCK.lock();
        (table, pending)
    }

    fn reset_table() {
        for slot in 0..MAX_PROCESSES {
            clear_pending(slot);
        }
        test_support::clear();
    }

    fn install_waiter(slot: usize, pid: u64, key: FutexKey) {
        test_support::install(slot, pid, TaskState::Blocked);
        assert!(set_pending(
            slot,
            Pending::Futex {
                key,
                deadline_ns: None,
                woken: false,
            }
        ));
    }

    #[test]
    fn wait_value_mismatch_is_eagain_and_match_blocks() {
        assert_eq!(futex_wait_on(6, 7), WaitDecision::Again);
        assert_eq!(futex_wait_on(7, 7), WaitDecision::Block);
        assert_eq!(futex_wait_on(0, 0), WaitDecision::Block);
    }

    #[test]
    fn wait_blocks_the_current_process_with_a_futex_pending() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);

        assert_eq!(crate::process::block_on_futex(0x1000, None), Ok(()));
        assert_eq!(test_support::state(0), Some(TaskState::Blocked));
        assert_eq!(
            pending(0),
            Some(Pending::Futex {
                key: FutexKey::new(1, 0x1000),
                deadline_ns: None,
                woken: false,
            })
        );
        reset_table();
    }

    #[test]
    fn wait_blocks_without_a_process_table_reports_eagain() {
        let _guards = lock_tests();
        reset_table();
        assert_eq!(
            crate::process::block_on_futex(0x1000, None),
            Err(kernel_core::KernelError::WouldBlock)
        );
        assert!(!has_pending(0));
    }

    #[test]
    fn wake_zero_returns_zero_and_keeps_waiters_blocked() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);
        install_waiter(1, 2, FutexKey::new(1, 0x1000));

        assert_eq!(crate::process::wake_futex(0x1000, 0), 0);
        assert_eq!(test_support::state(1), Some(TaskState::Blocked));
        reset_table();
    }

    #[test]
    fn wake_one_then_all_reports_the_count_and_marks_runnable() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);
        install_waiter(1, 2, FutexKey::new(1, 0x1000));
        install_waiter(2, 3, FutexKey::new(1, 0x1000));
        install_waiter(3, 4, FutexKey::new(1, 0x1000));

        assert_eq!(crate::process::wake_futex(0x1000, 1), 1);
        assert_eq!(test_support::state(1), Some(TaskState::Runnable));
        assert_eq!(test_support::state(2), Some(TaskState::Blocked));
        assert_eq!(test_support::state(3), Some(TaskState::Blocked));

        // Already-runnable waiters stay pending but are not counted again.
        assert_eq!(crate::process::wake_futex(0x1000, 1), 1);
        assert_eq!(test_support::state(2), Some(TaskState::Runnable));
        assert_eq!(test_support::state(3), Some(TaskState::Blocked));

        assert_eq!(crate::process::wake_futex(0x1000, 10), 1);
        assert_eq!(test_support::state(3), Some(TaskState::Runnable));
        assert_eq!(crate::process::wake_futex(0x1000, 10), 0);
        reset_table();
    }

    #[test]
    fn wake_of_another_key_or_address_space_does_nothing() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);
        install_waiter(1, 2, FutexKey::new(1, 0x1000));

        assert_eq!(crate::process::wake_futex(0x2000, 1), 0);
        // A waiter owned by another slot is a different address space.
        install_waiter(2, 3, FutexKey::new(2, 0x1000));
        assert_eq!(crate::process::wake_futex(0x1000, 1), 1);
        assert_eq!(test_support::state(1), Some(TaskState::Runnable));
        assert_eq!(test_support::state(2), Some(TaskState::Blocked));
        reset_table();
    }

    #[test]
    fn futex_key_is_shared_by_threads_of_the_same_group() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 10, TaskState::Running);
        test_support::install_thread(1, 11, 10, 0, TaskState::Blocked);
        test_support::set_current(1);

        assert_eq!(crate::process::block_on_futex(0x2000, None), Ok(()));
        assert_eq!(
            pending(1),
            Some(Pending::Futex {
                key: FutexKey::new(10, 0x2000),
                deadline_ns: None,
                woken: false,
            })
        );

        // The leader and the thread share the tgid key and the address space.
        test_support::set_current(0);
        assert_eq!(crate::process::wake_futex(0x2000, 1), 1);
        assert_eq!(test_support::state(1), Some(TaskState::Runnable));
        reset_table();
    }

    #[test]
    fn completion_sets_rax_zero_clears_pending_and_runs_the_slot() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Blocked);
        test_support::set_current(0);
        install_waiter(0, 1, FutexKey::new(1, 0x1000));
        let _ = take_pending(0);
        assert!(set_pending(
            0,
            Pending::Futex {
                key: FutexKey::new(1, 0x1000),
                deadline_ns: None,
                woken: true,
            }
        ));
        let mut frame = InterruptFrame::zeroed();

        assert!(test_support::complete(0, &mut frame));
        assert_eq!(frame.rax, 0);
        assert_eq!(test_support::state(0), Some(TaskState::Running));
        assert!(!has_pending(0));
        reset_table();
    }

    #[test]
    fn completion_of_a_signalled_wait_returns_eintr() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Blocked);
        test_support::set_current(0);
        install_waiter(0, 1, FutexKey::new(1, 0x1000));
        test_support::set_sig_pending(0, signal_bit(SIGTERM));
        let mut frame = InterruptFrame::zeroed();

        assert!(test_support::complete(0, &mut frame));
        assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
        assert_eq!(test_support::state(0), Some(TaskState::Running));
        assert!(!has_pending(0));
        reset_table();
    }

    #[test]
    fn sigkill_cancels_the_wait_with_eintr_and_then_terminates() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Blocked);
        test_support::set_current(0);
        install_waiter(0, 1, FutexKey::new(1, 0x1000));
        test_support::set_sig_pending(0, SIGKILL_BIT);
        let mut frame = InterruptFrame::zeroed();

        assert!(test_support::complete(0, &mut frame));
        assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
        assert!(test_support::deliver(0, &mut frame));
        assert_eq!(test_support::state(0), Some(TaskState::Zombie));
        assert!(!has_pending(0));
        reset_table();
    }

    #[test]
    fn robust_list_roundtrip_and_length_validation() {
        assert_eq!(RobustList::EMPTY.head(), 0);
        assert_eq!(RobustList::EMPTY.len(), 0);

        let list = RobustList::new(0x0040_1000, 24).expect("valid robust list");
        assert_eq!(list.head(), 0x0040_1000);
        assert_eq!(list.len(), 24);

        let null = RobustList::new(0, 24).expect("null head is allowed");
        assert_eq!(null.head(), 0);
        assert_eq!(null.len(), 24);

        for len in [0u64, 23, 25, u64::MAX] {
            assert_eq!(
                RobustList::new(0, len),
                Err(kernel_core::KernelError::InvalidArgument)
            );
        }
    }

    #[test]
    fn robust_list_syscalls_validate_length_and_pointers() {
        assert_eq!(
            dispatch(nr::SET_ROBUST_LIST, 0, 23, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::SET_ROBUST_LIST, 1, 24, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::SET_ROBUST_LIST, USER_LIMIT - 23, 24, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        // Valid pointer and length, but no process table in host tests.
        assert_eq!(
            dispatch(nr::SET_ROBUST_LIST, USER_BASE, 24, 0, 0, 0, 0),
            Errno::EAGAIN.as_i64()
        );
        assert_eq!(
            dispatch(nr::GET_ROBUST_LIST, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::GET_ROBUST_LIST, 1234, USER_BASE, USER_BASE + 8, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
    }

    #[test]
    fn futex_deadline_conversion_handles_relative_absolute_and_realtime() {
        use kernel_abi::structs::Timespec;
        let one_second = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(
            futex_deadline(one_second, true, false, 500),
            Ok(500 + 1_000_000_000)
        );
        assert_eq!(
            futex_deadline(one_second, false, false, 500),
            Ok(1_000_000_000)
        );
        // Realtime absolute deadlines are mapped through the boot epoch.
        let now_ns = 5_000_000_000u64;
        let epoch = kernel_core::time::realtime_epoch();
        let current_sec = epoch.saturating_add(5);
        let target = Timespec {
            tv_sec: current_sec.saturating_add(2),
            tv_nsec: 0,
        };
        assert_eq!(
            futex_deadline(target, false, true, now_ns),
            Ok(now_ns + 2_000_000_000)
        );
        let past = Timespec {
            tv_sec: current_sec.saturating_sub(10),
            tv_nsec: 0,
        };
        assert_eq!(futex_deadline(past, false, true, now_ns), Ok(now_ns));
        assert_eq!(
            futex_deadline(
                Timespec {
                    tv_sec: -1,
                    tv_nsec: 0
                },
                true,
                false,
                now_ns
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            futex_deadline(
                Timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000_000
                },
                false,
                true,
                now_ns
            ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn futex_timeout_completion_returns_etimedout_and_wake_wins() {
        let _guards = lock_tests();
        reset_table();
        test_support::install(0, 1, TaskState::Blocked);
        test_support::set_current(0);
        assert!(set_pending(
            0,
            Pending::Futex {
                key: FutexKey::new(1, 0x1000),
                deadline_ns: Some(0),
                woken: false,
            }
        ));
        let mut frame = InterruptFrame::zeroed();
        assert!(test_support::complete(0, &mut frame));
        assert_eq!(frame.rax as i64, Errno::ETIMEDOUT.as_i64());
        assert_eq!(test_support::state(0), Some(TaskState::Running));
        assert!(!has_pending(0));

        // A wake that arrives before completion is authoritative even when the
        // deadline has already passed.
        test_support::install(0, 1, TaskState::Blocked);
        assert!(set_pending(
            0,
            Pending::Futex {
                key: FutexKey::new(1, 0x2000),
                deadline_ns: Some(0),
                woken: false,
            }
        ));
        assert_eq!(crate::process::wake_futex(0x2000, 1), 1);
        assert_eq!(test_support::state(0), Some(TaskState::Runnable));
        match pending(0) {
            Some(Pending::Futex { woken, .. }) => assert!(woken),
            other => panic!("unexpected pending: {other:?}"),
        }
        assert!(test_support::complete(0, &mut frame));
        assert_eq!(frame.rax, 0);
        assert_eq!(test_support::state(0), Some(TaskState::Running));
        reset_table();
    }

    #[test]
    fn futex_rejects_bad_pointers_timeouts_and_unsupported_ops() {
        // Null and out-of-window futex words are EFAULT.
        assert_eq!(
            dispatch(nr::FUTEX, 0, FUTEX_WAIT, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::FUTEX, USER_LIMIT - 3, FUTEX_WAIT, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        // A timeout pointer outside the user window is EFAULT before the word
        // is read; the realtime flag is not valid for FUTEX_WAIT.
        assert_eq!(
            dispatch(nr::FUTEX, USER_BASE, FUTEX_WAIT, 0, 1, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::FUTEX,
                USER_BASE,
                FUTEX_WAIT | FUTEX_CLOCK_REALTIME,
                0,
                0,
                0,
                0
            ),
            Errno::EINVAL.as_i64()
        );
        for op in [2u64, 3, 4, 5, 6, 7, 8, 42] {
            assert_eq!(
                dispatch(nr::FUTEX, USER_BASE, op, 0, 0, 0, 0),
                Errno::ENOSYS.as_i64(),
                "op {op} must be ENOSYS"
            );
        }
        assert_eq!(
            dispatch(nr::FUTEX, USER_BASE, FUTEX_WAIT_BITSET, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::FUTEX, USER_BASE, FUTEX_WAKE_BITSET, 0, 0, 0, 0),
            0
        );
        // The private flag selects the same private implementation.
        assert_eq!(
            dispatch(
                nr::FUTEX,
                USER_BASE,
                FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                1,
                0,
                0,
                0
            ),
            0
        );
    }
}
