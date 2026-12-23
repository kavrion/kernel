use super::pi::{current_pi_tid, pi_owner};
use super::*;
use kernel_abi::syscall::nr;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::task::TaskState;

use crate::process::test_support::{self, TABLE_TEST_LOCK};
use crate::process::{
    FutexKey, MAX_PROCESSES, PENDING_TEST_LOCK, Pending, RobustList, clear_pending, has_pending,
    pending, set_pending, take_pending,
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
    for op in [2u64, 3, 4, 5, 11, 12, 42] {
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

#[test]
fn pi_futex_probe_lock_trylock_and_unlock() {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU64, Ordering};

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
    }

    // Keep the suite-wide test lock order: VFS -> process table -> pending.
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guards = lock_tests();
    const PAGE_BASE: usize = 0x006D_0000;
    static PAGE: AtomicU64 = AtomicU64::new(0);
    let current = PAGE.load(Ordering::Relaxed);
    let page = if current != 0 {
        current
    } else {
        // SAFETY: test-only fixed anonymous mapping in the low user window.
        let ptr = unsafe {
            mmap(
                PAGE_BASE as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_ne!(ptr as isize, -1);
        PAGE.store(ptr as u64, Ordering::Relaxed);
        ptr as u64
    };
    reset_table();
    let word = page + 0x40;
    // SAFETY: `word` lies inside the mapped test page.
    unsafe { (word as *mut u32).write_unaligned(0) };

    // glibc's PI mutex probe expects EPERM (not ENOSYS) when unlocking an
    // unowned word.
    assert_eq!(
        dispatch(
            nr::FUTEX,
            word,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            0,
            0,
            0
        ),
        Errno::EPERM.as_i64()
    );

    // Uncontended lock stores the caller's TID and unlock clears it.
    assert_eq!(dispatch(nr::FUTEX, word, FUTEX_LOCK_PI, 0, 0, 0, 0), 0);
    // SAFETY: `word` lies inside the mapped test page.
    let value = unsafe { (word as *const u32).read_unaligned() };
    assert_eq!(pi_owner(value), current_pi_tid());
    assert_eq!(
        dispatch(nr::FUTEX, word, FUTEX_TRYLOCK_PI, 0, 0, 0, 0),
        Errno::EDEADLK.as_i64()
    );
    assert_eq!(dispatch(nr::FUTEX, word, FUTEX_UNLOCK_PI, 0, 0, 0, 0), 0);
    // SAFETY: `word` lies inside the mapped test page.
    assert_eq!(unsafe { (word as *const u32).read_unaligned() }, 0);

    // A word owned by another TID is reported as EAGAIN by trylock.
    // SAFETY: `word` lies inside the mapped test page.
    unsafe { (word as *mut u32).write_unaligned(0x1234) };
    assert_eq!(
        dispatch(nr::FUTEX, word, FUTEX_TRYLOCK_PI, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    // Locking a word owned by the caller returns EDEADLK.
    // SAFETY: `word` lies inside the mapped test page.
    let own = current_pi_tid();
    unsafe { (word as *mut u32).write_unaligned(own) };
    assert_eq!(
        dispatch(nr::FUTEX, word, FUTEX_LOCK_PI, 0, 0, 0, 0),
        Errno::EDEADLK.as_i64()
    );
    // SAFETY: `word` lies inside the mapped test page.
    unsafe { (word as *mut u32).write_unaligned(0) };
    reset_table();
}
