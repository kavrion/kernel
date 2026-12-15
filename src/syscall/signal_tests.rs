//! Host tests for `rt_sigtimedwait`, `sigaltstack` and the signal-wait pending.

use kernel_abi::Errno;
use kernel_abi::syscall::nr;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::task::TaskState;

use crate::process::test_support::{self, TABLE_TEST_LOCK};
use crate::process::{
    PENDING_TEST_LOCK, Pending, SigTimedWaitOutcome, begin_sigtimedwait, clear_pending,
    current_altstack, has_pending, pending, set_current_altstack, set_pending,
};
use crate::signals::{SIGTERM, SIGUSR1, signal_bit};
use crate::syscall::dispatch;

fn reset() {
    for slot in 0..crate::process::MAX_PROCESSES {
        clear_pending(slot);
    }
    test_support::clear();
}

#[test]
fn sigtimedwait_validation_reports_einval_and_efault() {
    assert_eq!(
        dispatch(nr::RT_SIGTIMEDWAIT, 0, 0, 0, 4, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGTIMEDWAIT, 0, 0, 0, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::RT_SIGTIMEDWAIT,
            kernel_core::arch::x86_64::syscall::USER_LIMIT,
            0,
            0,
            8,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn sigtimedwait_consumes_pending_signal_even_when_blocked() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(SIGTERM);
    test_support::set_sig_pending(0, term);
    // Block the signal like sigwait users do; the wait must still consume it.
    test_support::set_sig_blocked(0, term);

    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Signal {
            slot: 0,
            signal: SIGTERM
        })
    );
    assert_eq!(test_support::sig_pending(0), 0);
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    reset();
}

#[test]
fn sigtimedwait_prefers_selected_signal_over_other_pending_and_interrupts() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(SIGTERM);
    let usr1 = signal_bit(SIGUSR1);

    // An unblocked deliverable signal outside the set interrupts with EINTR.
    test_support::set_sig_pending(0, usr1);
    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Interrupted)
    );
    assert_eq!(test_support::sig_pending(0), usr1);

    // A selected signal wins even while another unblocked signal is pending.
    test_support::set_sig_pending(0, term | usr1);
    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Signal {
            slot: 0,
            signal: SIGTERM
        })
    );
    assert_eq!(test_support::sig_pending(0), usr1);
    reset();
}

#[test]
fn sigtimedwait_zero_timeout_is_eagain_and_none_blocks_until_wake() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let term = signal_bit(SIGTERM);
    assert_eq!(
        begin_sigtimedwait(term, 0, Some(0)),
        Ok(SigTimedWaitOutcome::TimedOut)
    );

    assert_eq!(
        begin_sigtimedwait(term, 0, None),
        Ok(SigTimedWaitOutcome::Blocked)
    );
    assert_eq!(test_support::state(0), Some(TaskState::Blocked));
    assert_eq!(
        pending(0),
        Some(Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: None,
        })
    );

    // Even a blocked signal selected by the wait wakes the sleeping process.
    test_support::set_sig_blocked(0, term);
    assert_eq!(test_support::send_signal_raw(1, SIGTERM), Ok(()));
    assert_eq!(test_support::state(0), Some(TaskState::Runnable));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax, SIGTERM);
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    assert!(!has_pending(0));
    assert_eq!(test_support::sig_pending(0), 0);
    reset();
}

#[test]
fn sigtimedwait_completion_returns_eagain_on_expiry_and_eintr_on_other_signal() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    test_support::install(0, 1, TaskState::Blocked);
    test_support::set_current(0);
    let term = signal_bit(SIGTERM);
    assert!(set_pending(
        0,
        Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: Some(0),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, Errno::EAGAIN.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));

    test_support::install(0, 1, TaskState::Blocked);
    let usr1 = signal_bit(SIGUSR1);
    test_support::set_sig_pending(0, usr1);
    assert!(set_pending(
        0,
        Pending::SignalWait {
            mask: term,
            info_ptr: 0,
            deadline_ns: None,
        }
    ));
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    // The interrupting signal remains pending for normal delivery.
    assert_eq!(test_support::sig_pending(0), usr1);
    reset();
}

#[test]
fn sigaltstack_store_query_and_console_default() {
    let _table = TABLE_TEST_LOCK.lock();
    let _pending = PENDING_TEST_LOCK.lock();
    reset();
    assert_eq!(
        dispatch(nr::SIGALTSTACK, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);

    let initial = current_altstack().unwrap();
    assert_eq!(initial.flags, crate::process::ALTSTACK_SS_DISABLE);
    assert_eq!((initial.sp, initial.size), (0, 0));

    let stack = crate::process::AltStack {
        sp: 0x0040_2000,
        size: 16 * 1024,
        flags: 0,
    };
    assert_eq!(set_current_altstack(stack), Ok(()));
    assert_eq!(current_altstack(), Ok(stack));
    reset();
}
