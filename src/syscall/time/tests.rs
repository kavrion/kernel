//! Host tests for clock, interval-timer and conversion helpers.

use super::*;

static TIMER_TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn realtime_epoch_add_saturates() {
    assert_eq!(realtime_seconds(1_000, 5), 1_005);
    assert_eq!(realtime_seconds(0, 0), 0);
    assert_eq!(realtime_seconds(i64::MAX - 1, 1), i64::MAX);
    assert_eq!(realtime_seconds(i64::MAX, 1), i64::MAX);
    assert_eq!(realtime_seconds(i64::MAX, u64::MAX), i64::MAX);
    assert_eq!(realtime_seconds(1, u64::MAX), i64::MAX);
}

#[test]
fn timespec_and_nanoseconds_round_trip() {
    let one_second = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    assert_eq!(timespec_to_nanos(one_second), Ok(1_000_000_000));
    assert_eq!(
        timespec_to_nanos(Timespec {
            tv_sec: 0,
            tv_nsec: 1,
        }),
        Ok(1)
    );
    assert_eq!(
        timespec_to_nanos(Timespec {
            tv_sec: 0,
            tv_nsec: 999_999_999,
        }),
        Ok(999_999_999)
    );
    assert_eq!(
        timespec_to_nanos(Timespec {
            tv_sec: -1,
            tv_nsec: 0,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        timespec_to_nanos(Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        timespec_to_nanos(Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        nanos_to_timespec(1_500_000_000),
        Timespec {
            tv_sec: 1,
            tv_nsec: 500_000_000,
        }
    );
    assert_eq!(
        nanos_to_timespec(u64::MAX),
        Timespec {
            tv_sec: 18_446_744_073,
            tv_nsec: 709_551_615,
        }
    );
}

#[test]
fn clock_resolution_tracks_calibration_and_coarse_clocks() {
    assert_eq!(
        clock_resolution_ns(CLOCK_MONOTONIC, Some(1_000_000_000)),
        Some(1)
    );
    assert_eq!(
        clock_resolution_ns(CLOCK_MONOTONIC, Some(100_000_000)),
        Some(10)
    );
    assert_eq!(clock_resolution_ns(CLOCK_MONOTONIC, None), Some(10_000_000));
    assert_eq!(
        clock_resolution_ns(CLOCK_MONOTONIC_COARSE, None),
        Some(CLOCK_RESOLUTION_NS)
    );
    assert_eq!(clock_resolution_ns(99, Some(1_000_000_000)), None);
}

#[test]
fn tick_deadline_converts_remaining_nanoseconds_at_boundary() {
    assert_eq!(tick_deadline_for(0, 150_000_000, 10), 25);
    assert_eq!(tick_deadline_for(200_000_000, 150_000_000, 10), 10);
    assert_eq!(tick_deadline_for(0, 1, 0), 1);
}

#[test]
fn real_timer_expires_once_or_rearms_periodically() {
    let _guard = TIMER_TEST_LOCK.lock();
    let pid = 4242;
    set_real_timer(pid, 10_000, 5_000, 0);
    assert_eq!(real_timer_state(pid, 12_000), Some((3_000, 0)));
    let mut fired = [0u64; ALARM_SLOTS];
    assert_eq!(take_expired_timers_at(14_000, &mut fired), 0);
    assert_eq!(take_expired_timers_at(15_000, &mut fired), 1);
    assert_eq!(fired[0], pid);
    assert_eq!(real_timer_state(pid, 15_000), None);

    set_real_timer(pid, 10_000, 5_000, 4_000);
    assert_eq!(take_expired_timers_at(15_000, &mut fired), 1);
    assert_eq!(fired[0], pid);
    assert_eq!(real_timer_state(pid, 15_000), Some((4_000, 4_000)));
    assert_eq!(take_expired_timers_at(18_000, &mut fired), 0);
    assert_eq!(take_expired_timers_at(19_000, &mut fired), 1);
    assert_eq!(fired[0], pid);
    // Disarming removes the entry.
    set_real_timer(pid, 19_000, 0, 0);
    assert_eq!(real_timer_state(pid, 19_000), None);
}

#[test]
fn alarm_reports_previous_seconds_and_disarms() {
    let _guard = TIMER_TEST_LOCK.lock();
    let pid = timer_pid();
    set_real_timer(pid, monotonic_nanos(), 0, 0);
    assert_eq!(sys_alarm(5), 0);
    assert_eq!(sys_alarm(0), 5);
    assert_eq!(sys_alarm(0), 0);
    set_real_timer(pid, monotonic_nanos(), 0, 0);
}

#[test]
fn monotonic_seconds_is_non_negative() {
    assert!(monotonic_seconds() >= 0);
}

#[test]
fn itimer_syscalls_validate_selector_and_pointers() {
    use crate::syscall::dispatch;
    let _guard = TIMER_TEST_LOCK.lock();
    let default = dispatch(kernel_abi::syscall::nr::GETITIMER, 1, 0, 0, 0, 0, 0);
    assert_eq!(default, Errno::EINVAL.as_i64());
    assert_eq!(
        dispatch(kernel_abi::syscall::nr::SETITIMER, 1, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(kernel_abi::syscall::nr::GETITIMER, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(kernel_abi::syscall::nr::SETITIMER, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

fn scratch_page() -> u64 {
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
    static PAGE: AtomicU64 = AtomicU64::new(0);
    let current = PAGE.load(Ordering::Relaxed);
    if current != 0 {
        return current;
    }
    // SAFETY: test-only fixed anonymous mapping in the low user window.
    let ptr = unsafe {
        mmap(
            0x006B_0000 as *mut c_void,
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
}

fn write_bytes(page: u64, offset: usize, bytes: &[u8]) {
    // SAFETY: offset stays inside the mapped scratch page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (page + offset as u64) as *mut u8,
            bytes.len(),
        );
    }
}

#[test]
fn settimeofday_validates_arguments_and_updates_realtime_epoch() {
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::process::{CapabilitySets, Credentials};
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;
    use kernel_core::task::TaskState;

    let _guard = TIMER_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_credentials(0, Credentials::root());
    test_support::set_current(0);
    let page = scratch_page();
    let previous_epoch = realtime_epoch();

    assert_eq!(dispatch(nr::SETTIMEOFDAY, 0, 0, 0, 0, 0, 0), 0);
    write_bytes(page, 0, &2_000_000_000i64.to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(dispatch(nr::SETTIMEOFDAY, page, 0, 0, 0, 0, 0), 0);
    let now = nominal_timespec(CLOCK_REALTIME).expect("realtime");
    assert!((now.tv_sec - 2_000_000_000).abs() < 5);

    write_bytes(page, 8, &1_000_000i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, page, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 0, &(-1i64).to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, page, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    // Timezone pointer is validated and otherwise ignored.
    write_bytes(page, 16, &0i32.to_le_bytes());
    write_bytes(page, 20, &0i32.to_le_bytes());
    assert_eq!(dispatch(nr::SETTIMEOFDAY, 0, page + 16, 0, 0, 0, 0), 0);
    write_bytes(page, 20, &1i32.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, 0, page + 16, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 16, &2000i32.to_le_bytes());
    write_bytes(page, 20, &0i32.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, 0, page + 16, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, 0, u64::MAX, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    let mut nonroot = Credentials::root();
    nonroot.uid = 1000;
    nonroot.euid = 1000;
    nonroot.suid = 1000;
    nonroot.caps = CapabilitySets::empty();
    test_support::set_credentials(0, nonroot);
    write_bytes(page, 0, &2_000_000_000i64.to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETTIMEOFDAY, page, 0, 0, 0, 0, 0),
        Errno::EPERM.as_i64()
    );

    kernel_core::time::set_realtime_epoch(previous_epoch as u64);
    test_support::clear();
}
