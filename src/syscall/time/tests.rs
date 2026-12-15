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
