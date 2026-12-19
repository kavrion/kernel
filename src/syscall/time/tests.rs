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

#[test]
fn nanosleep_and_clock_nanosleep_validate_and_short_circuit() {
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;
    use kernel_core::task::TaskState;

    let _guard = TIMER_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);

    let page = scratch_page();
    write_bytes(page, 0, &0i64.to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(dispatch(nr::NANOSLEEP, page, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(
            nr::CLOCK_NANOSLEEP,
            CLOCK_MONOTONIC as u64,
            0,
            page,
            0,
            0,
            0
        ),
        0
    );
    // A past absolute deadline returns immediately with success.
    write_bytes(page, 0, &1i64.to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::CLOCK_NANOSLEEP,
            CLOCK_MONOTONIC as u64,
            1u64,
            page,
            0,
            0,
            0
        ),
        0
    );
    // Invalid timespecs and flags are EINVAL.
    write_bytes(page, 8, &1_000_000_000i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::NANOSLEEP, page, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 0, &(-1i64).to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::CLOCK_NANOSLEEP,
            CLOCK_MONOTONIC as u64,
            0,
            page,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::CLOCK_NANOSLEEP,
            CLOCK_MONOTONIC as u64,
            2,
            page,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    // A non-zero relative sleep validates the remain pointer before blocking.
    write_bytes(page, 0, &5i64.to_le_bytes());
    write_bytes(page, 8, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::NANOSLEEP, page, u64::MAX, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    test_support::clear();
}

#[test]
fn posix_timers_create_settime_gettime_overrun_and_delete() {
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::syscall::dispatch;
    use kernel_abi::signal::{SI_TIMER, SIGALRM, sigev};
    use kernel_abi::structs::SigEvent;
    use kernel_abi::syscall::nr;
    use kernel_core::task::TaskState;

    let _guard = TIMER_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    super::posix::reset_for_tests();
    test_support::clear();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    let page = scratch_page();

    // Default sigevent: SIGALRM, SIGEV_SIGNAL. The ID pointer is a 32-bit int.
    let id_ptr = page + 0x300;
    let old_ptr = page + 0x340;
    let new_ptr = page + 0x380;
    let curr_ptr = page + 0x3c0;
    write_bytes(id_ptr, 0, &0xaaaa_aaaa_aaaa_aaaau64.to_le_bytes());
    assert_eq!(
        dispatch(nr::TIMER_CREATE, CLOCK_MONOTONIC as u64, 0, id_ptr, 0, 0, 1),
        0
    );
    // SAFETY: id_ptr is inside the mapped scratch page and was written above.
    let timer_id = unsafe { (id_ptr as *const i32).read_unaligned() };
    assert!(timer_id >= 0);
    // Only four bytes were written.
    // SAFETY: bytes id_ptr+4..id_ptr+8 stay inside the scratch page.
    let untouched = unsafe { core::ptr::read_unaligned((id_ptr + 4) as *const u32) };
    assert_eq!(untouched, 0xaaaa_aaaa);

    // Arm a relative five-second timer and query it.
    write_bytes(new_ptr, 0, &0i64.to_le_bytes());
    write_bytes(new_ptr, 8, &0i64.to_le_bytes());
    write_bytes(new_ptr, 16, &5i64.to_le_bytes());
    write_bytes(new_ptr, 24, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::TIMER_SETTIME,
            timer_id as u64,
            0,
            new_ptr,
            old_ptr,
            0,
            0
        ),
        0
    );
    // Old state was disarmed.
    // SAFETY: old_ptr..old_ptr+32 stays in the scratch page.
    let old = unsafe { core::ptr::read_unaligned(old_ptr as *const Itimerspec) };
    assert_eq!(old.it_value, Timespec::ZERO);
    assert_eq!(old.it_interval, Timespec::ZERO);

    assert_eq!(
        dispatch(nr::TIMER_GETTIME, timer_id as u64, curr_ptr, 0, 0, 0, 0),
        0
    );
    // SAFETY: curr_ptr..curr_ptr+32 stays in the scratch page.
    let curr = unsafe { core::ptr::read_unaligned(curr_ptr as *const Itimerspec) };
    assert_eq!(curr.it_interval, Timespec::ZERO);
    let remaining = curr.it_value.tv_sec * 1_000_000_000 + curr.it_value.tv_nsec;
    assert!(remaining > 0 && remaining <= 5_000_000_000);
    assert_eq!(
        dispatch(nr::TIMER_GETOVERRUN, timer_id as u64, 0, 0, 0, 0, 0),
        0
    );

    // Absolute time in the past fires immediately and queues SI_TIMER data.
    write_bytes(new_ptr, 0, &0i64.to_le_bytes());
    write_bytes(new_ptr, 8, &0i64.to_le_bytes());
    write_bytes(new_ptr, 16, &1i64.to_le_bytes());
    write_bytes(new_ptr, 24, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::TIMER_SETTIME, timer_id as u64, 1u64, new_ptr, 0, 0, 0),
        0
    );
    // A one-second absolute deadline may still be in the future on the host
    // clock; advance the timer scanner explicitly.
    super::posix::expire_timers(monotonic_nanos().saturating_add(2_000_000_000));
    let queued = crate::fd::take_queued_siginfo(0, SIGALRM as u64)
        .expect("timer expiration queues SI_TIMER siginfo");
    assert_eq!(queued.code, SI_TIMER);
    assert_eq!(queued.pid, timer_id as u32);
    // Disarmed after the one-shot expiration.
    assert_eq!(
        dispatch(nr::TIMER_GETTIME, timer_id as u64, curr_ptr, 0, 0, 0, 0),
        0
    );
    // SAFETY: curr_ptr..curr_ptr+32 stays in the scratch page.
    let curr = unsafe { core::ptr::read_unaligned(curr_ptr as *const Itimerspec) };
    assert_eq!(curr.it_value, Timespec::ZERO);

    // Periodic SIGEV_NONE timer accumulates overrun when expirations are late.
    let event_ptr = page + 0x400;
    write_bytes(event_ptr, 0, &0x1234_5678_9abc_def0u64.to_le_bytes());
    write_bytes(event_ptr, 8, &0i32.to_le_bytes());
    write_bytes(event_ptr, 12, &sigev::NONE.to_le_bytes());
    write_bytes(event_ptr, 16, &0i32.to_le_bytes());
    write_bytes(event_ptr, 20, &[0u8; 44]);
    assert_eq!(
        dispatch(
            nr::TIMER_CREATE,
            CLOCK_MONOTONIC as u64,
            event_ptr,
            id_ptr,
            0,
            0,
            0
        ),
        0
    );
    // SAFETY: id_ptr stays inside the mapped scratch page.
    let periodic_id = unsafe { (id_ptr as *const i32).read_unaligned() };
    write_bytes(new_ptr, 0, &2i64.to_le_bytes());
    write_bytes(new_ptr, 8, &0i64.to_le_bytes());
    write_bytes(new_ptr, 16, &5i64.to_le_bytes());
    write_bytes(new_ptr, 24, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(nr::TIMER_SETTIME, periodic_id as u64, 0, new_ptr, 0, 0, 0),
        0
    );
    super::posix::expire_timers(monotonic_nanos().saturating_add(15_000_000_000));
    let overrun = dispatch(nr::TIMER_GETOVERRUN, periodic_id as u64, 0, 0, 0, 0, 0);
    assert!(overrun >= 4, "expected accumulated overruns, got {overrun}");

    // Invalid selectors and repeated delete.
    assert_eq!(
        dispatch(nr::TIMER_CREATE, 99, 0, id_ptr, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let bad_event = SigEvent {
        sigev_notify: sigev::THREAD,
        ..SigEvent::default()
    };
    let bad_event_ptr = page + 0x440;
    // SAFETY: the full SigEvent fits inside the scratch page.
    unsafe { (bad_event_ptr as *mut SigEvent).write_unaligned(bad_event) };
    assert_eq!(
        dispatch(
            nr::TIMER_CREATE,
            CLOCK_MONOTONIC as u64,
            bad_event_ptr,
            id_ptr,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMER_SETTIME, timer_id as u64, 8, new_ptr, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMER_DELETE, timer_id as u64, 0, 0, 0, 0, 0),
        0
    );
    assert_eq!(
        dispatch(nr::TIMER_DELETE, timer_id as u64, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMER_DELETE, periodic_id as u64, 0, 0, 0, 0, 0),
        0
    );
    super::posix::reset_for_tests();
    test_support::clear();
}

#[test]
fn timeval_conversions_and_itimer_microseconds_round_trip() {
    use crate::syscall::dispatch;
    use kernel_abi::structs::Timeval;
    use kernel_abi::syscall::nr;

    let _guard = TIMER_TEST_LOCK.lock();
    assert_eq!(
        timeval_to_nanos(Timeval {
            tv_sec: 1,
            tv_usec: 250_000,
        }),
        Ok(1_250_000_000)
    );
    assert_eq!(
        timeval_to_nanos(Timeval {
            tv_sec: 0,
            tv_usec: 1_000_000,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        timeval_to_nanos(Timeval {
            tv_sec: -1,
            tv_usec: 0,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        nanos_to_timeval(1_250_000_999),
        Timeval {
            tv_sec: 1,
            tv_usec: 250_000,
        }
    );

    // setitimer/getitimer exchange a real itimerval (microseconds), not
    // itimerspec nanoseconds.
    let page = scratch_page();
    let request = page + 0x80;
    let old = page + 0xc0;
    let current = page + 0x100;
    // it_interval = 0, it_value = 250 ms (tv_sec at 16, tv_usec at 24)
    let zero = [0u8; 16];
    write_bytes(request, 0, &zero);
    write_bytes(request, 16, &0i64.to_le_bytes());
    write_bytes(request, 24, &250_000i64.to_le_bytes());
    assert_eq!(dispatch(nr::SETITIMER, 0, request, old, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETITIMER, 0, current, 0, 0, 0, 0), 0);
    // SAFETY: current stays inside the mapped scratch page.
    let value = unsafe { (current as *const kernel_abi::structs::Itimerval).read_unaligned() };
    assert_eq!(value.it_interval.tv_sec, 0);
    assert!(value.it_value.tv_sec == 0 || value.it_value.tv_sec == 1);
    assert!(value.it_value.tv_usec > 0);
    // Disarm to leave no global timer for other tests.
    write_bytes(request, 16, &0i64.to_le_bytes());
    write_bytes(request, 24, &0i64.to_le_bytes());
    assert_eq!(dispatch(nr::SETITIMER, 0, request, 0, 0, 0, 0), 0);
}

#[test]
fn getrusage_reports_cpu_time_in_linux_timeval_layout() {
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;
    use kernel_core::task::TaskState;

    let _guard = TIMER_TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    test_support::install(0, 1, TaskState::Running);
    test_support::set_current(0);
    test_support::set_cpu_time_ns(0, 1_500_000_000, 2_250_000);
    let page = scratch_page();

    assert_eq!(dispatch(nr::GETRUSAGE, 0, page, 0, 0, 0, 0), 0);
    // SAFETY: `page` is the mapped scratch page with at least 144 bytes.
    let usage = unsafe { core::slice::from_raw_parts(page as *const u8, 144) };
    assert_eq!(i64::from_le_bytes(usage[0..8].try_into().unwrap()), 1);
    assert_eq!(
        i64::from_le_bytes(usage[8..16].try_into().unwrap()),
        500_000
    );
    assert_eq!(i64::from_le_bytes(usage[16..24].try_into().unwrap()), 0);
    assert_eq!(i64::from_le_bytes(usage[24..32].try_into().unwrap()), 2_250);
    assert!(usage[32..].iter().all(|byte| *byte == 0));

    // RUSAGE_THREAD shares the task's counters; children stay zero.
    assert_eq!(dispatch(nr::GETRUSAGE, 1, page, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETRUSAGE, (-1i64) as u64, page, 0, 0, 0, 0), 0);
    // SAFETY: same scratch page.
    let usage = unsafe { core::slice::from_raw_parts(page as *const u8, 32) };
    assert!(usage.iter().all(|byte| *byte == 0));
    assert_eq!(
        dispatch(nr::GETRUSAGE, 2, page, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRUSAGE, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    test_support::clear();
}
