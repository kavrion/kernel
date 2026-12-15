//! Clock, sleep and interval-timer syscalls.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::structs::{Itimerspec, Timespec, Timeval};
use kernel_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
};
use kernel_core::arch::x86_64::timer;
use kernel_core::sync::SpinLock;
use kernel_core::time::{realtime_epoch, realtime_seconds};

use super::user::{read_user, user_slice_mut, write_user};
use super::{CLOCK_RESOLUTION_NS, TIMER_ABSTIME, TIMER_TICKS_PER_SEC};

/// Linux `ITIMER_REAL`: wall-clock timer delivered as `SIGALRM`.
const ITIMER_REAL: u64 = 0;
/// Number of per-PID `ITIMER_REAL` slots kept by the lightweight timer table.
pub(crate) const ALARM_SLOTS: usize = 16;

/// One armed `ITIMER_REAL` timer.
#[derive(Clone, Copy)]
struct RealTimer {
    pid: u64,
    deadline: u64,
    interval: u64,
}

const EMPTY_REAL_TIMER: RealTimer = RealTimer {
    pid: 0,
    deadline: 0,
    interval: 0,
};

static REAL_TIMERS: SpinLock<[RealTimer; ALARM_SLOTS]> =
    SpinLock::new([EMPTY_REAL_TIMER; ALARM_SLOTS]);

/// Remaining ticks and interval of `pid`'s real timer at `now`.
fn real_timer_state(pid: u64, now: u64) -> Option<(u64, u64)> {
    let timers = REAL_TIMERS.lock();
    let entry = timers.iter().find(|entry| entry.pid == pid)?;
    Some((entry.deadline.saturating_sub(now), entry.interval))
}

/// Arm (`value_ticks > 0`) or disarm (`value_ticks == 0`) `pid`'s real timer.
fn set_real_timer(pid: u64, now: u64, value_ticks: u64, interval_ticks: u64) {
    if pid == 0 {
        return;
    }
    let mut timers = REAL_TIMERS.lock();
    if value_ticks == 0 {
        for entry in timers.iter_mut() {
            if entry.pid == pid {
                *entry = EMPTY_REAL_TIMER;
            }
        }
        return;
    }
    let index = timers
        .iter()
        .position(|entry| entry.pid == pid)
        .or_else(|| timers.iter().position(|entry| entry.pid == 0))
        .unwrap_or(0);
    timers[index] = RealTimer {
        pid,
        deadline: now.saturating_add(value_ticks),
        interval: interval_ticks,
    };
}

/// Collect timers expired at `now` into `out` and rearm periodic ones.
///
/// Returns the number of PIDs written. One-shot timers are removed; periodic
/// timers advance by a whole number of intervals past `now`.
fn take_expired_timers_at(now: u64, out: &mut [u64]) -> usize {
    let mut timers = REAL_TIMERS.lock();
    let mut count = 0;
    for entry in timers.iter_mut() {
        if entry.pid == 0 || entry.deadline > now {
            continue;
        }
        if count < out.len() {
            out[count] = entry.pid;
            count += 1;
        }
        if entry.interval == 0 {
            *entry = EMPTY_REAL_TIMER;
        } else {
            let behind = now
                .saturating_sub(entry.deadline)
                .checked_div(entry.interval)
                .unwrap_or(0);
            let steps = behind.saturating_add(1);
            let advance = entry.interval.saturating_mul(steps);
            entry.deadline = entry.deadline.saturating_add(advance);
            if entry.deadline <= now {
                entry.deadline = now.saturating_add(entry.interval);
            }
        }
    }
    count
}

/// PIDs whose `ITIMER_REAL` expired at the current LAPIC tick.
///
/// The timer hook calls this without holding `PROCESSES` and marks `SIGALRM`
/// in the table itself, avoiding allocations in interrupt context.
pub(crate) fn take_expired_timers(out: &mut [u64]) -> usize {
    take_expired_timers_at(timer::ticks(), out)
}

/// Earliest deadline among armed real timers, if any.
pub(crate) fn next_alarm_deadline() -> Option<u64> {
    let timers = REAL_TIMERS.lock();
    let mut earliest: Option<u64> = None;
    for entry in timers.iter().filter(|entry| entry.pid != 0) {
        earliest = Some(earliest.map_or(entry.deadline, |current| current.min(entry.deadline)));
    }
    earliest
}

/// Convert a nominal `timespec` to LAPIC ticks, rounding sub-tick values up.
fn timespec_to_ticks(timespec: Timespec) -> Result<u64, Errno> {
    const NANOS_PER_SEC: i64 = 1_000_000_000;
    if timespec.tv_sec < 0 || timespec.tv_nsec < 0 || timespec.tv_nsec >= NANOS_PER_SEC {
        return Err(Errno::EINVAL);
    }
    let seconds = u64::try_from(timespec.tv_sec).map_err(|_| Errno::EINVAL)?;
    let base = seconds
        .checked_mul(TIMER_TICKS_PER_SEC)
        .ok_or(Errno::EINVAL)?;
    let nanos = timespec.tv_nsec as u128;
    let ticks_per_sec = TIMER_TICKS_PER_SEC as u128;
    let extra = (nanos * ticks_per_sec).div_ceil(NANOS_PER_SEC as u128);
    let extra = u64::try_from(extra).map_err(|_| Errno::EINVAL)?;
    base.checked_add(extra).ok_or(Errno::EINVAL)
}

/// Convert LAPIC ticks back to the nominal `timespec` grid.
fn ticks_to_timespec(ticks: u64) -> Timespec {
    let seconds = ticks / TIMER_TICKS_PER_SEC;
    let remainder = ticks % TIMER_TICKS_PER_SEC;
    let nanos_per_tick = 1_000_000_000 / TIMER_TICKS_PER_SEC;
    Timespec {
        tv_sec: i64::try_from(seconds).unwrap_or(i64::MAX),
        tv_nsec: (remainder.saturating_mul(nanos_per_tick)) as i64,
    }
}

/// Current PID used as the timer-table key.
fn timer_pid() -> u64 {
    crate::process::current_pid()
}

/// `getitimer(which, curr)`: report the remaining `ITIMER_REAL` time.
///
/// Only `ITIMER_REAL` is modelled; other selectors return `EINVAL`.
pub(super) fn sys_getitimer(which: u64, ptr: u64) -> i64 {
    if which != ITIMER_REAL {
        return Errno::EINVAL.as_i64();
    }
    let now = timer::ticks();
    let (remaining, interval) = real_timer_state(timer_pid(), now).unwrap_or((0, 0));
    write_user(
        ptr,
        Itimerspec {
            it_interval: ticks_to_timespec(interval),
            it_value: ticks_to_timespec(remaining),
        },
    )
}

/// `setitimer(which, new, old)`: arm, rearm or disarm `ITIMER_REAL`.
///
/// The `new` pointer is mandatory and `old`, when non-null, receives the
/// previous remaining value and interval. Zero `it_value` disarms the timer.
pub(super) fn sys_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    if which != ITIMER_REAL {
        return Errno::EINVAL.as_i64();
    }
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let request = match read_user::<Itimerspec>(new_ptr) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let value_ticks = match timespec_to_ticks(request.it_value) {
        Ok(ticks) => ticks,
        Err(errno) => return errno.as_i64(),
    };
    let interval_ticks = match timespec_to_ticks(request.it_interval) {
        Ok(ticks) => ticks,
        Err(errno) => return errno.as_i64(),
    };
    if old_ptr != 0 && user_slice_mut(old_ptr, size_of::<Itimerspec>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let pid = timer_pid();
    let now = timer::ticks();
    let (old_remaining, old_interval) = real_timer_state(pid, now).unwrap_or((0, 0));
    set_real_timer(pid, now, value_ticks, interval_ticks);
    if old_ptr != 0 {
        write_user(
            old_ptr,
            Itimerspec {
                it_interval: ticks_to_timespec(old_interval),
                it_value: ticks_to_timespec(old_remaining),
            },
        )
    } else {
        0
    }
}

/// `alarm(seconds)`: set the one-shot `ITIMER_REAL` and return previous seconds.
///
/// The previous remaining time is rounded up to whole seconds, matching Linux.
/// `seconds == 0` disarms the timer.
pub(super) fn sys_alarm(seconds: u64) -> i64 {
    let seconds = u64::from(seconds as u32);
    let pid = timer_pid();
    let now = timer::ticks();
    let previous = real_timer_state(pid, now)
        .map(|(remaining, _)| remaining.div_ceil(TIMER_TICKS_PER_SEC))
        .unwrap_or(0);
    set_real_timer(pid, now, seconds.saturating_mul(TIMER_TICKS_PER_SEC), 0);
    i64::try_from(previous).unwrap_or(i64::MAX)
}

/// Clock families with different epoch handling; `None` means unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClockKind {
    /// Wall clock: boot RTC epoch plus monotonic uptime.
    Realtime,
    /// Uptime since boot, unaffected by the wall-clock epoch.
    Monotonic,
}

fn clock_kind(clockid: i32) -> Option<ClockKind> {
    match clockid {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(ClockKind::Realtime),
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME
        | CLOCK_PROCESS_CPUTIME_ID
        | CLOCK_THREAD_CPUTIME_ID => Some(ClockKind::Monotonic),
        _ => None,
    }
}

/// Compute a nominal `timespec` from the LAPIC tick counter.
///
/// The tick frequency is not calibrated. Realtime clocks add the epoch read
/// from the RTC at boot (or the documented fixed fallback) with saturating
/// arithmetic; monotonic clocks keep starting at zero.
pub(super) fn nominal_timespec(clockid: i32) -> Result<Timespec, Errno> {
    let Some(kind) = clock_kind(clockid) else {
        return Err(Errno::EINVAL);
    };
    let ticks = timer::ticks();
    let seconds = ticks / TIMER_TICKS_PER_SEC;
    let tv_sec = match kind {
        ClockKind::Realtime => realtime_seconds(realtime_epoch(), seconds),
        ClockKind::Monotonic => seconds.min(i64::MAX as u64) as i64,
    };
    let nanos_per_tick = 1_000_000_000 / TIMER_TICKS_PER_SEC;
    let tv_nsec = (ticks % TIMER_TICKS_PER_SEC) * nanos_per_tick;
    Ok(Timespec {
        tv_sec,
        tv_nsec: tv_nsec as i64,
    })
}

/// `clock_gettime(clockid, buf)`.
pub(super) fn sys_clock_gettime(clockid: u64, ptr: u64) -> i64 {
    let timespec = match nominal_timespec(clockid as i32) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    write_user(ptr, timespec)
}

/// `clock_getres(clockid, buf)`: one nominal millisecond for every supported
/// clock.
pub(super) fn sys_clock_getres(clockid: u64, ptr: u64) -> i64 {
    if clock_kind(clockid as i32).is_none() {
        return Errno::EINVAL.as_i64();
    }
    write_user(
        ptr,
        Timespec {
            tv_sec: 0,
            tv_nsec: CLOCK_RESOLUTION_NS,
        },
    )
}

/// `gettimeofday(tv, tz)`: the timezone argument is ignored.
pub(super) fn sys_gettimeofday(ptr: u64) -> i64 {
    let timespec = match nominal_timespec(CLOCK_REALTIME) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    let timeval = Timeval {
        tv_sec: timespec.tv_sec,
        tv_usec: timespec.tv_nsec / 1_000,
    };
    write_user(ptr, timeval)
}

/// `time(tloc)`: returns the nominal realtime seconds.
pub(super) fn sys_time(ptr: u64) -> i64 {
    let timespec = match nominal_timespec(CLOCK_REALTIME) {
        Ok(timespec) => timespec,
        Err(errno) => return errno.as_i64(),
    };
    if ptr != 0 {
        let result = write_user(ptr, timespec.tv_sec);
        if result != 0 {
            return result;
        }
    }
    timespec.tv_sec
}

/// `nanosleep(request, remain)`: validates the request but does not sleep yet.
pub(super) fn sys_nanosleep(ptr: u64) -> i64 {
    match read_user_timespec(ptr) {
        Ok(timespec) if valid_timespec(timespec) => 0,
        Ok(_) => Errno::EINVAL.as_i64(),
        Err(errno) => errno.as_i64(),
    }
}

/// `clock_nanosleep(clockid, flags, request, remain)`: validates the arguments
/// but does not sleep yet.
pub(super) fn sys_clock_nanosleep(clockid: u64, flags: u64, ptr: u64) -> i64 {
    if clock_kind(clockid as i32).is_none() || flags & !TIMER_ABSTIME != 0 {
        return Errno::EINVAL.as_i64();
    }
    match read_user_timespec(ptr) {
        Ok(timespec) if valid_timespec(timespec) => 0,
        Ok(_) => Errno::EINVAL.as_i64(),
        Err(errno) => errno.as_i64(),
    }
}

const fn valid_timespec(timespec: Timespec) -> bool {
    timespec.tv_sec >= 0
        && timespec.tv_nsec >= 0
        && timespec.tv_nsec < kernel_abi::time::NSEC_PER_SEC
}

fn read_user_timespec(ptr: u64) -> Result<Timespec, Errno> {
    read_user::<Timespec>(ptr)
}

/// Descriptor table slot of the running process (slot 0 before `process::init`).
fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// `timerfd_create(clockid, flags)`: install a timerfd descriptor.
///
/// `clockid` must be `CLOCK_REALTIME`, `CLOCK_MONOTONIC` or `CLOCK_BOOTTIME`.
/// `flags` may contain `TFD_CLOEXEC` and `TFD_NONBLOCK`; anything else is
/// `EINVAL`.
pub(super) fn sys_timerfd_create(clockid: u64, flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = (crate::fd::TFD_CLOEXEC | crate::fd::TFD_NONBLOCK) as u32;
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    let clockid = clockid as u32 as i32;
    match crate::fd::fd_timerfd_create(active_slot(), clockid, u64::from(flags)) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `timerfd_settime(fd, flags, new, old)`: arm, rearm or disarm a timerfd.
///
/// `new` is a 32-byte `struct itimerspec`; a non-null `old` receives the
/// previous remaining value and interval. `TFD_TIMER_ABSTIME` treats
/// `it_value` as an absolute clock value and `TFD_TIMER_CANCEL_ON_SET` is only
/// valid on `CLOCK_REALTIME` timers.
pub(super) fn sys_timerfd_settime(fd: u64, flags: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = (crate::fd::TFD_TIMER_ABSTIME | crate::fd::TFD_TIMER_CANCEL_ON_SET) as u32;
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let new = match read_user::<Itimerspec>(new_ptr) {
        Ok(new) => new,
        Err(errno) => return errno.as_i64(),
    };
    if !valid_timespec(new.it_value) || !valid_timespec(new.it_interval) {
        return Errno::EINVAL.as_i64();
    }
    let fd = decode_fd(fd);
    let Ok(fd) = fd else {
        return Errno::EBADF.as_i64();
    };
    let timerfd = match crate::fd::fd_timerfd_state(active_slot(), fd) {
        Ok(timerfd) => timerfd,
        Err(error) => return error.as_errno().as_i64(),
    };
    if flags & crate::fd::TFD_TIMER_CANCEL_ON_SET as u32 != 0 && timerfd.clockid() != CLOCK_REALTIME
    {
        return Errno::EINVAL.as_i64();
    }
    if old_ptr != 0 && user_slice_mut(old_ptr, core::mem::size_of::<Itimerspec>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let (old_value, old_interval) =
        match timerfd.settime(u64::from(flags), new.it_value, new.it_interval) {
            Ok(old) => old,
            Err(error) => return error.as_errno().as_i64(),
        };
    if old_ptr != 0 {
        return write_user(
            old_ptr,
            Itimerspec {
                it_interval: old_interval,
                it_value: old_value,
            },
        );
    }
    0
}

/// `timerfd_gettime(fd, curr)`: report the remaining value and interval.
pub(super) fn sys_timerfd_gettime(fd: u64, curr_ptr: u64) -> i64 {
    let fd = match decode_fd(fd) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let timerfd = match crate::fd::fd_timerfd_state(active_slot(), fd) {
        Ok(timerfd) => timerfd,
        Err(error) => return error.as_errno().as_i64(),
    };
    let (value, interval) = timerfd.gettime();
    write_user(
        curr_ptr,
        Itimerspec {
            it_interval: interval,
            it_value: value,
        },
    )
}

/// Decode a `timerfd_*` descriptor argument as a non-negative `int`.
fn decode_fd(value: u64) -> Result<u64, Errno> {
    let fd = value as u32 as i32;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    Ok(fd as u64)
}

#[cfg(test)]
mod tests {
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
    fn timespec_to_ticks_validates_and_rounds_up() {
        let one_second = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(timespec_to_ticks(one_second), Ok(TIMER_TICKS_PER_SEC));
        assert_eq!(
            timespec_to_ticks(Timespec {
                tv_sec: 0,
                tv_nsec: 1,
            }),
            Ok(1)
        );
        assert_eq!(
            timespec_to_ticks(Timespec {
                tv_sec: 0,
                tv_nsec: 999_999_999,
            }),
            Ok(TIMER_TICKS_PER_SEC)
        );
        assert_eq!(
            timespec_to_ticks(Timespec {
                tv_sec: -1,
                tv_nsec: 0,
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            timespec_to_ticks(Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            timespec_to_ticks(Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0,
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            ticks_to_timespec(TIMER_TICKS_PER_SEC + TIMER_TICKS_PER_SEC / 2),
            Timespec {
                tv_sec: 1,
                tv_nsec: 500_000_000,
            }
        );
    }

    #[test]
    fn real_timer_expires_once_or_rearms_periodically() {
        let _guard = TIMER_TEST_LOCK.lock();
        let pid = 4242;
        set_real_timer(pid, 10, 5, 0);
        assert_eq!(real_timer_state(pid, 12), Some((3, 0)));
        let mut fired = [0u64; ALARM_SLOTS];
        assert_eq!(take_expired_timers_at(14, &mut fired), 0);
        assert_eq!(take_expired_timers_at(15, &mut fired), 1);
        assert_eq!(fired[0], pid);
        assert_eq!(real_timer_state(pid, 15), None);

        set_real_timer(pid, 10, 5, 4);
        assert_eq!(take_expired_timers_at(15, &mut fired), 1);
        assert_eq!(fired[0], pid);
        assert_eq!(real_timer_state(pid, 15), Some((4, 4)));
        assert_eq!(take_expired_timers_at(18, &mut fired), 0);
        assert_eq!(take_expired_timers_at(19, &mut fired), 1);
        assert_eq!(fired[0], pid);
        // Disarming removes the entry.
        set_real_timer(pid, 19, 0, 0);
        assert_eq!(real_timer_state(pid, 19), None);
    }

    #[test]
    fn alarm_reports_previous_seconds_and_disarms() {
        let _guard = TIMER_TEST_LOCK.lock();
        let pid = timer_pid();
        set_real_timer(pid, timer::ticks(), 0, 0);
        assert_eq!(sys_alarm(5), 0);
        assert_eq!(sys_alarm(0), 5);
        assert_eq!(sys_alarm(0), 0);
        set_real_timer(pid, timer::ticks(), 0, 0);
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
}
