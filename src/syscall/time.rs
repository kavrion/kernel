//! Clock, sleep and interval-timer syscalls.
//!
//! Wall and monotonic clocks read [`kernel_core::arch::monotonic_nanos`], which
//! uses the calibrated TSC when available (and stays readable with `IF=0`) and
//! falls back to the nominal LAPIC tick rate when calibration failed.
//! `CLOCK_REALTIME` adds the boot epoch installed from the CMOS RTC, or the
//! documented fixed fallback epoch, with saturating arithmetic.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::structs::{Itimerspec, Itimerval, Timespec, Timeval};
use kernel_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    NSEC_PER_SEC,
};
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::{clock, timer};
use kernel_core::sync::SpinLock;
use kernel_core::time::{realtime_epoch, realtime_seconds};

use super::user::{read_user, user_slice_mut, write_user};
mod posix;
mod settimeofday;
mod sleep;
mod tick;

pub(crate) use tick::{calibrate_nanos_per_tick, calibrated_nanos_per_tick, tick_deadline_for};

pub(super) use posix::{
    sys_timer_create, sys_timer_delete, sys_timer_getoverrun, sys_timer_gettime, sys_timer_settime,
};
pub(super) use settimeofday::sys_settimeofday;
pub(super) use sleep::{complete_interrupted_sleep, sys_clock_nanosleep, sys_nanosleep};

use super::{CLOCK_RESOLUTION_NS, TIMER_TICKS_PER_SEC};

/// Linux `ITIMER_REAL`: wall-clock timer delivered as `SIGALRM`.
const ITIMER_REAL: u64 = 0;
/// Number of per-PID `ITIMER_REAL` slots kept by the lightweight timer table.
pub(crate) const ALARM_SLOTS: usize = 16;
/// Nanoseconds in one second as an unsigned conversion factor.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// One armed `ITIMER_REAL` timer.
#[derive(Clone, Copy)]
struct RealTimer {
    pid: u64,
    deadline_ns: u64,
    interval_ns: u64,
}

const EMPTY_REAL_TIMER: RealTimer = RealTimer {
    pid: 0,
    deadline_ns: 0,
    interval_ns: 0,
};

static REAL_TIMERS: SpinLock<[RealTimer; ALARM_SLOTS]> =
    SpinLock::new([EMPTY_REAL_TIMER; ALARM_SLOTS]);

/// Remaining nanoseconds and interval of `pid`'s real timer at `now_ns`.
fn real_timer_state(pid: u64, now_ns: u64) -> Option<(u64, u64)> {
    let timers = REAL_TIMERS.lock();
    let entry = timers.iter().find(|entry| entry.pid == pid)?;
    Some((entry.deadline_ns.saturating_sub(now_ns), entry.interval_ns))
}

/// Arm (`value_ns > 0`) or disarm (`value_ns == 0`) `pid`'s real timer.
fn set_real_timer(pid: u64, now_ns: u64, value_ns: u64, interval_ns: u64) {
    if pid == 0 {
        return;
    }
    let mut timers = REAL_TIMERS.lock();
    if value_ns == 0 {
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
        deadline_ns: now_ns.saturating_add(value_ns),
        interval_ns,
    };
}

/// Collect timers expired at `now_ns` into `out` and rearm periodic ones.
///
/// Returns the number of PIDs written. One-shot timers are removed; periodic
/// timers advance by a whole number of intervals past `now_ns`.
fn take_expired_timers_at(now_ns: u64, out: &mut [u64]) -> usize {
    let mut timers = REAL_TIMERS.lock();
    let mut count = 0;
    for entry in timers.iter_mut() {
        if entry.pid == 0 || entry.deadline_ns > now_ns {
            continue;
        }
        if count < out.len() {
            out[count] = entry.pid;
            count += 1;
        }
        if entry.interval_ns == 0 {
            *entry = EMPTY_REAL_TIMER;
        } else {
            let behind = now_ns
                .saturating_sub(entry.deadline_ns)
                .checked_div(entry.interval_ns)
                .unwrap_or(0);
            let steps = behind.saturating_add(1);
            let advance = entry.interval_ns.saturating_mul(steps);
            entry.deadline_ns = entry.deadline_ns.saturating_add(advance);
            if entry.deadline_ns <= now_ns {
                entry.deadline_ns = now_ns.saturating_add(entry.interval_ns);
            }
        }
    }
    count
}

/// PIDs whose `ITIMER_REAL` expired at the current monotonic time.
///
/// The timer hook calls this without holding `PROCESSES` and marks `SIGALRM`
/// in the table itself, avoiding allocations in interrupt context. The
/// calibrated monotonic clock keeps ticking while interrupts are masked.
pub(crate) fn take_expired_timers(out: &mut [u64]) -> usize {
    let now_ns = monotonic_nanos();
    let count = take_expired_timers_at(now_ns, out);
    posix::expire_timers(now_ns);
    count
}

/// Earliest deadline among armed real timers, if any.
///
/// Internally timers use monotonic nanoseconds. The scheduler idle path merges
/// this value with poll/timerfd deadlines expressed in LAPIC ticks, so the
/// boundary converts the remaining time to an absolute nominal tick deadline.
pub(crate) fn next_alarm_deadline() -> Option<u64> {
    let real_deadline = {
        let timers = REAL_TIMERS.lock();
        let mut earliest: Option<u64> = None;
        for entry in timers.iter().filter(|entry| entry.pid != 0) {
            earliest =
                Some(earliest.map_or(entry.deadline_ns, |current| current.min(entry.deadline_ns)));
        }
        earliest
    };
    let deadline_ns = match (real_deadline, posix::next_deadline_ns()) {
        (Some(real), Some(posix)) => Some(real.min(posix)),
        (real, posix) => real.or(posix),
    }?;
    Some(tick_deadline_for(
        monotonic_nanos(),
        deadline_ns,
        timer::ticks(),
    ))
}

/// Validate a `timespec` and convert it to nanoseconds.
pub(crate) fn timespec_to_nanos(timespec: Timespec) -> Result<u64, Errno> {
    if timespec.tv_sec < 0 || !(0..NSEC_PER_SEC).contains(&timespec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    let seconds = u64::try_from(timespec.tv_sec).map_err(|_| Errno::EINVAL)?;
    let nanos = u64::try_from(timespec.tv_nsec).map_err(|_| Errno::EINVAL)?;
    seconds
        .checked_mul(NANOS_PER_SEC)
        .and_then(|base| base.checked_add(nanos))
        .ok_or(Errno::EINVAL)
}

/// Convert monotonic nanoseconds to a `timespec`, saturating at `i64::MAX`.
fn nanos_to_timespec(nanos: u64) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(nanos / NANOS_PER_SEC).unwrap_or(i64::MAX),
        tv_nsec: (nanos % NANOS_PER_SEC) as i64,
    }
}

/// Validate a `timeval` and convert it to nanoseconds.
fn timeval_to_nanos(value: Timeval) -> Result<u64, Errno> {
    const USEC_PER_SEC: i64 = 1_000_000;
    if value.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&value.tv_usec) {
        return Err(Errno::EINVAL);
    }
    let seconds = u64::try_from(value.tv_sec).map_err(|_| Errno::EINVAL)?;
    let micros = u64::try_from(value.tv_usec).map_err(|_| Errno::EINVAL)?;
    seconds
        .checked_mul(NANOS_PER_SEC)
        .and_then(|base| {
            micros
                .checked_mul(1_000)
                .and_then(|us| base.checked_add(us))
        })
        .ok_or(Errno::EINVAL)
}

/// Convert nanoseconds to a `timeval` (microsecond resolution).
fn nanos_to_timeval(nanos: u64) -> Timeval {
    Timeval {
        tv_sec: i64::try_from(nanos / NANOS_PER_SEC).unwrap_or(i64::MAX),
        tv_usec: ((nanos % NANOS_PER_SEC) / 1_000) as i64,
    }
}

/// Current monotonic uptime truncated to whole seconds, saturating at `i64::MAX`.
pub(super) fn monotonic_seconds() -> i64 {
    i64::try_from(monotonic_nanos() / NANOS_PER_SEC).unwrap_or(i64::MAX)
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
    let now_ns = monotonic_nanos();
    let (remaining, interval) = real_timer_state(timer_pid(), now_ns).unwrap_or((0, 0));
    write_user(
        ptr,
        Itimerval {
            it_interval: nanos_to_timeval(interval),
            it_value: nanos_to_timeval(remaining),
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
    let request = match read_user::<Itimerval>(new_ptr) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let value_ns = match timeval_to_nanos(request.it_value) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    let interval_ns = match timeval_to_nanos(request.it_interval) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    if old_ptr != 0 && user_slice_mut(old_ptr, size_of::<Itimerval>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    if value_ns != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    let pid = timer_pid();
    let now_ns = monotonic_nanos();
    let (old_remaining, old_interval) = real_timer_state(pid, now_ns).unwrap_or((0, 0));
    set_real_timer(pid, now_ns, value_ns, interval_ns);
    if old_ptr != 0 {
        write_user(
            old_ptr,
            Itimerval {
                it_interval: nanos_to_timeval(old_interval),
                it_value: nanos_to_timeval(old_remaining),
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
    let now_ns = monotonic_nanos();
    let previous = real_timer_state(pid, now_ns)
        .map(|(remaining, _)| remaining.div_ceil(NANOS_PER_SEC))
        .unwrap_or(0);
    if seconds != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    set_real_timer(pid, now_ns, seconds.saturating_mul(NANOS_PER_SEC), 0);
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

/// Compute the current `timespec` for a supported clock from the monotonic clock.
///
/// The historical name is kept for existing callers. Realtime clocks add the
/// epoch read from the RTC at boot (or the documented fixed fallback) with
/// saturating arithmetic; monotonic clocks keep starting at zero. Nanosecond
/// precision comes from the calibrated monotonic source when available.
pub(super) fn nominal_timespec(clockid: i32) -> Result<Timespec, Errno> {
    let Some(kind) = clock_kind(clockid) else {
        return Err(Errno::EINVAL);
    };
    let nanos = monotonic_nanos();
    let seconds = nanos / NANOS_PER_SEC;
    let tv_nsec = (nanos % NANOS_PER_SEC) as i64;
    let tv_sec = match kind {
        ClockKind::Realtime => realtime_seconds(realtime_epoch(), seconds),
        ClockKind::Monotonic => i64::try_from(seconds).unwrap_or(i64::MAX),
    };
    Ok(Timespec { tv_sec, tv_nsec })
}

/// Duration of one counter period in nanoseconds for `hz` hertz.
fn period_ns_for_hz(hz: u64) -> i64 {
    if hz == 0 {
        return i64::MAX;
    }
    let period = u128::from(NANOS_PER_SEC).div_ceil(u128::from(hz));
    i64::try_from(period).unwrap_or(i64::MAX).max(1)
}

/// Resolution reported by `clock_getres` for a supported clock.
///
/// Fine clocks report the calibrated TSC period (typically 1 ns) or one
/// nominal LAPIC tick when calibration failed; coarse clocks keep the
/// historical 1 ms resolution.
fn clock_resolution_ns(clockid: i32, tsc_hz: Option<u64>) -> Option<i64> {
    clock_kind(clockid)?;
    if matches!(clockid, CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE) {
        return Some(CLOCK_RESOLUTION_NS);
    }
    Some(match tsc_hz {
        Some(hz) if hz > 0 => period_ns_for_hz(hz),
        _ => period_ns_for_hz(TIMER_TICKS_PER_SEC.max(1)),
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

/// `clock_getres(clockid, buf)`: resolution of the clock source.
pub(super) fn sys_clock_getres(clockid: u64, ptr: u64) -> i64 {
    let resolution = match clock_resolution_ns(clockid as i32, clock::frequency_hz()) {
        Some(resolution) => resolution,
        None => return Errno::EINVAL.as_i64(),
    };
    write_user(
        ptr,
        Timespec {
            tv_sec: 0,
            tv_nsec: resolution,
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

/// Convert nanoseconds to a Linux `timeval` (seconds and microseconds).
fn timeval_from_nanos(nanos: u64) -> (i64, i64) {
    let seconds = (nanos / 1_000_000_000) as i64;
    let micros = ((nanos % 1_000_000_000) / 1_000) as i64;
    (seconds, micros)
}

/// `getrusage(who, usage)`: Linux `struct rusage` (144 bytes on x86_64).
///
/// `RUSAGE_SELF` (0) and `RUSAGE_THREAD` (1) report the accumulated user and
/// system CPU time of the calling task; `RUSAGE_CHILDREN` (-1) stays zero
/// because child accounting is not accumulated after reaping. The remaining
/// counters are zero and the ABI layout is preserved.
pub(super) fn sys_getrusage(who: u64, usage: u64) -> i64 {
    let who = who as i32;
    if !(-1..=1).contains(&who) {
        return Errno::EINVAL.as_i64();
    }
    let Some(buffer) = user_slice_mut(usage, 144) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.fill(0);
    if who >= 0 {
        let (user_ns, system_ns) =
            crate::process::cpu_time_ns(crate::process::current_pid()).unwrap_or((0, 0));
        let (user_sec, user_usec) = timeval_from_nanos(user_ns);
        let (system_sec, system_usec) = timeval_from_nanos(system_ns);
        buffer[0..8].copy_from_slice(&user_sec.to_le_bytes());
        buffer[8..16].copy_from_slice(&user_usec.to_le_bytes());
        buffer[16..24].copy_from_slice(&system_sec.to_le_bytes());
        buffer[24..32].copy_from_slice(&system_usec.to_le_bytes());
    }
    0
}

/// `time(tloc)`: returns the current realtime seconds.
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

/// Descriptor table slot of the running process (slot 0 before `process::init`).
fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Validity of a Linux `timespec` stored in an `itimerspec`.
const fn valid_timespec(timespec: Timespec) -> bool {
    timespec.tv_sec >= 0
        && timespec.tv_nsec >= 0
        && timespec.tv_nsec < kernel_abi::time::NSEC_PER_SEC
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
mod tests;
