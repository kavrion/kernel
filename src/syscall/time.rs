//! Clock and sleep syscalls.

use kernel_abi::Errno;
use kernel_abi::structs::{Itimerspec, Timespec, Timeval};
use kernel_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
};
use kernel_core::arch::x86_64::timer;
use kernel_core::time::{realtime_epoch, realtime_seconds};

use super::user::{read_user, user_slice_mut, write_user};
use super::{CLOCK_RESOLUTION_NS, TIMER_ABSTIME, TIMER_TICKS_PER_SEC};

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

    #[test]
    fn realtime_epoch_add_saturates() {
        assert_eq!(realtime_seconds(1_000, 5), 1_005);
        assert_eq!(realtime_seconds(0, 0), 0);
        assert_eq!(realtime_seconds(i64::MAX - 1, 1), i64::MAX);
        assert_eq!(realtime_seconds(i64::MAX, 1), i64::MAX);
        assert_eq!(realtime_seconds(i64::MAX, u64::MAX), i64::MAX);
        assert_eq!(realtime_seconds(1, u64::MAX), i64::MAX);
    }
}
