//! Clock and sleep syscalls.

use kernel_abi::Errno;
use kernel_abi::structs::{Timespec, Timeval};
use kernel_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
};
use kernel_core::arch::x86_64::timer;

use super::user::{read_user, write_user};
use super::{CLOCK_RESOLUTION_NS, REALTIME_EPOCH, TIMER_ABSTIME, TIMER_TICKS_PER_SEC};

/// Fixed epoch offset for a supported clock id; `None` means unsupported.
fn clock_offset(clockid: i32) -> Option<i64> {
    match clockid {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(REALTIME_EPOCH),
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME
        | CLOCK_PROCESS_CPUTIME_ID
        | CLOCK_THREAD_CPUTIME_ID => Some(0),
        _ => None,
    }
}

/// Compute a nominal `timespec` from the LAPIC tick counter.
///
/// The conversion is intentionally not calibrated. Realtime clocks add a fixed
/// 2026-01-01 epoch so userspace sees plausible civil time; monotonic clocks
/// start at zero.
pub(super) fn nominal_timespec(clockid: i32) -> Result<Timespec, Errno> {
    let Some(offset) = clock_offset(clockid) else {
        return Err(Errno::EINVAL);
    };
    let ticks = timer::ticks();
    let seconds = i64::try_from(ticks / TIMER_TICKS_PER_SEC).map_err(|_| Errno::EOVERFLOW)?;
    let tv_sec = seconds.checked_add(offset).ok_or(Errno::EOVERFLOW)?;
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
    if clock_offset(clockid as i32).is_none() {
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
    if clock_offset(clockid as i32).is_none() || flags & !TIMER_ABSTIME != 0 {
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
