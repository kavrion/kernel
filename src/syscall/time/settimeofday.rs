//! `settimeofday(2)` over the calibrated wall-clock epoch.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_TIME;
use kernel_abi::structs::Timeval;
use kernel_core::arch::monotonic_nanos;
use kernel_core::time::set_realtime_epoch;

use super::super::user::read_user;
use super::NANOS_PER_SEC;

/// Linux `struct timezone` accepted by `settimeofday(2)` (ignored).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TimeZone {
    tz_minuteswest: i32,
    tz_dsttime: i32,
}

const _: () = assert!(size_of::<TimeZone>() == 8);

/// Microseconds in one second for `timeval` validation.
const USEC_PER_SEC: i64 = 1_000_000;

/// `settimeofday(tv, tz)`: set the wall-clock epoch from a `timeval`.
///
/// The timezone argument is validated (readable pointer, zero `tz_dsttime`,
/// minutes west within a day) and otherwise ignored, as on modern Linux.
/// Setting either clock or timezone requires `CAP_SYS_TIME`; a null pair is a
/// successful no-op. The epoch is stored at second granularity
/// (`epoch = tv_sec - monotonic_seconds`), so the fractional part of the
/// resulting clock follows the monotonic source. Times earlier than the
/// monotonic origin cannot be represented and return `EINVAL`.
pub(crate) fn sys_settimeofday(tv_ptr: u64, tz_ptr: u64) -> i64 {
    if tv_ptr == 0 && tz_ptr == 0 {
        return 0;
    }
    let new_time = if tv_ptr != 0 {
        let tv = match read_user::<Timeval>(tv_ptr) {
            Ok(tv) => tv,
            Err(errno) => return errno.as_i64(),
        };
        if tv.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&tv.tv_usec) {
            return Errno::EINVAL.as_i64();
        }
        Some(tv)
    } else {
        None
    };
    if tz_ptr != 0 {
        let tz = match read_user::<TimeZone>(tz_ptr) {
            Ok(tz) => tz,
            Err(errno) => return errno.as_i64(),
        };
        if tz.tz_dsttime != 0 || !(-24 * 60..=24 * 60).contains(&tz.tz_minuteswest) {
            return Errno::EINVAL.as_i64();
        }
    }
    if let Err(error) = crate::vfs::permissions::require_cap(CAP_SYS_TIME) {
        return error.as_errno().as_i64();
    }
    if let Some(tv) = new_time {
        let Ok(target_seconds) = u64::try_from(tv.tv_sec) else {
            return Errno::EINVAL.as_i64();
        };
        let monotonic_seconds = monotonic_nanos() / NANOS_PER_SEC;
        let Some(epoch) = target_seconds.checked_sub(monotonic_seconds) else {
            return Errno::EINVAL.as_i64();
        };
        set_realtime_epoch(epoch);
    }
    0
}
