//! `close_range`: bulk descriptor closing and close-on-exec marking.

use kernel_abi::Errno;

/// `CLOSE_RANGE_UNSHARE`: private descriptor table before applying the range.
const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
/// `CLOSE_RANGE_CLOEXEC`: mark instead of closing.
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

/// `close_range(first, last, flags)`.
///
/// The kernel keeps one descriptor table per slot, so `UNSHARE` is a no-op and
/// accepted; `CLOEXEC` marks the range instead of closing it. An inverted
/// range or an unknown flag is `EINVAL`.
pub(super) fn sys_close_range(first: u64, last: u64, flags: u64) -> i64 {
    let (Ok(first), Ok(last), Ok(flags)) = (
        u32::try_from(first),
        u32::try_from(last),
        u32::try_from(flags),
    ) else {
        return Errno::EINVAL.as_i64();
    };
    if first > last {
        return Errno::EINVAL.as_i64();
    }
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let (first, last) = (u64::from(first), u64::from(last));
    if flags & CLOSE_RANGE_CLOEXEC != 0 {
        crate::fd::fd_set_cloexec_range(slot, first, last);
    } else {
        crate::fd::fd_close_range(slot, first, last);
    }
    0
}
