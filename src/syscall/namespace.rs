//! Mount namespace syscalls: `unshare(2)` and `setns(2)`.

use kernel_abi::Errno;

const CLONE_NEWNS: u32 = 0x0002_0000;

/// `unshare(flags)`: only `CLONE_NEWNS` is modelled.
///
/// Flags that request user, pid, net, uts, ipc or cgroup namespaces (or any
/// other unsupported bit) are rejected with `EINVAL` instead of being silently
/// ignored.
pub(super) fn sys_unshare(flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !CLONE_NEWNS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if flags == 0 {
        return 0;
    }
    match crate::vfs::unshare_current() {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `setns(fd, nstype)`: join a mount namespace through a namespace fd.
///
/// `nstype` must be 0 or `CLONE_NEWNS`; other namespace types return `EINVAL`.
/// A descriptor that is not a namespace descriptor returns `EINVAL` (closed
/// descriptors keep `EBADF`), never silently succeeding.
pub(super) fn sys_setns(fd: u64, nstype: u64) -> i64 {
    let fd = fd as u32 as i32;
    if fd < 0 {
        return Errno::EBADF.as_i64();
    }
    let nstype = nstype as u32;
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_setns(slot, fd as u64, nstype) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}
