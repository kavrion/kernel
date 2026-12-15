//! Inotify syscalls.
//!
//! The descriptor object and its watchers live in [`crate::fd::inotify`]; this
//! module validates the ABI flags, copies the pathname and resolves it with
//! the shared `*at` rules (`AT_FDCWD`, a real directory descriptor and the
//! process chroot) before registering the watch.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::inotify::{ALL_EVENTS, DONT_FOLLOW};
use kernel_fs::path::MAX_PATH_LEN;

use super::fs::{resolve_user_path, resolve_user_path_nofollow};
use super::user::user_cstr;

/// `IN_NONBLOCK` shares the `O_NONBLOCK` value.
const IN_NONBLOCK: u64 = OpenFlags::NONBLOCK.bits() as u64;
/// `IN_CLOEXEC` shares the `O_CLOEXEC` value.
const IN_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

fn inotify_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// `inotify_init()`: equivalent to `inotify_init1(0)`.
pub(super) fn sys_inotify_init() -> i64 {
    sys_inotify_init1(0)
}

/// `inotify_init1(flags)`.
///
/// Only `IN_NONBLOCK` and `IN_CLOEXEC` are accepted. A full descriptor table
/// is `EMFILE`.
pub(super) fn sys_inotify_init1(flags: u64) -> i64 {
    if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
        return Errno::EINVAL.as_i64();
    }
    match crate::fd::fd_inotify_init(
        inotify_slot(),
        flags & IN_NONBLOCK != 0,
        flags & IN_CLOEXEC != 0,
    ) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `inotify_add_watch(fd, pathname, mask)`.
///
/// The mask must select at least one event. Watch-merging flags are handled by
/// the descriptor layer; `IN_ONLYDIR`, `IN_DONT_FOLLOW`, `IN_MASK_ADD`,
/// `IN_MASK_CREATE`, `IN_EXCL_UNLINK` and `IN_ONESHOT` are accepted.
pub(super) fn sys_inotify_add_watch(fd: u64, ptr: u64, mask: u64) -> i64 {
    let Ok(mask) = u32::try_from(mask) else {
        return Errno::EINVAL.as_i64();
    };
    if mask & ALL_EVENTS == 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match if mask & DONT_FOLLOW != 0 {
        resolve_user_path_nofollow(&path)
    } else {
        resolve_user_path(&path)
    } {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::fd::fd_inotify_add_watch(inotify_slot(), fd, &absolute, mask) {
        Ok(wd) => i64::from(wd),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `inotify_rm_watch(fd, wd)`.
///
/// Removing a watch queues its `IN_IGNORED` event; an unknown `wd` is `EINVAL`
/// and a descriptor of another type is also `EINVAL`.
pub(super) fn sys_inotify_rm_watch(fd: u64, wd: u64) -> i64 {
    let Ok(wd) = i32::try_from(wd) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::fd::fd_inotify_rm_watch(inotify_slot(), fd, wd) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}
