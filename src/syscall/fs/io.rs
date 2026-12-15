//! Descriptor, directory-listing, positional I/O and OFD-lock syscalls.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::seek;
use kernel_core::KernelResult;

use super::super::io::{iovec_count, read_iovec, validate_iovecs};
use super::super::user::{read_user, user_slice, user_slice_mut, write_user};

pub(crate) fn sys_close(fd: u64) -> i64 {
    match crate::vfs::close(fd) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup(old)`: lowest free descriptor sharing the same open file.
pub(crate) fn sys_dup(old: u64) -> i64 {
    match crate::vfs::dup(old) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup2(old, new)`: redirect `new` to `old`, closing the destination.
pub(crate) fn sys_dup2(old: u64, new: u64) -> i64 {
    match crate::vfs::dup2(old, new) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup3(old, new, flags)`: flags may only contain `O_CLOEXEC`.
pub(crate) fn sys_dup3(old: u64, new: u64, flags: u64) -> i64 {
    if flags & !u64::from(OpenFlags::CLOEXEC.bits()) != 0 {
        return Errno::EINVAL.as_i64();
    }
    if old == new {
        return Errno::EINVAL.as_i64();
    }
    let cloexec = flags & u64::from(OpenFlags::CLOEXEC.bits()) != 0;
    match crate::vfs::dup3(old, new, cloexec) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

pub(crate) fn sys_getdents64(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, crate::vfs::getdents64)
}

/// `getdents(fd, buf, count)`: legacy `struct linux_dirent` records.
pub(crate) fn sys_getdents(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, crate::vfs::getdents)
}

pub(crate) fn sys_getdents_common(
    fd: u64,
    ptr: u64,
    len: u64,
    read: fn(u64, &mut [u8]) -> KernelResult<usize>,
) -> i64 {
    if !crate::vfs::is_open(fd) {
        return Errno::EBADF.as_i64();
    }
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return Errno::EINVAL.as_i64();
    }
    let Some(buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    match read(fd, buffer) {
        Ok(written) => written as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `F_OFD_*` open-file-description record-lock commands (Linux x86_64).
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

/// Linux x86_64 `struct flock` (32 bytes) used by the OFD lock commands.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FlockRecord {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

const _: () = assert!(size_of::<FlockRecord>() == 32);

/// `fcntl(fd, cmd, arg)` with OFD record-lock commands.
///
/// `systemd-sysusers` takes `/etc/.pwd.lock` with `F_OFD_SETLKW`; the kernel
/// has no cross-process record-lock table yet, so the OFD variants validate
/// the descriptor and `struct flock` and report no conflict (`F_UNLCK` for
/// `F_OFD_GETLK`), like the existing POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW`
/// handling in `syscall::io::sys_fcntl`. All other commands are delegated.
pub(crate) fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    if !matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW) {
        return super::super::io::sys_fcntl(fd, cmd, arg);
    }
    if !crate::vfs::is_open(fd) {
        return Errno::EBADF.as_i64();
    }
    let request = match read_user::<FlockRecord>(arg) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let getlk = cmd == F_OFD_GETLK;
    let valid_type =
        matches!(request.l_type, F_RDLCK | F_WRLCK) || (!getlk && request.l_type == F_UNLCK);
    if !valid_type {
        return Errno::EINVAL.as_i64();
    }
    let whence = i32::from(request.l_whence);
    if whence != seek::SET && whence != seek::CUR && whence != seek::END {
        return Errno::EINVAL.as_i64();
    }
    if getlk {
        let free = FlockRecord {
            l_type: F_UNLCK,
            l_whence: 0,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        if write_user(arg, free) == 0 {
            return 0;
        }
        return Errno::EFAULT.as_i64();
    }
    0
}

/// `pwrite64(fd, buf, count, offset)`: positional write to a regular file.
///
/// The descriptor cursor is not modified and the offset must fit in a signed
/// `off_t`. A zero `count` still validates the descriptor (closed `EBADF`,
/// stream `ESPIPE`) without touching the user buffer.
pub(crate) fn sys_pwrite64(fd: u64, ptr: u64, count: u64, offset: u64) -> i64 {
    let Ok(count) = usize::try_from(count) else {
        return Errno::EINVAL.as_i64();
    };
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    if count == 0 {
        return match crate::fd::pwrite(fd, &[], offset) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(bytes) = user_slice(ptr, count) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::fd::pwrite(fd, bytes, offset) {
        Ok(written) => written as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `preadv(fd, iov, iovcnt, offset)`: positional gather read.
///
/// Mirrors [`sys_pread64`] across the user iovec array without moving the
/// descriptor cursor. A short read ends the transfer and the offset advances
/// by the bytes already transferred.
pub(crate) fn sys_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    match crate::vfs::access(fd) {
        Some((true, _)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, true) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(buffer) = user_slice_mut(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(position) = offset.checked_add(total) else {
            return Errno::EOVERFLOW.as_i64();
        };
        let read = match crate::fd::pread(fd, buffer, position) {
            Ok(read) => read,
            Err(error) => return error.as_errno().as_i64(),
        };
        total = match total.checked_add(read as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if read < len {
            break;
        }
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `pwritev(fd, iov, iovcnt, offset)`: positional scatter write.
///
/// Mirrors [`sys_pwrite64`] across the user iovec array without moving the
/// descriptor cursor. On x86_64 the full 64-bit offset arrives in the fourth
/// argument (the kernel's pos_l); glibc passes zero as the fifth argument.
pub(crate) fn sys_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    match crate::vfs::access(fd) {
        Some((_, true)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, false) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(bytes) = user_slice(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(position) = offset.checked_add(total) else {
            return Errno::EOVERFLOW.as_i64();
        };
        let written = match crate::fd::pwrite(fd, bytes, position) {
            Ok(written) => written,
            Err(error) => return error.as_errno().as_i64(),
        };
        total = match total.checked_add(written as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if written < len {
            break;
        }
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `fsync(fd)` / `fdatasync(fd)`.
///
/// The kernel writes through to the underlying filesystem synchronously, so a
/// successful file flush is a no-op after validating the descriptor.
pub(crate) fn sys_fsync(fd: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    match crate::vfs::fd_inode(slot, fd) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}
