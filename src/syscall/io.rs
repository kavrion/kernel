//! Descriptor I/O syscalls.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::{Termios, WinSize};
use kernel_abi::types::seek;
use kernel_core::{KernelError, KernelResult};

use crate::pty::PtySide;

use super::user::{read_user, read_user_u64, user_slice, user_slice_mut, write_user};
use super::{
    F_ADD_SEALS, F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    IOVEC_SIZE, MAX_IOV_COUNT, SENDFILE_CHUNK, SENDFILE_MAX, TCGETS, TCGETS2, TCSETS, TCSETS2,
    TCSETSF, TCSETSF2, TCSETSW, TCSETSW2, TIOCGPGRP, TIOCGPTN, TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY,
    TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ,
};

/// Linux `termios2`: the 44-byte ABI used by `TCGETS2`/`TCSETS*2`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios2 {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
    c_ispeed: u32,
    c_ospeed: u32,
}

fn termios_from_2(source: Termios2) -> Termios {
    let mut termios = Termios {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: [0u8; 32],
        c_ispeed: source.c_ispeed,
        c_ospeed: source.c_ospeed,
    };
    termios.c_cc[..19].copy_from_slice(&source.c_cc);
    termios
}

fn termios_to_2(source: Termios) -> Termios2 {
    let mut target = Termios2 {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: [0u8; 19],
        c_ispeed: source.c_ispeed,
        c_ospeed: source.c_ospeed,
    };
    target.c_cc.copy_from_slice(&source.c_cc[..19]);
    target
}

/// Wake PTY readers, writers and pollers after a readiness transition.
///
/// Readiness changes while the descriptor object locks are held, so wake-ups
/// run only from the syscall layer once the transfer completed.
fn wake_pty_fd(fd: u64) {
    if let Some(slot) = crate::process::current_index()
        && let Some((pair, _)) = crate::fd::fd_pty(slot, fd)
    {
        crate::process::wake_pty_waiters(&pair);
    }
}

/// `read(fd, buf, len)` through the per-process descriptor table.
///
/// Console, files and redirections all take the same path; the descriptor
/// object decides whether the fd is readable, writable or a file.
pub(super) fn sys_read(fd: u64, ptr: u64, len: u64) -> i64 {
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return match crate::vfs::read(fd, &mut []) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::vfs::read(fd, buffer) {
        Ok(read) => {
            if let Some(slot) = crate::process::current_index()
                && let Some((pair, _)) = crate::fd::fd_pty(slot, fd)
            {
                crate::process::wake_pty_waiters(&pair);
            }
            read as i64
        }
        // A pipe with no buffered data and a live writer blocks (or is
        // EAGAIN when O_NONBLOCK was requested on the open end). The user
        // pointer is stored in Pending and retried with CR3 active after the
        // scheduler wakes the task; no user slice crosses the block.
        Err(KernelError::WouldBlock) => {
            if let Some(end) = crate::vfs::pipe_read_end(fd) {
                if end.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_pipe_read(end, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // An eventfd with a zero counter blocks a blocking descriptor and
            // returns EAGAIN when EFD_NONBLOCK/O_NONBLOCK is set. The user
            // pointer is retried with CR3 active after a write wakes the slot.
            if let Some(eventfd) = crate::vfs::eventfd(fd) {
                if eventfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_eventfd_read(eventfd, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // A signalfd read blocks until a masked signal is pending. The
            // read is retried with CR3 active after `kill`/`tgkill` wakes the
            // slot.
            if let Some(signalfd) = crate::fd::signalfd(fd) {
                if signalfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_signalfd_read(signalfd, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // An inotify read blocks until a watcher queues an event. The
            // user buffer is retried with CR3 active after the mutation hook
            // wakes the slot.
            let resource_slot = crate::process::current_resource_slot()
                .or_else(crate::process::current_index)
                .unwrap_or(0);
            if let Some(inotify) = crate::fd::fd_inotify_object(resource_slot, fd) {
                if inotify.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_inotify_read(inotify, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // A timerfd read blocks until the current expiration; the timer
            // hook wakes the slot at the stored tick deadline.
            if let Some(timerfd) = crate::fd::timerfd(fd) {
                if timerfd.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_timerfd_read(timerfd, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let Some(slot) = crate::process::current_index() else {
                return Errno::EAGAIN.as_i64();
            };
            // TCP/UDP sockets block, and AF_UNIX/netlink sockets honour the
            // stored O_NONBLOCK/SOCK_NONBLOCK bit. The user buffer is stored in
            // Pending::NetRead and retried with CR3 active; completion
            // overwrites rax.
            if let Ok(socket) =
                crate::fd::fd_socket(crate::process::current_resource_slot().unwrap_or(slot), fd)
            {
                if socket.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_net_read(socket, ptr, len, None) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let Some((pair, side)) = crate::fd::fd_pty(slot, fd) else {
                return Errno::EAGAIN.as_i64();
            };
            if crate::fd::fd_pty_nonblock(slot, fd).unwrap_or(true) {
                return Errno::EAGAIN.as_i64();
            }
            let Ok(len) = u64::try_from(len) else {
                return Errno::EINVAL.as_i64();
            };
            match crate::process::block_on_pty_read(pair, side, ptr, len) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pread64(fd, buf, count, offset)`: positional read from a regular file.
///
/// The descriptor cursor is not modified. The offset must fit in a signed
/// `off_t`; a negative value is `EINVAL`. A zero `count` still validates the
/// descriptor (closed `EBADF`, stream `ESPIPE`) but never touches the user
/// buffer, matching the kernel's zero-length read paths.
pub(super) fn sys_pread64(fd: u64, ptr: u64, count: u64, offset: u64) -> i64 {
    let Ok(count) = usize::try_from(count) else {
        return Errno::EINVAL.as_i64();
    };
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    if count == 0 {
        return match crate::fd::pread(fd, &mut [], offset) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(buffer) = user_slice_mut(ptr, count) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::fd::pread(fd, buffer, offset) {
        Ok(read) => read as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `write(fd, buf, len)` through the per-process descriptor table.
pub(super) fn sys_write(fd: u64, ptr: u64, len: u64) -> i64 {
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return match crate::vfs::write(fd, &[]) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(bytes) = user_slice(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::vfs::write(fd, bytes) {
        Ok(written) => {
            if let Some(slot) = crate::process::current_index()
                && let Some((pair, _)) = crate::fd::fd_pty(slot, fd)
            {
                crate::process::wake_pty_waiters(&pair);
            }
            written as i64
        }
        // A full pipe with live readers blocks (or is EAGAIN with
        // O_NONBLOCK); completion copies from the stored user pointer with
        // the writer address space active. `EPIPE` is returned by the fd
        // layer after queueing SIGPIPE.
        Err(KernelError::WouldBlock) => {
            if let Some(end) = crate::vfs::pipe_write_end(fd) {
                if end.nonblock() {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_pipe_write(end, ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let Some(slot) = crate::process::current_index() else {
                return Errno::EAGAIN.as_i64();
            };
            let Some((pair, side)) = crate::fd::fd_pty(slot, fd) else {
                return Errno::EAGAIN.as_i64();
            };
            if crate::fd::fd_pty_nonblock(slot, fd).unwrap_or(true) {
                return Errno::EAGAIN.as_i64();
            }
            let Ok(len) = u64::try_from(len) else {
                return Errno::EINVAL.as_i64();
            };
            match crate::process::block_on_pty_write(pair, side, ptr, len) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pipe(pipefd)` / `pipe2(pipefd, flags)`.
///
/// Flags may only contain `O_CLOEXEC` and `O_NONBLOCK`; anything else is
/// `EINVAL`. The eight-byte user buffer is validated before any descriptor is
/// installed, and both ends are written as little-endian `i32` (read end
/// first). Descriptor installation uses the two lowest free slots of the
/// current process. Returns 0.
pub(super) fn sys_pipe2(ptr: u64, flags: u64) -> i64 {
    let allowed = u64::from(OpenFlags::CLOEXEC.bits() | OpenFlags::NONBLOCK.bits());
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    if user_slice_mut(ptr, 8).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let nonblock = flags & u64::from(OpenFlags::NONBLOCK.bits()) != 0;
    let cloexec = flags & u64::from(OpenFlags::CLOEXEC.bits()) != 0;
    let (read_fd, write_fd) = match crate::vfs::pipe(nonblock, cloexec) {
        Ok(fds) => fds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let read_fd = match i32::try_from(read_fd) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = crate::vfs::close(read_fd);
            let _ = crate::vfs::close(write_fd);
            return Errno::EOVERFLOW.as_i64();
        }
    };
    let write_fd = match i32::try_from(write_fd) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = crate::vfs::close(read_fd as u64);
            let _ = crate::vfs::close(write_fd);
            return Errno::EOVERFLOW.as_i64();
        }
    };
    let Some(buffer) = user_slice_mut(ptr, 8) else {
        let _ = crate::vfs::close(read_fd as u64);
        let _ = crate::vfs::close(write_fd as u64);
        return Errno::EFAULT.as_i64();
    };
    buffer[0..4].copy_from_slice(&read_fd.to_le_bytes());
    buffer[4..8].copy_from_slice(&write_fd.to_le_bytes());
    0
}

/// `pipe(pipefd)`: `pipe2` without flags.
pub(super) fn sys_pipe(ptr: u64) -> i64 {
    sys_pipe2(ptr, 0)
}

/// `sendfile(out_fd, in_fd, offset, count)`: copy between two descriptors.
///
/// Both descriptors must be open in the current process; the object behind
/// them decides whether they read or write (console, file or redirection).
/// With a non-null `offset` the source is read at that
/// position, the descriptor cursor is restored afterwards and `*offset` is
/// updated; otherwise the descriptor cursor is used and advanced. `count` is
/// clamped to 1 MiB and transfers happen through a 4 KiB kernel buffer. A
/// short read or write ends the transfer; after a partial transfer the bytes
/// already copied are returned, otherwise the syscall returns `-errno`.
pub(super) fn sys_sendfile(out_fd: u64, in_fd: u64, offset_ptr: u64, count: u64) -> i64 {
    let mut offset = None;
    if offset_ptr != 0 {
        let Some(buffer) = user_slice(offset_ptr, size_of::<i64>()) else {
            return Errno::EFAULT.as_i64();
        };
        let mut raw = [0u8; 8];
        raw.copy_from_slice(buffer);
        let value = i64::from_le_bytes(raw);
        if value < 0 {
            return Errno::EINVAL.as_i64();
        }
        offset = Some(value);
    }

    if !crate::vfs::is_open(in_fd) || !crate::vfs::is_open(out_fd) {
        return Errno::EBADF.as_i64();
    }

    let count = count.min(SENDFILE_MAX);
    if count == 0 {
        return 0;
    }

    let saved = if offset.is_some() {
        match crate::vfs::lseek(in_fd, 0, seek::CUR) {
            Ok(position) => match i64::try_from(position) {
                Ok(position) => Some(position),
                Err(_) => return Errno::EOVERFLOW.as_i64(),
            },
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        None
    };

    let mut position = offset.unwrap_or_default();
    let mut total = 0u64;
    let mut error = None;
    let mut buffer = [0u8; SENDFILE_CHUNK];
    'transfer: while total < count {
        if offset.is_some() {
            match crate::vfs::lseek(in_fd, position, seek::SET) {
                Ok(_) => {}
                Err(failure) => {
                    error = Some(failure.as_errno());
                    break 'transfer;
                }
            }
        }
        let wanted = (count - total).min(SENDFILE_CHUNK as u64) as usize;
        let read = match crate::vfs::read(in_fd, &mut buffer[..wanted]) {
            Ok(read) => read,
            Err(failure) => {
                error = Some(failure.as_errno());
                break 'transfer;
            }
        };
        if read == 0 {
            break;
        }

        let mut written = 0;
        while written < read {
            let piece = &buffer[written..read];
            let progress = match crate::vfs::write(out_fd, piece) {
                Ok(0) => 0,
                Ok(progress) => progress,
                Err(failure) => {
                    total += written as u64;
                    position += written as i64;
                    error = Some(failure.as_errno());
                    break 'transfer;
                }
            };
            if progress == 0 {
                break;
            }
            written += progress;
        }
        total += written as u64;
        position += written as i64;
        if written < read {
            break;
        }
    }

    if let Some(saved) = saved {
        let _ = crate::vfs::lseek(in_fd, saved, seek::SET);
    }
    if offset.is_some() {
        match user_slice_mut(offset_ptr, size_of::<i64>()) {
            Some(buffer) => buffer.copy_from_slice(&position.to_le_bytes()),
            None if total == 0 => return Errno::EFAULT.as_i64(),
            None => {}
        }
    }
    if total > 0 {
        wake_pty_fd(in_fd);
        wake_pty_fd(out_fd);
    }
    match error {
        Some(errno) if total == 0 => errno.as_i64(),
        _ => total as i64,
    }
}

/// Build the `(base, len)` pair of one `struct iovec` in user memory.
///
/// Each field is read with [`read_user_u64`], so a null or out-of-window array
/// (or field) fails with `EFAULT`; the offset arithmetic is checked.
pub(super) fn read_iovec(array: u64, index: u64) -> Result<(u64, u64), Errno> {
    let offset = index
        .checked_mul(IOVEC_SIZE)
        .and_then(|offset| array.checked_add(offset))
        .ok_or(Errno::EFAULT)?;
    let base = read_user_u64(offset)?;
    let len = read_user_u64(offset.checked_add(8).ok_or(Errno::EFAULT)?)?;
    Ok((base, len))
}

/// Reject counts above `UIO_MAXIOV` and convert the rest to `usize`.
pub(super) fn iovec_count(count: u64) -> Result<usize, Errno> {
    if count > MAX_IOV_COUNT {
        return Err(Errno::EINVAL);
    }
    usize::try_from(count).map_err(|_| Errno::EINVAL)
}

/// Validate every non-empty iovec buffer before the first transfer.
///
/// Linux imports the whole vector first, so a bad later entry returns `EFAULT`
/// without a partial transfer.
pub(super) fn validate_iovecs(array: u64, count: usize, writable: bool) -> Result<(), Errno> {
    for index in 0..count {
        let (base, len) = read_iovec(array, index as u64)?;
        if len == 0 {
            continue;
        }
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        let valid = if writable {
            user_slice_mut(base, len).is_some()
        } else {
            user_slice(base, len).is_some()
        };
        if !valid {
            return Err(Errno::EFAULT);
        }
    }
    Ok(())
}

/// `writev(fd, iov, iovcnt)`: scatter console or VFS output.
///
/// The vector is validated before any byte is written; a short write ends the
/// transfer and the result covers only the bytes actually written. The
/// descriptor object decides whether the fd is the console or a file.
pub(super) fn sys_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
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
        let written = match crate::vfs::write(fd, bytes) {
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
    if total > 0 {
        wake_pty_fd(fd);
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `readv(fd, iov, iovcnt)`: gather console or VFS input.
///
/// A short read ends the transfer, so the result is 0 only when nothing was
/// read. Redirections are honoured because every descriptor goes through the
/// per-process table.
pub(super) fn sys_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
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
        let read = match crate::vfs::read(fd, buffer) {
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
    if total > 0 {
        wake_pty_fd(fd);
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `fcntl(fd, cmd, arg)`: descriptor flags plus `F_DUPFD`/`F_DUPFD_CLOEXEC`.
///
/// `F_GETFD`/`F_SETFD` model the close-on-exec bit. `F_GETFL`/`F_SETFL` read
/// and update the `O_NONBLOCK` bit of pipe ends; console and file descriptors
/// keep the previous no-op behaviour.
pub(super) fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let cloexec = cmd == F_DUPFD_CLOEXEC;
            match crate::vfs::dup_min(fd, arg, cloexec) {
                Ok(new_fd) => match i64::try_from(new_fd) {
                    Ok(new_fd) => new_fd,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_GETFD => match crate::vfs::get_cloexec(fd) {
            Ok(cloexec) => i64::from(cloexec),
            Err(error) => error.as_errno().as_i64(),
        },
        F_SETFD => match crate::vfs::set_cloexec(fd, arg & 1 != 0) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        F_GETFL => match crate::vfs::status_flags(fd) {
            Ok(flags) => i64::from(flags),
            Err(error) => error.as_errno().as_i64(),
        },
        F_SETFL => {
            let Ok(flags) = u32::try_from(arg) else {
                return Errno::EINVAL.as_i64();
            };
            match crate::vfs::set_status_flags(fd, flags) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_ADD_SEALS => {
            let Ok(mask) = u32::try_from(arg) else {
                return Errno::EINVAL.as_i64();
            };
            let slot = crate::process::current_resource_slot()
                .or_else(crate::process::current_index)
                .unwrap_or(0);
            match crate::fd::fd_add_seals(slot, fd, mask) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        F_GET_SEALS => {
            let slot = crate::process::current_resource_slot()
                .or_else(crate::process::current_index)
                .unwrap_or(0);
            match crate::fd::fd_get_seals(slot, fd) {
                Ok(seals) => i64::from(seals),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        _ => Errno::EINVAL.as_i64(),
    }
}

/// `ioctl(fd, request, arg)` for PTYs, the console and `/dev/tty`.
///
/// PTY descriptors keep their own terminal state and implement the pty master
/// requests (`TIOCGPTN`, `TIOCSPTLCK`) plus `TIOCSCTTY`. Console descriptors
/// and opened devtmpfs `console`/`tty` nodes keep sharing the serial terminal
/// state. A non-tty file returns `ENOTTY`; a closed descriptor returns `EBADF`.
pub(super) fn sys_ioctl(fd: u64, request: u64, arg: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    if let Some((pair, side)) = crate::fd::fd_pty(slot, fd) {
        let result = pty_ioctl(&pair, side, request, arg);
        if result >= 0 {
            // Termios, flush and winsize changes can alter queue readiness.
            crate::process::wake_pty_waiters(&pair);
        }
        return result;
    }
    // Dynamic character devices (for example /dev/dri/card0) receive the raw
    // request and argument and validate user pointers with the copy helpers
    // themselves. A non-character descriptor falls through to the terminal
    // path below.
    let Ok(request32) = u32::try_from(request) else {
        return Errno::ENOTTY.as_i64();
    };
    match crate::fd::fd_char_ioctl(slot, fd, request32, arg) {
        Ok(Some(result)) => return result,
        Ok(None) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    match crate::vfs::is_tty(fd) {
        Some(true) => {}
        Some(false) => return Errno::ENOTTY.as_i64(),
        None => return Errno::EBADF.as_i64(),
    }
    match request {
        TCGETS => write_user(arg, crate::console::console_termios()),
        TCGETS2 => write_user(arg, termios_to_2(crate::console::console_termios())),
        TCSETS2 | TCSETSW2 | TCSETSF2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            crate::console::set_console_termios(termios);
            0
        }
        TCSETS | TCSETSW | TCSETSF => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            crate::console::set_console_termios(termios);
            0
        }
        TIOCGWINSZ => write_user(arg, crate::console::console_winsize()),
        TIOCSWINSZ => {
            let winsize = match read_user::<WinSize>(arg) {
                Ok(winsize) => winsize,
                Err(errno) => return errno.as_i64(),
            };
            let previous = crate::console::console_winsize();
            let changed = previous.ws_row != winsize.ws_row
                || previous.ws_col != winsize.ws_col
                || previous.ws_xpixel != winsize.ws_xpixel
                || previous.ws_ypixel != winsize.ws_ypixel;
            crate::console::set_console_winsize(winsize);
            if changed {
                let pgrp = crate::console::console_pgrp();
                if pgrp > 0 {
                    let _ = crate::process::send_signal(-i64::from(pgrp), crate::signals::SIGWINCH);
                }
            }
            0
        }
        TIOCGPGRP => write_user(arg, crate::console::console_pgrp()),
        TIOCSPGRP => {
            let pgrp = match read_user::<i32>(arg) {
                Ok(pgrp) => pgrp,
                Err(errno) => return errno.as_i64(),
            };
            if pgrp <= 0 {
                return Errno::EINVAL.as_i64();
            }
            crate::console::set_console_pgrp(pgrp);
            0
        }
        // The serial console is the controlling terminal for the whole boot;
        // detaching it is a no-op that libc and ash accept.
        TIOCNOTTY => 0,
        _ => Errno::ENOTTY.as_i64(),
    }
}

/// PTY-specific `ioctl` requests.
fn pty_ioctl(
    pair: &alloc::sync::Arc<crate::pty::PtyPair>,
    side: PtySide,
    request: u64,
    arg: u64,
) -> i64 {
    match request {
        TCGETS => write_user(arg, pair.termios()),
        TCGETS2 => write_user(arg, termios_to_2(pair.termios())),
        TCSETS2 | TCSETSW2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            pair.set_termios(termios);
            0
        }
        TCSETSF2 => {
            let termios = match read_user::<Termios2>(arg) {
                Ok(termios) => termios_from_2(termios),
                Err(errno) => return errno.as_i64(),
            };
            pair.set_termios(termios);
            pair.flush_input();
            0
        }
        TCSETS | TCSETSW => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_termios(termios);
            0
        }
        TCSETSF => {
            let termios = match read_user::<Termios>(arg) {
                Ok(termios) => termios,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_termios(termios);
            pair.flush_input();
            0
        }
        TIOCGWINSZ => write_user(arg, pair.winsize()),
        TIOCSWINSZ => {
            let winsize = match read_user::<WinSize>(arg) {
                Ok(winsize) => winsize,
                Err(errno) => return errno.as_i64(),
            };
            let changed = pair.set_winsize(winsize);
            if changed {
                let pgrp = pair.pgrp();
                if pgrp > 0 {
                    let _ = crate::process::send_signal(-i64::from(pgrp), crate::signals::SIGWINCH);
                }
            }
            0
        }
        TIOCGPGRP => write_user(arg, pair.pgrp()),
        TIOCSPGRP => {
            let pgrp = match read_user::<i32>(arg) {
                Ok(pgrp) => pgrp,
                Err(errno) => return errno.as_i64(),
            };
            if pgrp <= 0 {
                return Errno::EINVAL.as_i64();
            }
            let sid = pair.sid();
            if sid > 0 {
                let current_sid = i32::try_from(crate::process::current_sid()).unwrap_or(-1);
                if current_sid != sid {
                    return Errno::EPERM.as_i64();
                }
                if !crate::process::pgrp_in_session(pgrp as u64, sid as u64) {
                    return Errno::EPERM.as_i64();
                }
            }
            pair.set_pgrp(pgrp);
            0
        }
        TIOCSCTTY => {
            if !crate::process::current_is_session_leader() {
                return Errno::EPERM.as_i64();
            }
            let pgrp = i32::try_from(crate::process::current_pgid()).unwrap_or(i32::MAX);
            let sid = i32::try_from(crate::process::current_sid()).unwrap_or(i32::MAX);
            if pair.sid() != 0 && pair.sid() != sid && arg != 1 {
                return Errno::EPERM.as_i64();
            }
            pair.set_controlling_terminal(pgrp, sid);
            if let Err(error) = crate::process::set_current_tty(alloc::sync::Arc::clone(pair)) {
                return error.as_errno().as_i64();
            }
            0
        }
        TIOCNOTTY => {
            pair.clear_controlling_terminal();
            crate::process::clear_current_tty();
            0
        }
        TIOCGPTN if side == PtySide::Master => {
            let number = u32::try_from(pair.number()).unwrap_or(u32::MAX);
            write_user(arg, number)
        }
        // Linux unlocks when the argument is null; otherwise it reads an i32.
        TIOCSPTLCK if side == PtySide::Master => {
            if arg == 0 {
                pair.set_locked(false);
                return 0;
            }
            let locked = match read_user::<i32>(arg) {
                Ok(locked) => locked,
                Err(errno) => return errno.as_i64(),
            };
            pair.set_locked(locked != 0);
            0
        }
        _ => Errno::ENOTTY.as_i64(),
    }
}

pub(super) fn sys_lseek(fd: u64, offset: u64, whence: u64) -> i64 {
    let Ok(whence) = i32::try_from(whence) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::vfs::lseek(fd, offset as i64, whence) {
        Ok(offset) => i64::try_from(offset).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Read the serial console for the devtmpfs `console`/`tty` nodes.
///
/// Wraps [`serial_read`]: the bare-metal path blocks until at least one byte,
/// then drains what is ready. `ISIG` bytes are consumed by the terminal and
/// raise `SIGINT` (`0x03`), `SIGQUIT` (`0x1c`) or `SIGTSTP` (`0x1a`) for the
/// console foreground process group; the call then fails with
/// [`KernelError::Interrupted`] so the syscall returns `EINTR` and the exit
/// hook delivers the signal. Host builds have no UART and return 0.
pub(crate) fn console_read(buffer: &mut [u8]) -> KernelResult<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    serial_read(buffer)
}

/// Fill `buffer` from COM1 with the terminal `ISIG` processing.
fn serial_read(buffer: &mut [u8]) -> KernelResult<usize> {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let termios = crate::console::console_termios();
        let mut read = 0;
        while read < buffer.len() {
            let Some(byte) = uart_try_read() else {
                if read == 0 {
                    core::hint::spin_loop();
                    continue;
                }
                break;
            };
            if let Some(signal) = crate::console::isig_signal(&termios, byte) {
                // The byte is consumed by the line discipline, never returned to
                // the reader. An early process table failure still maps to
                // EINTR: the reader is interrupted either way.
                let _ = crate::process::send_console_signal(signal);
                return Err(KernelError::Interrupted);
            }
            buffer[read] = byte;
            read += 1;
        }
        Ok(read)
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        // Host builds have no UART; tests never reach this path.
        let _ = buffer;
        Ok(0)
    }
}

/// Non-blocking read of the COM1 receive register.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn uart_try_read() -> Option<u8> {
    let status: u8;
    // SAFETY: COM1 LSR is a read-only UART register.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") 0x3fdu16,
            out("al") status,
            options(nomem, nostack, preserves_flags)
        );
    }
    if status & 1 == 0 {
        return None;
    }
    let byte: u8;
    // SAFETY: the data-ready bit is set, so reading RBR has no side effects
    // beyond consuming the received byte.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") 0x3f8u16,
            out("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
    Some(byte)
}
