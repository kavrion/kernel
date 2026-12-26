//! Descriptor I/O syscalls.

use core::mem::{offset_of, size_of};

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_SYS_ADMIN, CAP_SYS_TTY_CONFIG};
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::{Termios, WinSize};
use kernel_abi::types::seek;
#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_core::console::Console;
#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::pty::PtySide;

use super::user::{read_user, read_user_u64, user_slice, user_slice_mut, write_user};
use super::{
    F_ADD_SEALS, F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    IOVEC_SIZE, MAX_IOV_COUNT, SENDFILE_CHUNK, SENDFILE_MAX, TCGETS, TCGETS2, TCSETS, TCSETS2,
    TCSETSF, TCSETSF2, TCSETSW, TCSETSW2, TIOCGPGRP, TIOCGPTN, TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY,
    TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ,
};

/// Linux `MAX_RW_COUNT`: larger `read`/`write` counts are clamped instead of
/// overflowing the signed return value or rejecting the call.
const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// Clamp a userspace byte count to [`MAX_RW_COUNT`].
fn clamp_rw_count(count: u64) -> u64 {
    if count > MAX_RW_COUNT {
        MAX_RW_COUNT
    } else {
        count
    }
}

/// `TCFLSH`: discard terminal input and/or output queues.
const TCFLSH: u64 = 0x540b;
/// `TIOCGSID`: session ID of the terminal.
const TIOCGSID: u64 = 0x5429;
/// `TIOCVHANGUP`: virtual hangup used by systemd `TTYVHangup=`.
const TIOCVHANGUP: u64 = 0x5437;
/// `TIOCGPTPEER`: open the slave of the calling master and return its fd.
const TIOCGPTPEER: u64 = 0x5441;
/// `O_NOCTTY` bit accepted and ignored by `TIOCGPTPEER` (not stored).
const O_NOCTTY: u32 = 0o400;
/// `SIOCOUTQ` (`TIOCOUTQ`): bytes queued for transmission on a socket.
const SIOCOUTQ: u64 = 0x5411;
/// `FIONBIO`: set or clear `O_NONBLOCK` on any open file description.
const FIONBIO: u64 = 0x5421;
/// `FIONREAD` (`TIOCINQ`): bytes immediately readable from a pipe or socket.
const FIONREAD: u64 = 0x541B;
/// Virtual-terminal ioctls used by logind/libseat to hand a session its VT.
const VT_OPENQRY: u64 = 0x5600;
const VT_GETMODE: u64 = 0x5601;
const VT_SETMODE: u64 = 0x5602;
const VT_GETSTATE: u64 = 0x5603;
const VT_RELDISP: u64 = 0x5605;
const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;
const VT_DISALLOCATE: u64 = 0x5608;
const VT_LOCKSWITCH: u64 = 0x560b;
const VT_UNLOCKSWITCH: u64 = 0x560c;
const KDGKBMODE: u64 = 0x4b44;
const KDSKBMODE: u64 = 0x4b45;
const KDGETMODE: u64 = 0x4b3b;
const KDSETMODE: u64 = 0x4b3a;
/// `DMA_BUF_IOCTL_SYNC`: validate and acknowledge dma-buf CPU access.
const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;
/// `enum dma_buf_sync` flags (Linux `uapi/linux/dma-buf.h`).
const DMA_BUF_SYNC_READ: u64 = 1;
const DMA_BUF_SYNC_WRITE: u64 = 2;
const DMA_BUF_SYNC_END: u64 = 4;
/// `DMA_BUF_SYNC_RW`: exactly one or both directions.
const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
const DMA_BUF_SYNC_VALID_FLAGS: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;

/// Whether the caller may configure a virtual terminal.
fn tty_config_privileged() -> bool {
    crate::process::current_credentials_or_root().has_cap_effective(CAP_SYS_TTY_CONFIG)
}

/// `FICLONE`: clone the whole source file into the destination descriptor.
const FICLONE: u64 = 0x4004_9409;
/// `FICLONERANGE`: clone a byte range between regular files.
const FICLONERANGE: u64 = 0x4020_940d;

#[repr(C)]
#[derive(Clone, Copy)]
struct VtStat {
    active: u16,
    signal: u16,
    state: u16,
}

/// Linux x86_64 `struct file_clone_range` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileCloneRange {
    src_fd: i64,
    src_offset: u64,
    src_length: u64,
    dest_offset: u64,
}

const _: () = {
    assert!(size_of::<FileCloneRange>() == 32);
    assert!(offset_of!(FileCloneRange, src_fd) == 0);
    assert!(offset_of!(FileCloneRange, src_offset) == 8);
    assert!(offset_of!(FileCloneRange, src_length) == 16);
    assert!(offset_of!(FileCloneRange, dest_offset) == 24);
};

/// `fcntl` POSIX record-lock commands.
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
/// `struct flock` lock types on x86_64 Linux.
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

/// Linux x86_64 `struct flock` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Flock {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

const _: () = {
    assert!(size_of::<Flock>() == 32);
    assert!(offset_of!(Flock, l_type) == 0);
    assert!(offset_of!(Flock, l_whence) == 2);
    assert!(offset_of!(Flock, l_start) == 8);
    assert!(offset_of!(Flock, l_len) == 16);
    assert!(offset_of!(Flock, l_pid) == 24);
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
    Termios {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: source.c_cc,
    }
}

fn termios_to_2(source: Termios) -> Termios2 {
    Termios2 {
        c_iflag: source.c_iflag,
        c_oflag: source.c_oflag,
        c_cflag: source.c_cflag,
        c_lflag: source.c_lflag,
        c_line: source.c_line,
        c_cc: source.c_cc,
        c_ispeed: crate::console::B38400,
        c_ospeed: crate::console::B38400,
    }
}

/// Resource slot owning the shared descriptor table of the running thread.
fn pty_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Wake PTY readers, writers and pollers after a readiness transition.
///
/// Readiness changes while the descriptor object locks are held, so wake-ups
/// run only from the syscall layer once the transfer completed.
fn wake_pty_fd(fd: u64) {
    let slot = pty_slot();
    if let Some((pair, _)) = crate::fd::fd_pty(slot, fd) {
        crate::process::wake_pty_waiters(&pair);
    }
}

/// `read(fd, buf, len)` through the per-process descriptor table.
///
/// Console, files and redirections all take the same path; the descriptor
/// object decides whether the fd is readable, writable or a file.
pub(super) fn sys_read(fd: u64, ptr: u64, len: u64) -> i64 {
    let len = clamp_rw_count(len);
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
    // devtmpfs `console`/`tty` nodes open as plain File objects whose inode
    // read callback cannot report WouldBlock (it maps an empty UART to 0,
    // which a getty interprets as EOF and loops). Route every console
    // descriptor through the blocking console path before the generic read.
    let resource_slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    if crate::fd::fd_console_readable(resource_slot, fd) {
        return match console_read(buffer) {
            Ok(read) => read as i64,
            Err(KernelError::WouldBlock) => {
                if crate::fd::fd_is_nonblock(resource_slot, fd) == Some(true) {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                match crate::process::block_on_console_read(ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match crate::vfs::read(fd, buffer) {
        Ok(read) => {
            wake_pty_fd(fd);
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
            let resource_slot = crate::process::current_resource_slot()
                .or_else(crate::process::current_index)
                .unwrap_or(0);
            if crate::fd::fd_console_readable(resource_slot, fd) {
                if crate::fd::fd_is_nonblock(resource_slot, fd) == Some(true) {
                    return Errno::EAGAIN.as_i64();
                }
                let Ok(len) = u64::try_from(len) else {
                    return Errno::EINVAL.as_i64();
                };
                return match crate::process::block_on_console_read(ptr, len) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            let slot = pty_slot();
            // TCP/UDP sockets block, and AF_UNIX/netlink sockets honour the
            // stored O_NONBLOCK/SOCK_NONBLOCK bit. The user buffer is stored in
            // Pending::NetRead and retried with CR3 active; completion
            // overwrites rax.
            if let Ok(socket) = crate::fd::fd_socket(slot, fd) {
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
    let count = clamp_rw_count(count);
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
    let len = clamp_rw_count(len);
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
            wake_pty_fd(fd);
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
            let slot = pty_slot();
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
        F_GETLK | F_SETLK | F_SETLKW => match posix_lock(fd, cmd, arg) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        },
        _ => Errno::EINVAL.as_i64(),
    }
}

/// Validate the `l_type` and `l_whence` fields of a `struct flock`.
///
/// `GETLK` only queries a read or write lock; `SETLK`/`SETLKW` also accept an
/// unlock request. `l_start`/`l_len` are not interpreted because the kernel
/// has no POSIX record-lock table yet.
fn validate_flock(request: &Flock, getlk: bool) -> Result<(), Errno> {
    let valid_type = match request.l_type {
        F_RDLCK | F_WRLCK => true,
        F_UNLCK => !getlk,
        _ => false,
    };
    if !valid_type {
        return Err(Errno::EINVAL);
    }
    let whence = i32::from(request.l_whence);
    if whence != seek::SET && whence != seek::CUR && whence != seek::END {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Apply the `F_GETLK`/`F_SETLK`/`F_SETLKW` fcntl commands.
///
/// POSIX record locks are owned by the calling process (`tgid`) and conflict
/// byte ranges against both POSIX and open-file-description locks. `F_SETLKW`
/// blocks through [`crate::process::block_on_record_lock`] until completion
/// acquires the range.
fn posix_lock(fd: u64, cmd: u64, arg: u64) -> Result<(), Errno> {
    if !crate::vfs::is_open(fd) {
        return Err(Errno::EBADF);
    }
    let request = read_user::<Flock>(arg)?;
    validate_flock(&request, cmd == F_GETLK)?;
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let (key, _ofd_owner) =
        crate::vfs::fd_flock_target(slot, fd).map_err(|error| error.as_errno())?;
    let tgid = crate::process::current_tgid();
    let owner = crate::fd::posix_record_owner(tgid);
    let pid = i32::try_from(tgid).unwrap_or(i32::MAX);
    let whence = i32::from(request.l_whence);
    let target_offset = if whence == seek::CUR {
        crate::vfs::fd_lseek(slot, fd, 0, seek::CUR).map_err(|error| error.as_errno())?
    } else {
        0
    };
    let target_size = if whence == seek::END {
        crate::vfs::fd_inode(slot, fd)
            .map_err(|error| error.as_errno())?
            .size()
    } else {
        0
    };
    let (start, end) = crate::fd::flock_range(
        whence,
        request.l_start,
        request.l_len,
        target_offset,
        target_size,
    )?;

    if cmd == F_GETLK {
        let reply = match crate::fd::record_query(key, owner, request.l_type == F_WRLCK, start, end)
        {
            Some(conflict) => Flock {
                l_type: if conflict.exclusive { F_WRLCK } else { F_RDLCK },
                l_whence: i16::try_from(seek::SET).map_err(|_| Errno::EINVAL)?,
                l_start: i64::try_from(conflict.start).unwrap_or(i64::MAX),
                l_len: if conflict.end == u64::MAX || conflict.end <= conflict.start {
                    0
                } else {
                    i64::try_from(conflict.end - conflict.start).unwrap_or(0)
                },
                l_pid: conflict.pid,
            },
            None => Flock {
                l_type: F_UNLCK,
                l_whence: i16::try_from(seek::SET).map_err(|_| Errno::EINVAL)?,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            },
        };
        if write_user(arg, reply) == 0 {
            return Ok(());
        }
        return Err(Errno::EFAULT);
    }
    if request.l_type == F_UNLCK {
        crate::fd::record_unlock(key, owner, start, end);
        return Ok(());
    }
    let exclusive = request.l_type == F_WRLCK;
    match crate::fd::record_try_lock(key, owner, pid, exclusive, start, end) {
        Ok(()) => Ok(()),
        Err(kernel_core::KernelError::WouldBlock) if cmd == F_SETLK => Err(Errno::EAGAIN),
        Err(kernel_core::KernelError::WouldBlock) => {
            crate::process::block_on_record_lock(key, owner, pid, exclusive, start, end)
                .map_err(|error| error.as_errno())
        }
        Err(error) => Err(error.as_errno()),
    }
}

/// `ioctl(fd, request, arg)` for PTYs, the console and `/dev/tty`.
///
/// PTY descriptors keep their own terminal state and implement the pty master
/// requests (`TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPTPEER`) plus `TIOCSCTTY`. Console
/// descriptors and opened devtmpfs `console`/`tty` nodes keep sharing the
/// serial terminal state. A non-tty file returns `ENOTTY`; a closed descriptor
/// returns `EBADF`.
pub(super) fn sys_ioctl(fd: u64, request: u64, arg: u64) -> i64 {
    // `FIONBIO` applies to every descriptor kind (pipes, sockets, PTYs,
    // eventfds, character devices). Rust's std, glibc-based helpers and
    // zbus set non-blocking mode with this ioctl instead of `fcntl`.
    if request == FIONBIO {
        let enabled = match read_user::<i32>(arg) {
            Ok(value) => value != 0,
            Err(errno) => return errno.as_i64(),
        };
        let flags = if enabled {
            OpenFlags::NONBLOCK.bits()
        } else {
            0
        };
        return match crate::vfs::set_status_flags(fd, flags) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let slot = pty_slot();
    if request == DMA_BUF_IOCTL_SYNC {
        return match crate::fd::fd_is_dma_buf(slot, fd) {
            Some(true) => match read_user::<u64>(arg) {
                Ok(flags)
                    if flags & !DMA_BUF_SYNC_VALID_FLAGS == 0 && flags & DMA_BUF_SYNC_RW != 0 =>
                {
                    0
                }
                Ok(_) => Errno::EINVAL.as_i64(),
                Err(errno) => errno.as_i64(),
            },
            Some(false) => Errno::ENOTTY.as_i64(),
            None => Errno::EBADF.as_i64(),
        };
    }
    if request == FIONREAD {
        if !crate::fd::fd_is_open(slot, fd) {
            return Errno::EBADF.as_i64();
        }
        if let Some(end) = crate::fd::fd_pipe_read(slot, fd) {
            return write_user(arg, end.pipe_arc().buffered() as i32);
        }
        if crate::fd::fd_pipe_write(slot, fd).is_some() {
            return write_user(arg, 0i32);
        }
        if let Ok(inotify) = crate::fd::fd_inotify_state(slot, fd) {
            let bytes = match i32::try_from(inotify.queued_bytes()) {
                Ok(bytes) => bytes,
                Err(_) => return Errno::EOVERFLOW.as_i64(),
            };
            return write_user(arg, bytes);
        }
    }
    if let Some((pair, side)) = crate::fd::fd_pty(slot, fd) {
        let result = if request == TIOCGPTPEER {
            pty_open_peer(slot, &pair, side, arg)
        } else {
            pty_ioctl(&pair, side, request, arg)
        };
        if result >= 0 {
            // Termios, flush, winsize and peer-open changes can alter readiness.
            crate::process::wake_pty_waiters(&pair);
        }
        return result;
    }
    // Socket descriptors answer the generic queue query used by dbus-broker
    // after sending a message carrying file descriptors. Our AF_UNIX model
    // copies descriptors into the receiving queue at send time, so the
    // sender's unsent-byte count is zero; returning ENOTTY here is fatal for
    // the broker's write dispatch.
    if crate::fd::fd_socket(slot, fd).is_ok() {
        return match request {
            SIOCOUTQ => write_user(arg, 0i32),
            _ => Errno::ENOTTY.as_i64(),
        };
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
    match crate::fd::fd_block_ioctl(slot, fd, request32, arg) {
        Ok(Some(result)) => return result,
        Ok(None) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    if request == FICLONE || request == FICLONERANGE {
        let result = if request == FICLONE {
            let src_fd = u64::from(arg as u32);
            super::fs_extra::clone_file_range(slot, fd, src_fd, 0, 0, 0, true)
        } else {
            match read_user::<FileCloneRange>(arg) {
                Ok(range) => {
                    let src_fd = match u32::try_from(range.src_fd) {
                        Ok(value) => u64::from(value),
                        Err(_) => return Errno::EBADF.as_i64(),
                    };
                    super::fs_extra::clone_file_range(
                        slot,
                        fd,
                        src_fd,
                        range.src_offset,
                        range.src_length,
                        range.dest_offset,
                        false,
                    )
                }
                Err(errno) => return errno.as_i64(),
            }
        };
        return match result {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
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
        TCFLSH => {
            // The argument is the queue selector value, not a user pointer.
            if arg > crate::console::TCIOFLUSH {
                return Errno::EINVAL.as_i64();
            }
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
        TIOCGSID => {
            let sid = crate::console::console_sid();
            if sid <= 0 {
                return Errno::ENOTTY.as_i64();
            }
            write_user(arg, sid)
        }
        TIOCSCTTY => {
            if !session_leader_or_privileged(arg) {
                return Errno::EPERM.as_i64();
            }
            let pgrp = i32::try_from(crate::process::current_pgid()).unwrap_or(i32::MAX);
            let sid = i32::try_from(crate::process::current_sid()).unwrap_or(i32::MAX);
            crate::console::set_console_controlling_terminal(pgrp, sid);
            0
        }
        // Detach only the caller's own session; TIOCNOTTY is accepted as a
        // no-op during early boot and from processes without a process table.
        TIOCNOTTY => {
            if crate::process::current_is_session_leader() {
                let current_sid = i32::try_from(crate::process::current_sid()).unwrap_or(i32::MAX);
                if crate::console::console_sid() == current_sid {
                    crate::console::clear_console_controlling_terminal();
                }
            }
            0
        }
        // The serial line cannot be hung up in hardware; systemd's
        // `TTYVHangup=yes` only needs the request to succeed.
        TIOCVHANGUP => 0,
        // systemd-logind prepares the session VT with KDSKBMODE, KDSETMODE
        // and VT_SETMODE before libseat TakeControl can succeed.
        KDGKBMODE => write_user(arg, crate::console::console_kbmode() as i32),
        KDSKBMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            crate::console::set_console_kbmode(arg as u32);
            0
        }
        KDGETMODE => write_user(arg, i32::from(crate::console::console_vt_graphics())),
        KDSETMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            if arg > 3 {
                return Errno::EINVAL.as_i64();
            }
            crate::console::set_console_vt_graphics(arg == 1);
            0
        }
        VT_GETMODE => write_user(arg, crate::console::console_vt_mode()),
        VT_SETMODE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            let mode = match read_user::<[u8; 8]>(arg) {
                Ok(mode) => mode,
                Err(errno) => return errno.as_i64(),
            };
            if mode[0] > 2 {
                return Errno::EINVAL.as_i64();
            }
            crate::console::set_console_vt_mode(mode);
            0
        }
        VT_GETSTATE => write_user(
            arg,
            VtStat {
                active: crate::console::console_vt_active(),
                signal: 0,
                state: 1,
            },
        ),
        VT_OPENQRY => write_user(arg, 1i32),
        VT_ACTIVATE => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            crate::console::set_console_vt_active(arg as u16);
            0
        }
        VT_WAITACTIVE => 0,
        VT_RELDISP | VT_DISALLOCATE | VT_LOCKSWITCH | VT_UNLOCKSWITCH => {
            if !tty_config_privileged() {
                return Errno::EPERM.as_i64();
            }
            0
        }
        _ => Errno::ENOTTY.as_i64(),
    }
}

/// Whether the caller may make a terminal its controlling terminal.
///
/// Linux requires a session leader; `arg == 1` additionally permits a
/// privileged caller with `CAP_SYS_ADMIN` to steal the terminal.
fn session_leader_or_privileged(arg: u64) -> bool {
    if crate::process::current_is_session_leader() {
        return true;
    }
    arg == 1
        && crate::process::current_credentials()
            .is_ok_and(|creds| creds.has_cap_effective(CAP_SYS_ADMIN))
}

/// Handle `TIOCGPTPEER` on a PTY master: open the matching slave and install
/// its descriptor in the caller's table without walking `/dev/pts/N`.
fn pty_open_peer(
    slot: usize,
    pair: &alloc::sync::Arc<crate::pty::PtyPair>,
    side: PtySide,
    arg: u64,
) -> i64 {
    if side != PtySide::Master {
        return Errno::ENOTTY.as_i64();
    }
    let Ok(flags) = u32::try_from(arg) else {
        return Errno::EINVAL.as_i64();
    };
    let allowed = 0o3 | O_NOCTTY | OpenFlags::NONBLOCK.bits() | OpenFlags::CLOEXEC.bits();
    if flags & !allowed != 0 || flags & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(number) = u32::try_from(pair.number()) else {
        return Errno::EOVERFLOW.as_i64();
    };
    match crate::fd::fd_install_pty_slave(slot, number, OpenFlags(flags)) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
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
        TCFLSH => {
            if arg > crate::console::TCIOFLUSH {
                return Errno::EINVAL.as_i64();
            }
            match arg {
                crate::console::TCIFLUSH => pair.flush_input(),
                crate::console::TCOFLUSH => pair.flush_output(),
                crate::console::TCIOFLUSH => {
                    pair.flush_input();
                    pair.flush_output();
                }
                _ => return Errno::EINVAL.as_i64(),
            }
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
        TIOCGSID => {
            let sid = pair.sid();
            if sid <= 0 {
                return Errno::ENOTTY.as_i64();
            }
            write_user(arg, sid)
        }
        TIOCSCTTY => {
            if !session_leader_or_privileged(arg) {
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
        TIOCVHANGUP => 0,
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

/// Result of one non-blocking console read.
#[cfg_attr(not(all(target_arch = "x86_64", not(test))), allow(dead_code))]
pub(crate) enum ConsoleReadOutcome {
    /// Bytes copied from the UART.
    Read(usize),
    /// No byte was available; a blocking reader should sleep.
    WouldBlock,
    /// A line-discipline signal byte was consumed.
    Signal(u64),
}

/// Read the serial console for the devtmpfs `console`/`tty` nodes.
///
/// The bare-metal path reads what is immediately available and returns
/// [`KernelError::WouldBlock`] when no byte is ready so `sys_read` can block
/// the task in [`crate::process::Pending::ConsoleRead`] instead of spinning
/// with interrupts disabled. `ISIG` bytes are consumed by the terminal and
/// raise `SIGINT` (`0x03`), `SIGQUIT` (`0x1c`) or `SIGTSTP` (`0x1a`) for the
/// console foreground process group; the call then fails with
/// [`KernelError::Interrupted`] so the syscall returns `EINTR` and the exit
/// hook delivers the signal. Host builds have no UART and return 0.
pub(crate) fn console_read(buffer: &mut [u8]) -> KernelResult<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    match console_try_read(buffer) {
        ConsoleReadOutcome::Read(read) => Ok(read),
        ConsoleReadOutcome::WouldBlock => Err(KernelError::WouldBlock),
        ConsoleReadOutcome::Signal(signal) => {
            let _ = crate::process::send_console_signal(signal);
            Err(KernelError::Interrupted)
        }
    }
}

/// Try to read available console bytes without blocking or raising signals.
pub(crate) fn console_try_read(buffer: &mut [u8]) -> ConsoleReadOutcome {
    if buffer.is_empty() {
        return ConsoleReadOutcome::Read(0);
    }
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        use crate::console::{ECHO, ECHOE, ECHOK, ICANON, ICRNL};
        let termios = crate::console::console_termios();
        let mut state = CONSOLE_LINE.lock();
        if termios.c_lflag & ICANON != 0 {
            let mut read = 0usize;
            while read < buffer.len() && state.line_pos < state.line_len {
                buffer[read] = state.line[state.line_pos];
                read += 1;
                state.line_pos += 1;
            }
            if state.line_pos == state.line_len && state.line_len != 0 {
                state.line_len = 0;
                state.line_pos = 0;
            }
            if read != 0 {
                return ConsoleReadOutcome::Read(read);
            }
            while let Some(byte) = console_try_byte() {
                let byte = if termios.c_iflag & ICRNL != 0 && byte == b'\r' {
                    b'\n'
                } else {
                    byte
                };
                if let Some(signal) = crate::console::isig_signal(&termios, byte) {
                    state.edit_len = 0;
                    return ConsoleReadOutcome::Signal(signal);
                }
                match byte {
                    b'\x7f' | b'\x08' => {
                        if state.edit_len != 0 {
                            state.edit_len -= 1;
                            if termios.c_lflag & ECHO != 0 {
                                console_echo(if termios.c_lflag & ECHOE != 0 {
                                    b"\x08 \x08"
                                } else {
                                    b"\x08"
                                });
                            }
                        }
                    }
                    b'\x15' => {
                        state.edit_len = 0;
                        if termios.c_lflag & ECHO != 0 && termios.c_lflag & ECHOK != 0 {
                            console_echo(b"\r\n");
                        }
                    }
                    b'\n' => {
                        if state.edit_len < CONSOLE_LINE_MAX {
                            let index = state.edit_len;
                            state.edit[index] = b'\n';
                            state.edit_len += 1;
                        }
                        let line_len = state.edit_len;
                        let ConsoleLineState { edit, line, .. } = &mut *state;
                        line[..line_len].copy_from_slice(&edit[..line_len]);
                        state.line_len = state.edit_len;
                        state.line_pos = 0;
                        state.edit_len = 0;
                        if termios.c_lflag & ECHO != 0 {
                            console_echo(b"\r\n");
                        }
                        let mut read = 0usize;
                        while read < buffer.len() && state.line_pos < state.line_len {
                            buffer[read] = state.line[state.line_pos];
                            read += 1;
                            state.line_pos += 1;
                        }
                        if state.line_pos == state.line_len {
                            state.line_len = 0;
                            state.line_pos = 0;
                        }
                        return ConsoleReadOutcome::Read(read);
                    }
                    _ => {
                        if state.edit_len < CONSOLE_LINE_MAX {
                            let index = state.edit_len;
                            state.edit[index] = byte;
                            state.edit_len += 1;
                            if termios.c_lflag & ECHO != 0 {
                                console_echo(&[byte]);
                            }
                        }
                    }
                }
            }
            return ConsoleReadOutcome::WouldBlock;
        }
        let mut read = 0;
        while read < buffer.len() {
            let Some(byte) = console_try_byte() else {
                break;
            };
            if let Some(signal) = crate::console::isig_signal(&termios, byte) {
                return ConsoleReadOutcome::Signal(signal);
            }
            if termios.c_lflag & ECHO != 0 {
                console_echo(&[byte]);
            }
            buffer[read] = byte;
            read += 1;
        }
        if read == 0 {
            ConsoleReadOutcome::WouldBlock
        } else {
            ConsoleReadOutcome::Read(read)
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        // Host builds have no UART; tests never reach this path.
        let _ = buffer;
        ConsoleReadOutcome::Read(0)
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
const CONSOLE_LINE_MAX: usize = 1024;

#[cfg(all(target_arch = "x86_64", not(test)))]
struct ConsoleLineState {
    edit: [u8; CONSOLE_LINE_MAX],
    edit_len: usize,
    line: [u8; CONSOLE_LINE_MAX + 1],
    line_len: usize,
    line_pos: usize,
}

#[cfg(all(target_arch = "x86_64", not(test)))]
impl ConsoleLineState {
    const fn new() -> Self {
        Self {
            edit: [0; CONSOLE_LINE_MAX],
            edit_len: 0,
            line: [0; CONSOLE_LINE_MAX + 1],
            line_len: 0,
            line_pos: 0,
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
static CONSOLE_LINE: SpinLock<ConsoleLineState> = SpinLock::new(ConsoleLineState::new());

#[cfg(all(target_arch = "x86_64", not(test)))]
fn console_echo(bytes: &[u8]) {
    crate::console::EARLY_CONSOLE.write(bytes);
}

/// Read one pending byte from the UART or the local keyboard queue.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn console_try_byte() -> Option<u8> {
    uart_try_read().or_else(crate::console::pop_keyboard_input)
}

/// Whether the COM1 receive register or keyboard queue has pending input.
pub(crate) fn console_has_input() -> bool {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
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
        status & 1 != 0 || crate::console::keyboard_has_input()
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        false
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

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use kernel_abi::types::Mode;
    use kernel_abi::types::seek;

    use super::*;

    fn setup_console() {
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(0).unwrap();
        crate::console::reset_console_state();
    }

    /// Map one page inside the modelled low user window for pointer copies.
    fn scratch_page() -> u64 {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicUsize, Ordering};
        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }
        const ADDR: usize = 0x0051_0000;
        static PAGE: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE.load(Ordering::Relaxed);
        if mapped != 0 {
            return mapped as u64;
        }
        // SAFETY: test-only fixed anonymous mapping inside USER_BASE..USER_LIMIT.
        let ptr = unsafe {
            mmap(
                ADDR as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_eq!(ptr as usize, ADDR);
        PAGE.store(ptr as usize, Ordering::Relaxed);
        ptr as u64
    }

    #[test]
    fn fionbio_toggles_nonblock_on_pipes_and_validates_arguments() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let (read_fd, write_fd) = crate::fd::fd_pipe(0, false, false).unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(write_fd, FIONBIO, page), 0);
        assert_eq!(
            crate::fd::fd_status_flags(0, write_fd).unwrap(),
            OpenFlags::WRONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        // The two pipe ends are separate open file descriptions: toggling the
        // write end does not change the read end.
        assert_eq!(crate::fd::fd_status_flags(0, read_fd).unwrap(), 0);
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(0) };
        assert_eq!(sys_ioctl(write_fd, FIONBIO, page), 0);
        assert_eq!(
            crate::fd::fd_status_flags(0, write_fd).unwrap(),
            OpenFlags::WRONLY.bits()
        );
        assert_eq!(sys_ioctl(write_fd, FIONBIO, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_ioctl(999, FIONBIO, page), Errno::EBADF.as_i64());
        crate::fd::fd_close(0, read_fd).unwrap();
        crate::fd::fd_close(0, write_fd).unwrap();
    }

    #[test]
    fn nonblock_flags_cover_console_and_regular_files() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        // Console stdin (fd 0): FIONBIO and F_GETFL/F_SETFL share the flag.
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(0, FIONBIO, page), 0);
        assert_eq!(
            crate::fd::fd_status_flags(0, 0).unwrap(),
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(
            sys_fcntl(0, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(sys_fcntl(0, F_SETFL, 0), 0);
        assert_eq!(
            crate::fd::fd_status_flags(0, 0).unwrap(),
            OpenFlags::RDONLY.bits()
        );
        // Regular file descriptors store O_NONBLOCK in F_GETFL too.
        let file = crate::fd::fd_open(
            0,
            "/hello.txt",
            OpenFlags::RDONLY,
            kernel_abi::types::Mode::new(0),
        )
        .unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(1) };
        assert_eq!(sys_ioctl(file, FIONBIO, page), 0);
        assert_eq!(
            sys_fcntl(file, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(
            sys_fcntl(file, F_SETFL, u64::from(OpenFlags::NONBLOCK.bits())),
            0
        );
        assert_eq!(sys_fcntl(file, F_SETFL, 0), 0);
        assert_eq!(sys_fcntl(file, F_GETFL, 0) as u32, OpenFlags::RDONLY.bits());
        crate::fd::fd_close(0, file).unwrap();
        // Opening with O_NONBLOCK records the flag on the open file
        // description; systemd 263 opens the tty read side this way.
        let tty = crate::fd::fd_open(
            0,
            "/dev/console",
            OpenFlags::RDONLY | OpenFlags::NONBLOCK,
            kernel_abi::types::Mode::new(0),
        )
        .unwrap();
        assert_eq!(
            sys_fcntl(tty, F_GETFL, 0) as u32,
            OpenFlags::RDONLY.bits() | OpenFlags::NONBLOCK.bits()
        );
        crate::fd::fd_close(0, tty).unwrap();
    }

    #[test]
    fn fionread_reports_buffered_pipe_bytes_and_validates_arguments() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let (read_fd, write_fd) = crate::fd::fd_pipe(0, false, false).unwrap();
        // SAFETY: `page` is the mapped test page.
        unsafe { (page as *mut i32).write_unaligned(-1) };
        assert_eq!(sys_ioctl(read_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 0);
        // SAFETY: safe byte slice borrowed only for this write call.
        assert_eq!(crate::fd::fd_write(0, write_fd, b"abcdef"), Ok(6));
        assert_eq!(sys_ioctl(read_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 6);
        assert_eq!(sys_ioctl(write_fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(unsafe { (page as *const i32).read_unaligned() }, 0);
        assert_eq!(sys_ioctl(read_fd, FIONREAD, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_ioctl(999, FIONREAD, page), Errno::EBADF.as_i64());
        crate::fd::fd_close(0, read_fd).unwrap();
        crate::fd::fd_close(0, write_fd).unwrap();
    }

    #[test]
    fn fionread_reports_queued_inotify_event_bytes() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();
        let page = scratch_page();
        let fd = crate::fd::fd_inotify_init(0, true, true).unwrap();
        let wd = crate::fd::fd_inotify_add_watch(0, fd, "/", 0x100).unwrap();
        // Removing a watch queues its 16-byte IN_IGNORED record.
        crate::fd::fd_inotify_rm_watch(0, fd, wd).unwrap();
        assert_eq!(sys_ioctl(fd, FIONREAD, page), 0);
        // SAFETY: `page` is the mapped test page.
        assert_eq!(
            unsafe { (page as *const i32).read_unaligned() },
            crate::fd::INOTIFY_EVENT_HEADER as i32
        );
        assert_eq!(sys_ioctl(fd, FIONREAD, 0), Errno::EFAULT.as_i64());
        crate::fd::fd_close(0, fd).unwrap();
    }

    fn lock_request(l_type: i16, l_whence: i16) -> Flock {
        Flock {
            l_type,
            l_whence,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        }
    }

    #[test]
    fn flock_layout_matches_linux_x86_64() {
        assert_eq!(size_of::<Flock>(), 32);
        assert_eq!(offset_of!(Flock, l_type), 0);
        assert_eq!(offset_of!(Flock, l_whence), 2);
        assert_eq!(offset_of!(Flock, l_start), 8);
        assert_eq!(offset_of!(Flock, l_len), 16);
        assert_eq!(offset_of!(Flock, l_pid), 24);
        assert_eq!((F_RDLCK, F_WRLCK, F_UNLCK), (0, 1, 2));
    }

    #[test]
    fn flock_validation_checks_type_and_whence() {
        let set = i16::try_from(seek::SET).unwrap();
        let cur = i16::try_from(seek::CUR).unwrap();
        let end = i16::try_from(seek::END).unwrap();
        assert_eq!(validate_flock(&lock_request(F_RDLCK, set), false), Ok(()));
        assert_eq!(validate_flock(&lock_request(F_WRLCK, cur), false), Ok(()));
        assert_eq!(validate_flock(&lock_request(F_UNLCK, end), false), Ok(()));
        assert_eq!(
            validate_flock(&lock_request(F_UNLCK, set), true),
            Err(Errno::EINVAL)
        );
        assert_eq!(validate_flock(&lock_request(F_RDLCK, set), true), Ok(()));
        assert_eq!(
            validate_flock(&lock_request(9, set), false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            validate_flock(&lock_request(F_RDLCK, 9), false),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn fcntl_posix_locks_validate_descriptor_and_pointer() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();

        assert_eq!(sys_fcntl(999, F_GETLK, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(999, F_SETLK, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(999, F_SETLKW, 0), Errno::EBADF.as_i64());
        assert_eq!(sys_fcntl(0, F_SETLK, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_fcntl(0, F_SETLKW, 0), Errno::EFAULT.as_i64());
        assert_eq!(sys_fcntl(0, F_GETLK, 0), Errno::EFAULT.as_i64());
    }

    #[test]
    fn console_supports_login_terminal_ioctls() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();

        assert_eq!(sys_ioctl(0, TCFLSH, 0), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 1), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 2), 0);
        assert_eq!(sys_ioctl(0, TCFLSH, 3), Errno::EINVAL.as_i64());
        assert_eq!(sys_ioctl(0, TIOCVHANGUP, 0), 0);
        // No process table in host tests: TIOCSCTTY cannot authorize the
        // caller, while TIOCNOTTY keeps its early-boot no-op contract.
        assert_eq!(sys_ioctl(0, TIOCSCTTY, 0), Errno::EPERM.as_i64());
        assert_eq!(sys_ioctl(0, TIOCSCTTY, 1), Errno::EPERM.as_i64());
        assert_eq!(sys_ioctl(0, TIOCNOTTY, 0), 0);
        // TIOCGSID validates the output pointer.
        assert_eq!(sys_ioctl(0, TIOCGSID, 0), Errno::EFAULT.as_i64());

        crate::console::set_console_controlling_terminal(3, 4);
        assert_eq!(crate::console::console_pgrp(), 3);
        assert_eq!(crate::console::console_sid(), 4);
        crate::console::clear_console_controlling_terminal();
        assert_eq!(crate::console::console_sid(), 0);
    }

    #[test]
    fn tiocgptpeer_opens_matching_unlocked_slave() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup_console();
        crate::pty::reset_for_test();

        let master = crate::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0)).unwrap();
        let (pair, side) = crate::fd::fd_pty(0, master).unwrap();
        assert_eq!(side, PtySide::Master);

        // Locked pairs refuse the peer, matching `/dev/pts/N` open.
        assert_eq!(
            pty_open_peer(0, &pair, side, u64::from(O_NOCTTY | OpenFlags::RDWR.bits())),
            Errno::EACCES.as_i64()
        );

        pair.set_locked(false);
        let slave = pty_open_peer(0, &pair, side, u64::from(O_NOCTTY | OpenFlags::RDWR.bits()));
        assert!(slave >= 0, "TIOCGPTPEER failed: {slave}");
        let (peer_pair, peer_side) = crate::fd::fd_pty(0, slave as u64).unwrap();
        assert!(Arc::ptr_eq(&pair, &peer_pair));
        assert_eq!(peer_side, PtySide::Slave);

        // O_CLOEXEC is recorded on the returned descriptor.
        let cloexec = pty_open_peer(
            0,
            &pair,
            side,
            u64::from(O_NOCTTY | OpenFlags::RDWR.bits() | OpenFlags::CLOEXEC.bits()),
        );
        assert!(cloexec >= 0);
        assert!(crate::fd::fd_get_cloexec(0, cloexec as u64).unwrap());

        // Invalid flags and the wrong endpoint fail without allocating.
        assert_eq!(pty_open_peer(0, &pair, side, 0o3), Errno::EINVAL.as_i64());
        assert_eq!(
            pty_open_peer(0, &pair, side, 0x8000),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            pty_open_peer(0, &pair, PtySide::Slave, 0),
            Errno::ENOTTY.as_i64()
        );

        crate::fd::fd_close(0, master).unwrap();
        crate::fd::fd_close(0, slave as u64).unwrap();
        crate::fd::fd_close(0, cloexec as u64).unwrap();
        crate::fd::fd_close_all(0);
        crate::vfs::fd_init(0).unwrap();
        crate::pty::reset_for_test();
    }
}
