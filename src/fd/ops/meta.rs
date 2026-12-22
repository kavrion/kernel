//! Metadata, directory listing, flags and readiness classification.

use alloc::string::String;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Off, seek};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{DirEntry, FileType, InodeRef, S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK};

use crate::pty::PtySide;
use crate::vfs::Metadata;

use super::super::dirent::{dirent_record_len, dirent64_record_len, pack_dirent, pack_dirent64};
use super::super::pipe::{PipeReadEnd, PipeWriteEnd};
use super::super::table::{FD_TABLES, FdObject, FileObject, fd_index, fd_object, table_mut};

/// Return the inode behind a file descriptor.
///
/// File-backed `mmap` uses this to resolve the inode and its cache id, so
/// mappings created through different descriptors or `dup` aliases of the same
/// open file share one page cache. Only [`FdObject::File`] descriptors have an
/// inode; console, pipe and epoll descriptors are not cacheable and report
/// `EINVAL`. Invalid slots keep `EINVAL` and closed or out-of-range descriptors
/// keep `EBADF` from [`fd_object`]; those errors are not rewritten here.
///
/// Lock order: `FD_TABLES` is taken and released inside [`fd_object`], then the
/// per-object lock is taken only long enough to clone the [`InodeRef`]. It is
/// released before the inode is returned, so callers never run with a
/// descriptor object lock held.
pub fn fd_inode(slot: usize, fd: u64) -> KernelResult<InodeRef> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let inode = match &*entry {
        FdObject::File(file) => Arc::clone(file.inode()),
        FdObject::Mount(mount) => Arc::clone(mount.root()),
        FdObject::Console { .. }
        | FdObject::CharDevice(_)
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Epoll(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_)
        | FdObject::FsContext(_)
        | FdObject::Namespace(_)
        | FdObject::DmaBuf(_) => return Err(KernelError::Abi(Errno::EINVAL)),
    };
    drop(entry);
    Ok(inode)
}

/// Clone the PTY pair behind `fd` together with the endpoint side.
///
/// Returns `None` for every non-PTY descriptor, including closed ones. The
/// caller keeps the returned `Arc` only for the duration of one operation.
pub fn fd_pty(slot: usize, fd: u64) -> Option<(Arc<crate::pty::PtyPair>, PtySide)> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::PtyMaster(end) => Some((Arc::clone(end.pair()), PtySide::Master)),
        FdObject::PtySlave(end) => Some((Arc::clone(end.pair()), PtySide::Slave)),
        _ => None,
    }
}

/// Whether `fd` reads from the serial console (fd 0/1/2 console or a
/// devtmpfs console/tty character node).
pub fn fd_console_readable(slot: usize, fd: u64) -> bool {
    let Ok(object) = fd_object(slot, fd) else {
        return false;
    };
    let entry = object.lock();
    match &*entry {
        FdObject::Console { read: true, .. } => true,
        FdObject::CharDevice(object) => object.read && object.device.is_tty(),
        FdObject::File(file) => file.access_flags() & 0o3 != 0o1 && is_devfs_console_file(file),
        _ => false,
    }
}

/// Whether `file` is one of the devtmpfs console/tty character nodes.
///
/// The path is checked by suffix because systemd runs chrooted and records
/// `/mnt/dev/...` VFS paths. Mode bits cannot be used: udev changes
/// `/dev/ttyS0` to `0660` (group `uucp`) and terminals must remain ttys.
pub(crate) fn is_devfs_console_file(file: &FileObject) -> bool {
    file.inode().file_type() == FileType::CharDevice
        && file.path().is_some_and(|path| {
            ["console", "tty", "tty0", "tty1", "ttyS0"]
                .iter()
                .any(|name| {
                    path.strip_suffix(name)
                        .is_some_and(|prefix| prefix.ends_with("/dev/"))
                })
        })
}

/// Whether the PTY descriptor behind `fd` is non-blocking.
pub fn fd_pty_nonblock(slot: usize, fd: u64) -> Option<bool> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => Some(end.nonblock()),
        _ => None,
    }
}

/// Clone the read end behind `fd`, if it is a pipe or FIFO read descriptor.
///
/// A dual `O_RDWR` FIFO descriptor exposes its internal read end so blocking
/// reads use the same `Pending::PipeRead` path as ordinary pipe ends.
pub fn fd_pipe_read(slot: usize, fd: u64) -> Option<Arc<PipeReadEnd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::PipeRead(end) => Some(Arc::clone(end)),
        FdObject::PipeDual(end) => Some(end.clone_read()),
        _ => None,
    }
}

/// Clone the write end behind `fd`, if it is a pipe or FIFO write descriptor.
///
/// A dual `O_RDWR` FIFO descriptor exposes its internal write end so blocking
/// writes use the same `Pending::PipeWrite` path as ordinary pipe ends.
pub fn fd_pipe_write(slot: usize, fd: u64) -> Option<Arc<PipeWriteEnd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::PipeWrite(end) => Some(Arc::clone(end)),
        FdObject::PipeDual(end) => Some(end.clone_write()),
        _ => None,
    }
}

/// Bounded ticks a blocking dynamic-character read spends waiting for data.
///
/// Five seconds at the nominal 100 Hz tick: enough for an interactive evdev
/// read, short enough that a missing event cannot wedge the test harness.
const CHAR_READ_BLOCK_TICKS: u64 = 500;

/// Retry a blocking character read once per tick until data arrives.
///
/// The driver returns `WouldBlock` when its queue is empty. There is no
/// `Pending` variant for generic character devices yet, so a blocking
/// descriptor waits with interrupts enabled and retries; the input device is
/// drained explicitly between attempts. `O_NONBLOCK` descriptors never take
/// this path and surface `EAGAIN` to the syscall layer.
pub(super) fn blocking_char_read(
    device: &dyn kernel_fs::char::CharDevice,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    use kernel_core::arch::x86_64::timer;

    let started = timer::ticks();
    loop {
        match device.read(0, buffer) {
            Err(KernelError::WouldBlock) => {
                if timer::ticks().saturating_sub(started) >= CHAR_READ_BLOCK_TICKS {
                    return Err(KernelError::Timeout);
                }
                let _ = crate::input::poll();
                timer::wait_ticks(1);
            }
            result => return result,
        }
    }
}

/// Pack directory entries as Linux `struct linux_dirent64` records.
///
/// The file offset is the index of the next entry to return, so consecutive
/// calls continue where the previous one stopped. A short buffer returns the
/// records that fit, or `EINVAL` when not even the first one fits. Console and
/// pipe descriptors are `ENOTDIR`.
pub fn fd_getdents(slot: usize, fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    fd_getdents_impl(slot, fd, buffer, dirent64_record_len, pack_dirent64)
}

/// Pack directory entries as legacy Linux `struct linux_dirent` records.
///
/// Same cursor and short-buffer rules as [`fd_getdents`]; only the header
/// layout changes (18 bytes, no `d_type`, eight-byte alignment).
pub fn fd_getdents_classic(slot: usize, fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    fd_getdents_impl(slot, fd, buffer, dirent_record_len, pack_dirent)
}

fn fd_getdents_impl(
    slot: usize,
    fd: u64,
    buffer: &mut [u8],
    record_len: fn(usize) -> usize,
    pack: fn(&mut [u8], &DirEntry, i64) -> KernelResult<()>,
) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    let FdObject::File(file) = &mut *entry else {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    };
    if file.path_only() {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    if !file.inode().file_type().is_dir() {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    let entries = file.inode().readdir()?;
    let mut index =
        usize::try_from(file.offset()).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    if index >= entries.len() {
        return Ok(0);
    }

    let mut written = 0;
    while index < entries.len() {
        let directory_entry = &entries[index];
        let length = record_len(directory_entry.name.len());
        let remaining = buffer.len().saturating_sub(written);
        if length > remaining {
            if written == 0 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            break;
        }
        let next = i64::try_from(index + 1).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
        pack(
            &mut buffer[written..written + length],
            directory_entry,
            next,
        )?;
        written += length;
        index += 1;
    }

    let offset = i64::try_from(index).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    file.seek(Off::new(offset), seek::SET)?;
    Ok(written)
}

/// Report metadata for an open descriptor.
///
/// Console descriptors report a synthetic character device (`S_IFCHR|0o620`)
/// with `ino = fd + 1`; pipe descriptors report a FIFO (`S_IFIFO|0o600`) and
/// files report their inode metadata.
pub fn fd_stat(slot: usize, fd: u64) -> KernelResult<Metadata> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Console { .. } => Ok(Metadata {
            ino: fd + 1,
            mode: S_IFCHR | 0o620,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => Ok(Metadata {
            ino: end.pair().number() as u64 + 1,
            mode: S_IFCHR | 0o620,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Epoll(_)
        | FdObject::Eventfd(_) => Ok(Metadata {
            ino: fd + 1,
            mode: S_IFIFO | 0o600,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::DmaBuf(_) => Ok(Metadata {
            ino: fd + 1,
            mode: S_IFREG | 0o600,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::Socket(_) => Ok(Metadata {
            ino: fd + 1,
            mode: S_IFSOCK | 0o600,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::CharDevice(object) => Ok(Metadata {
            ino: object.ino,
            mode: object.mode,
            rdev: object.rdev,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::Mount(mount) => Ok(crate::vfs::metadata_for(&**mount.root())),
        FdObject::FsContext(_) => Ok(Metadata {
            ino: fd + 1,
            mode: S_IFREG | 0o600,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::Namespace(namespace) => Ok(Metadata {
            ino: namespace.id(),
            mode: S_IFREG | 0o444,
            size: 0,
            ..Metadata::default()
        }),
        FdObject::File(file) => {
            let mut metadata = crate::vfs::metadata_for(&**file.inode());
            if let Some(path) = file.path() {
                crate::vfs::apply_devfs_rdev(&mut metadata, path);
            }
            Ok(metadata)
        }
    }
}

/// Close-on-exec bit of `fd`.
pub fn fd_get_cloexec(slot: usize, fd: u64) -> KernelResult<bool> {
    let index = fd_index(fd)?;
    let tables = FD_TABLES.lock();
    let table = super::super::table::table_ref(&tables, slot)?;
    table
        .and_then(|table| table.slots.get(index))
        .and_then(|entry| entry.as_ref())
        .map(|entry| entry.cloexec)
        .ok_or(KernelError::Abi(Errno::EBADF))
}

/// Set or clear the close-on-exec bit of `fd`.
pub fn fd_set_cloexec(slot: usize, fd: u64, cloexec: bool) -> KernelResult<()> {
    let index = fd_index(fd)?;
    let mut tables = FD_TABLES.lock();
    let table = table_mut(&mut tables, slot)?;
    let entry = table
        .slots
        .get_mut(index)
        .and_then(|entry| entry.as_mut())
        .ok_or(KernelError::Abi(Errno::EBADF))?;
    entry.cloexec = cloexec;
    Ok(())
}

/// Status flags used by `fcntl(F_GETFL)`.
///
/// `O_NONBLOCK` is reported for pipe ends, PTY ends, eventfds and dynamic
/// character devices (evdev); regular files report the access mode they were
/// opened with and `O_PATH` descriptors add the `O_PATH` bit.
pub fn fd_status_flags(slot: usize, fd: u64) -> KernelResult<u32> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let nonblock = match &*entry {
        FdObject::PipeRead(end) => end.nonblock(),
        FdObject::PipeWrite(end) => end.nonblock(),
        FdObject::PipeDual(end) => end.nonblock(),
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.nonblock(),
        FdObject::Eventfd(eventfd) => eventfd.nonblock(),
        FdObject::Inotify(inotify) => inotify.nonblock(),
        FdObject::Signalfd(signalfd) => signalfd.nonblock(),
        FdObject::Timerfd(timerfd) => timerfd.nonblock(),
        FdObject::CharDevice(object) => object.nonblock,
        FdObject::Socket(socket) => socket.nonblock(),
        FdObject::Console { nonblock, .. } => *nonblock,
        FdObject::File(file) => file.nonblock(),
        _ => false,
    };
    // Report the access mode of the open file description. glibc's
    // `fdopen("w")` refuses an `O_WRONLY` descriptor whose `F_GETFL` claims
    // `O_RDONLY` with `EINVAL`, so pipes, PTYs and character devices must
    // expose the direction they were created or opened with.
    let mut flags = match &*entry {
        FdObject::File(file) => file.access_flags(),
        FdObject::PipeRead(_) => OpenFlags::RDONLY.bits(),
        FdObject::PipeWrite(_) => OpenFlags::WRONLY.bits(),
        FdObject::PipeDual(_) | FdObject::PtyMaster(_) | FdObject::PtySlave(_) => {
            OpenFlags::RDWR.bits()
        }
        FdObject::Console { read, write, .. } => match (*read, *write) {
            (true, true) => OpenFlags::RDWR.bits(),
            (false, true) => OpenFlags::WRONLY.bits(),
            _ => OpenFlags::RDONLY.bits(),
        },
        FdObject::CharDevice(object) => match (object.read, object.write) {
            (true, true) => OpenFlags::RDWR.bits(),
            (false, true) => OpenFlags::WRONLY.bits(),
            _ => OpenFlags::RDONLY.bits(),
        },
        _ => 0,
    };
    if nonblock {
        flags |= OpenFlags::NONBLOCK.bits();
    }
    if matches!(&*entry, FdObject::File(file) if file.path_only()) {
        flags |= OpenFlags::PATH.bits();
    }
    Ok(flags)
}

/// Apply the subset of `fcntl(F_SETFL)` modelled by this kernel.
///
/// `O_NONBLOCK` is stored on pipe ends, PTY ends, eventfds and dynamic
/// character devices; console and file descriptors keep their previous no-op
/// behaviour.
pub fn fd_set_status_flags(slot: usize, fd: u64, flags: u32) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    let nonblock = flags & OpenFlags::NONBLOCK.bits() != 0;
    match &mut *entry {
        FdObject::PipeRead(end) => end.set_nonblock(nonblock),
        FdObject::PipeWrite(end) => end.set_nonblock(nonblock),
        FdObject::PipeDual(end) => end.set_nonblock(nonblock),
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.set_nonblock(nonblock),
        FdObject::Eventfd(eventfd) => eventfd.set_nonblock(nonblock),
        FdObject::Inotify(inotify) => inotify.set_nonblock(nonblock),
        FdObject::Signalfd(signalfd) => signalfd.set_nonblock(nonblock),
        FdObject::Timerfd(timerfd) => timerfd.set_nonblock(nonblock),
        FdObject::CharDevice(object) => object.nonblock = nonblock,
        FdObject::Socket(socket) => socket.set_nonblock(nonblock),
        FdObject::Console { nonblock: flag, .. } => *flag = nonblock,
        FdObject::File(file) => file.set_nonblock(nonblock),
        _ => {}
    }
    Ok(())
}

/// True when `fd` has `O_NONBLOCK` set.
pub fn fd_is_nonblock(slot: usize, fd: u64) -> Option<bool> {
    fd_status_flags(slot, fd)
        .ok()
        .map(|flags| flags & OpenFlags::NONBLOCK.bits() != 0)
}

/// Console classification of `fd`: `Some(false)` for files and pipes, `None`
/// if closed.
pub fn fd_is_console(slot: usize, fd: u64) -> Option<bool> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    Some(matches!(&*entry, FdObject::Console { .. }))
}

/// TTY classification of `fd`: `Some(false)` for regular files and pipes,
/// `None` if closed.
///
/// Besides the three console descriptors, an opened devtmpfs `console`/`tty`
/// node is a terminal too regardless of its current permission bits. That is
/// what lets `/dev/ttyS0` and `F_DUPFD` duplicates answer `TCGETS` and
/// `TIOCGPGRP` after udev changes their mode and group.
pub fn fd_is_tty(slot: usize, fd: u64) -> Option<bool> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    Some(match &*entry {
        FdObject::Console { .. } => true,
        FdObject::PtyMaster(_) | FdObject::PtySlave(_) => true,
        FdObject::CharDevice(object) => object.device.is_tty(),
        FdObject::File(file) => is_devfs_console_file(file),
        FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Epoll(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::Socket(_)
        | FdObject::FsContext(_)
        | FdObject::Mount(_)
        | FdObject::Namespace(_)
        | FdObject::DmaBuf(_) => false,
    })
}

/// `(readable, writable)` readiness used by `poll`.
pub fn fd_access(slot: usize, fd: u64) -> Option<(bool, bool)> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Console { read, write, .. } => Some((*read, *write)),
        FdObject::CharDevice(object) => Some((object.read, object.write)),
        FdObject::File(file) => {
            if file.path_only() {
                Some((false, false))
            } else {
                Some((true, true))
            }
        }
        FdObject::PipeRead(_) => Some((true, false)),
        FdObject::PipeWrite(_) => Some((false, true)),
        FdObject::PipeDual(_) => Some((true, true)),
        FdObject::Epoll(_) => Some((false, false)),
        FdObject::Eventfd(_) => Some((true, true)),
        FdObject::Inotify(_) | FdObject::Signalfd(_) | FdObject::Timerfd(_) => Some((true, false)),
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => {
            Some((end.readable(), end.writable()))
        }
        FdObject::Socket(socket) => Some((socket.readable(), socket.writable())),
        FdObject::FsContext(_) | FdObject::Mount(_) | FdObject::Namespace(_) => {
            Some((false, false))
        }
        FdObject::DmaBuf(_) => Some((true, true)),
    }
}

/// Filesystem class of an open descriptor, used by `fstatfs`.
///
/// File descriptors carry the absolute path they were opened through when the
/// VFS knows it; every other object maps to the synthetic filesystem that
/// Linux reports for it (`pipefs`, `sockfs`, `anon_inodefs`, devtmpfs, devpts).
pub enum FdFsClass {
    /// A VFS file with its recorded absolute path, if known.
    File(Option<String>),
    /// The serial console, backed by devtmpfs.
    Console,
    /// A dynamic character device from devtmpfs.
    CharDevice,
    /// An anonymous pipe.
    Pipe,
    /// An epoll instance (anonymous inode).
    Epoll,
    /// An eventfd (anonymous inode).
    Eventfd,
    /// A signalfd (anonymous inode).
    Signalfd,
    /// A timerfd (anonymous inode).
    Timerfd,
    /// A pseudo-terminal endpoint (devpts).
    Pty,
    /// A UDP/TCP socket.
    Socket,
    /// A detached or attached mount descriptor (`fsmount(2)`).
    Mount,
    /// A filesystem context descriptor (`fsopen(2)`).
    FsContext,
    /// A mount namespace descriptor (`/proc/.../ns/mnt`).
    Namespace,
}

/// Classify `fd` for `fstatfs` without exposing the descriptor object.
pub fn fd_fs_class(slot: usize, fd: u64) -> KernelResult<FdFsClass> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    Ok(match &*entry {
        FdObject::File(file) => match file.path() {
            // Directory descriptors opened on a detached mount keep their
            // hidden path for internal resolution, but never expose it
            // through /proc or fs classification.
            Some(path) if crate::vfs::is_detached_mount_path(path) => FdFsClass::File(None),
            path => FdFsClass::File(path.map(String::from)),
        },
        FdObject::Console { .. } => FdFsClass::Console,
        FdObject::CharDevice(_) => FdFsClass::CharDevice,
        FdObject::PipeRead(_) | FdObject::PipeWrite(_) | FdObject::PipeDual(_) => FdFsClass::Pipe,
        FdObject::Epoll(_) => FdFsClass::Epoll,
        FdObject::Eventfd(_) => FdFsClass::Eventfd,
        // Inotify also lives on anon_inodefs; the class enum has no separate
        // variant and both report the same synthetic filesystem.
        FdObject::Inotify(_) | FdObject::Signalfd(_) => FdFsClass::Signalfd,
        FdObject::Timerfd(_) => FdFsClass::Timerfd,
        FdObject::PtyMaster(_) | FdObject::PtySlave(_) => FdFsClass::Pty,
        FdObject::Socket(_) => FdFsClass::Socket,
        FdObject::Mount(_) => FdFsClass::Mount,
        FdObject::FsContext(_) => FdFsClass::FsContext,
        FdObject::Namespace(_) => FdFsClass::Namespace,
        // dma-buf descriptors live on an anonymous inode file; the synthetic
        // class shares the anon_inodefs reporting of the other anon fds.
        FdObject::DmaBuf(_) => FdFsClass::Signalfd,
    })
}
