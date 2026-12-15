//! Descriptor operations and the slot-less wrappers used by the syscalls.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Mode, Off, seek};
use kernel_core::console::Console;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{CacheId, DirEntry, FileType, InodeRef, S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK};

use crate::net::{NetSocket, TcpSocket, UdpSocket, UnixSocket};
use crate::pty::{self, PtyEnd, PtyPath, PtySide};
use crate::signals::SIGPIPE;
use crate::vfs::Metadata;

use super::dirent::{dirent_record_len, dirent64_record_len, pack_dirent, pack_dirent64};
use super::fifo;
use super::pipe::{Pipe, PipeReadEnd, PipeWriteEnd};
use super::table::{
    CharObject, FD_TABLES, FdObject, FdSlot, FileObject, fd_index, fd_insert, fd_object, table_mut,
};

/// Initialize the descriptor table of process `slot`.
///
/// The previous contents are dropped after the table lock is released.
/// Descriptors 0, 1 and 2 become the console: stdin read-only, stdout and
/// stderr write-only. Returns `EINVAL` when `slot` is not a valid process slot.
pub fn fd_init(slot: usize) -> KernelResult<()> {
    super::signalfd::clear_queued_siginfo(slot);
    let removed = {
        let mut tables = FD_TABLES.lock();
        let table = table_mut(&mut tables, slot)?;
        let mut removed = Vec::new();
        for entry in &mut table.slots {
            if let Some(slot) = entry.take() {
                removed.push(slot);
            }
        }
        table.slots[0] = Some(FdSlot::console(true, false));
        table.slots[1] = Some(FdSlot::console(false, true));
        table.slots[2] = Some(FdSlot::console(false, true));
        removed
    };
    drop(removed);
    Ok(())
}

/// Clone the parent descriptor table into an empty child table.
///
/// The child slot must be empty. Every `Arc` and the close-on-exec bit are
/// copied, so parent and child share file offsets, pipe ends and console
/// objects. On error the child table is left untouched.
pub fn fd_copy(parent: usize, child: usize) -> KernelResult<()> {
    super::signalfd::clear_queued_siginfo(child);
    let mut tables = FD_TABLES.lock();
    if parent >= crate::process::MAX_PROCESSES || parent == child {
        return Err(KernelError::InvalidArgument);
    }
    if !tables
        .get(child)
        .ok_or(KernelError::InvalidArgument)?
        .is_empty()
    {
        return Err(KernelError::Busy);
    }
    // Clone directly into the child table instead of building a whole
    // `FdTable` temporary on the kernel stack.
    let (left, right) = tables.split_at_mut(parent.max(child));
    let (parent_table, child_table) = if parent < child {
        (&left[parent], &mut right[0])
    } else {
        (&right[0], &mut left[child])
    };
    for (destination, source) in child_table.slots.iter_mut().zip(parent_table.slots.iter()) {
        *destination = source.as_ref().map(|entry| FdSlot {
            object: Arc::clone(&entry.object),
            cloexec: entry.cloexec,
            token: entry.token,
        });
    }
    Ok(())
}

/// Close every descriptor of `slot`, including 0..=2. Invalid slots are
/// ignored so `exit` can call this unconditionally.
pub fn fd_close_all(slot: usize) {
    let (removed, had_socket) = {
        let mut tables = FD_TABLES.lock();
        let Some(table) = tables.get_mut(slot) else {
            return;
        };
        let mut removed = Vec::new();
        let mut had_socket = false;
        for entry in &mut table.slots {
            if let Some(slot) = entry.take() {
                had_socket |= matches!(&*slot.object.lock(), FdObject::Socket(_));
                removed.push(slot);
            }
        }
        (removed, had_socket)
    };
    drop(removed);
    if had_socket {
        crate::process::wake_net_waiters();
    }
}

/// Close only the descriptors marked close-on-exec, keeping the rest.
pub fn fd_close_cloexec(slot: usize) {
    let (removed, had_socket) = {
        let mut tables = FD_TABLES.lock();
        let Some(table) = tables.get_mut(slot) else {
            return;
        };
        let mut removed = Vec::new();
        let mut had_socket = false;
        for entry in &mut table.slots {
            if entry.as_ref().is_some_and(|slot| slot.cloexec)
                && let Some(slot) = entry.take()
            {
                had_socket |= matches!(&*slot.object.lock(), FdObject::Socket(_));
                removed.push(slot);
            }
        }
        (removed, had_socket)
    };
    drop(removed);
    if had_socket {
        crate::process::wake_net_waiters();
    }
}

/// Open `path` with `flags` and install it in the first free descriptor.
///
/// Linux numbers open files from the lowest free slot, including 0..=2 when
/// they were closed. `O_CLOEXEC` is recorded in the slot. A full table is
/// `EMFILE`; an invalid access mode is `EINVAL`.
///
/// `O_PATH` opens a pure reference: no read/write access is granted, the
/// character-device driver is not invoked and FIFO endpoints are not opened.
/// The descriptor keeps the absolute path so `*at` lookups and [`fd_dir_path`]
/// can resolve relative names against it. Only `O_DIRECTORY`, `O_NOFOLLOW` and
/// `O_CLOEXEC` may accompany it, like Linux.
pub fn fd_open(slot: usize, path: &str, flags: OpenFlags, mode: Mode) -> KernelResult<u64> {
    let access = flags.bits() & 0o3;
    if access == 0o3 {
        return Err(KernelError::InvalidArgument);
    }
    if flags.contains(OpenFlags::PATH) {
        const PATH_ALLOWED: u32 = OpenFlags::PATH.bits()
            | OpenFlags::DIRECTORY.bits()
            | OpenFlags::NOFOLLOW.bits()
            | OpenFlags::CLOEXEC.bits();
        if flags.bits() & !PATH_ALLOWED != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let cwd = crate::process::current_cwd();
        let absolute = kernel_fs::path::resolve_at(cwd.as_str(), path)?;
        let file = crate::vfs::open_file(&absolute, flags, mode)?;
        let key = super::flock::key_for_inode(file.inode_ref().as_ref(), Some(&absolute));
        let mut object = FileObject::new_path_only(alloc::boxed::Box::new(file), Some(absolute));
        object.set_flock_key(key);
        // A path-only descriptor never owns driver state: character devices
        // are referenced through their inode and named FIFOs stay unopened.
        return fd_insert(
            slot,
            FdObject::File(object),
            flags.contains(OpenFlags::CLOEXEC),
        );
    }
    // /dev/tty resolves to the controlling terminal of the current session
    // when one is installed; without a controlling PTY it keeps falling back
    // to the serial console node provided by devtmpfs.
    if path == "/dev/tty"
        && let Some(pair) = crate::process::current_tty()
    {
        return fd_insert(
            slot,
            FdObject::PtySlave(PtyEnd::slave(pair, flags)),
            flags.contains(OpenFlags::CLOEXEC),
        );
    }
    // PTY nodes are served by the descriptor layer, not by devtmpfs: opening
    // /dev/ptmx must allocate a fresh pair and /dev/pts/N needs the slave of an
    // existing unlocked pair. Character-device I/O through InodeFile cannot
    // express either operation.
    if let Some(node) = pty::classify_path(path) {
        let object = match node {
            PtyPath::Master => {
                let pair = pty::open_master()?;
                FdObject::PtyMaster(PtyEnd::master(pair, flags))
            }
            PtyPath::Slave(number) => {
                let pair = pty::open_slave(number)?;
                FdObject::PtySlave(PtyEnd::slave(pair, flags))
            }
        };
        return fd_insert(slot, object, flags.contains(OpenFlags::CLOEXEC));
    }
    let cwd = crate::process::current_cwd();
    let absolute = kernel_fs::path::resolve_at(cwd.as_str(), path)?;
    let file = crate::vfs::open_file(&absolute, flags, mode)?;
    // Un nodo de caracteres dinámico se abre a través del driver: el objeto
    // por descriptor conserva el estado por fichero (por ejemplo la tabla de
    // handles de DRM) y sirve `ioctl`, `poll` y `mmap` directamente.
    let object = if let Some(node) = file.inode_ref().char_device() {
        let device = match node.open()? {
            Some(device) => device,
            None => node,
        };
        let metadata = crate::vfs::metadata_for(&**file.inode_ref());
        let access = flags.bits() & 0o3;
        let key = super::flock::key_for_inode(&**file.inode_ref(), Some(&absolute));
        FdObject::CharDevice(CharObject {
            device,
            ino: metadata.ino,
            mode: metadata.mode,
            read: access != 0o1,
            write: access != 0,
            nonblock: flags.contains(OpenFlags::NONBLOCK),
            flock_key: Some(key),
            flock_owner: None,
        })
    // Un FIFO con nombre no se sirve con InodeFile: todas sus aperturas deben
    // compartir el mismo Pipe, y el inodo sólo aporta la identidad estable.
    } else if file.inode_ref().file_type() == FileType::Fifo {
        fifo::open(&**file.inode_ref(), flags)?
    } else {
        let key = super::flock::key_for_inode(&**file.inode_ref(), Some(&absolute));
        let mut object = FileObject::new_open(alloc::boxed::Box::new(file), Some(absolute), access);
        object.set_flock_key(key);
        FdObject::File(object)
    };
    fd_insert(slot, object, flags.contains(OpenFlags::CLOEXEC))
}

/// Stable lock key of a [`FileObject`], deriving it lazily for internal files.
fn file_flock_key(file: &FileObject) -> CacheId {
    file.flock_key()
        .unwrap_or_else(|| super::flock::key_for_inode(&**file.inode(), file.path()))
}

fn ensure_lock_owner(owner: &mut Option<u64>) -> u64 {
    if let Some(owner) = *owner {
        owner
    } else {
        let fresh = super::flock::new_owner();
        *owner = Some(fresh);
        fresh
    }
}

/// Resolve the flock identity `(inode key, open-file-description owner)`.
///
/// The owner is allocated lazily on the first flock request and stored in the
/// shared descriptor object, so `dup` and `fork` keep the same owner. Regular
/// files, dynamic character devices and named FIFOs are supported; inodes
/// without a filesystem id use the mount-based key derived by
/// [`super::flock::key_for_inode`]. Other descriptor classes return `EINVAL`.
pub fn fd_flock_target(slot: usize, fd: u64) -> KernelResult<(CacheId, u64)> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::File(file) => {
            let key = file_flock_key(file);
            let owner = ensure_lock_owner(&mut file.flock_owner);
            Ok((key, owner))
        }
        FdObject::CharDevice(object) => {
            let key = object.flock_key.ok_or(KernelError::Abi(Errno::EINVAL))?;
            let owner = ensure_lock_owner(&mut object.flock_owner);
            Ok((key, owner))
        }
        FdObject::PipeRead(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            Ok((key, end.ensure_flock_owner()))
        }
        FdObject::PipeWrite(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            Ok((key, end.ensure_flock_owner()))
        }
        FdObject::PipeDual(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            Ok((key, end.ensure_flock_owner()))
        }
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Release the flock of `fd` and detach its owner token.
pub fn fd_flock_unlock(slot: usize, fd: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    let (key, owner) = match &mut *entry {
        FdObject::File(file) => {
            let key = file_flock_key(file);
            (key, file.flock_owner.take())
        }
        FdObject::CharDevice(object) => {
            let key = object.flock_key.ok_or(KernelError::Abi(Errno::EINVAL))?;
            (key, object.flock_owner.take())
        }
        FdObject::PipeRead(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            (key, end.take_flock_owner())
        }
        FdObject::PipeWrite(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            (key, end.take_flock_owner())
        }
        FdObject::PipeDual(end) => {
            let key = end.flock_key().ok_or(KernelError::Abi(Errno::EINVAL))?;
            (key, end.take_flock_owner())
        }
        _ => return Err(KernelError::Abi(Errno::EINVAL)),
    };
    drop(entry);
    if let Some(owner) = owner {
        super::flock::unlock(key, owner);
    }
    Ok(())
}

/// Absolute path of the directory behind `fd`.
///
/// Returns `EBADF` for a missing or closed descriptor and `ENOTDIR` when the
/// object is not a file or its inode is not a directory. `O_PATH` directory
/// descriptors carry the same recorded path as regular read-only ones, so
/// `mkdirat`/`openat` can resolve relative names against them. `None` is
/// reserved for internal test files created without a path, which the `*at`
/// resolver reports as `EINVAL`.
pub fn fd_dir_path(slot: usize, fd: u64) -> KernelResult<Option<String>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => {
            if !file.inode().file_type().is_dir() {
                return Err(KernelError::Abi(Errno::ENOTDIR));
            }
            Ok(file.path().map(String::from))
        }
        FdObject::Mount(mount) => Ok(Some(String::from(mount.path()))),
        _ => Err(KernelError::Abi(Errno::ENOTDIR)),
    }
}

/// Create an anonymous pipe in `slot` and install both ends.
///
/// The read end takes the lowest free descriptor and the write end the next
/// one, matching Linux. A partially installed pipe is rolled back on `EMFILE`.
/// `cloexec` is recorded on both slots and `nonblock` on both open ends.
pub fn fd_pipe(slot: usize, nonblock: bool, cloexec: bool) -> KernelResult<(u64, u64)> {
    let (read, write) = Pipe::create(nonblock);
    let read_fd = fd_insert(slot, FdObject::PipeRead(read), cloexec)?;
    match fd_insert(slot, FdObject::PipeWrite(write), cloexec) {
        Ok(write_fd) => Ok((read_fd, write_fd)),
        Err(error) => {
            let _ = fd_close(slot, read_fd);
            Err(error)
        }
    }
}

/// Install an anonymous `memfd_create(2)` file in the descriptor table.
///
/// The file is a private tmpfs inode that is never linked into a mount; the
/// descriptor owns the only reference. It supports read/write/seek/truncate
/// like a regular file, which is the surface systemd uses for its serialization
/// memfds. `cloexec` mirrors `MFD_CLOEXEC`.
pub fn fd_memfd_alloc(slot: usize, cloexec: bool, allow_sealing: bool) -> KernelResult<u64> {
    let filesystem = kernel_fs::Tmpfs::new();
    let inode = filesystem
        .root()
        .create("memfd", Mode::new(S_IFREG | 0o600))?;
    let file = kernel_fs::vfs::InodeFile::new(inode, OpenFlags::RDWR);
    fd_insert(
        slot,
        FdObject::File(FileObject::new_memfd(
            alloc::boxed::Box::new(file),
            OpenFlags::RDWR.bits(),
            allow_sealing,
        )),
        cloexec,
    )
}

/// Truncate a regular file descriptor to `size` bytes.
///
/// `O_PATH` references are `EBADF`; non-file descriptors are `EINVAL`, which is
/// what `memfd_create` callers (systemd serialization) expect from a file-only
/// operation.
pub fn fd_truncate(slot: usize, fd: u64, size: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let FdObject::File(file) = &*entry else {
        return Err(KernelError::Abi(Errno::EINVAL));
    };
    if file.path_only() {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    let current = file.inode().size();
    if size > current && file.seals() & super::table::F_SEAL_GROW != 0 {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if size < current && file.seals() & super::table::F_SEAL_SHRINK != 0 {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    file.inode().truncate(size)
}

/// `fallocate(fd, mode, offset, len)` for regular VFS files.
///
/// The in-memory filesystems allocate on demand, so mode 0 only extends the
/// file to `offset + len` with zeroed bytes when that is larger than the
/// current size. `FALLOC_FL_KEEP_SIZE` is accepted as a validated no-op; any
/// other mode is `EOPNOTSUPP`. Read-only, path-only and non-file descriptors
/// return `EBADF`.
pub fn fd_fallocate(slot: usize, fd: u64, mode: u32, offset: u64, len: u64) -> KernelResult<()> {
    const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
    if mode & !FALLOC_FL_KEEP_SIZE != 0 {
        return Err(KernelError::Abi(Errno::EOPNOTSUPP));
    }
    let end = offset
        .checked_add(len)
        .ok_or(KernelError::Abi(Errno::EFBIG))?;
    if end > i64::MAX as u64 {
        return Err(KernelError::Abi(Errno::EFBIG));
    }
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    let FdObject::File(file) = &mut *entry else {
        return Err(KernelError::Abi(Errno::EBADF));
    };
    if file.path_only() || file.access_flags() == 0 {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    if file.inode().file_type() != FileType::File {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    if mode & FALLOC_FL_KEEP_SIZE != 0 {
        return Ok(());
    }
    if end > file.inode().size() {
        let path = file.path().map(String::from);
        file.inode().truncate(end)?;
        drop(entry);
        if let Some(path) = path {
            super::inotify::notify_modify(&path);
        }
    }
    Ok(())
}

/// Add `F_SEAL_*` bits to a memfd descriptor.
pub fn fd_add_seals(slot: usize, fd: u64, mask: u32) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::File(file) => file.add_seals(mask).map_err(KernelError::Abi),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Read the applied `F_SEAL_*` mask of a memfd descriptor.
pub fn fd_get_seals(slot: usize, fd: u64) -> KernelResult<u32> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => Ok(file.seals()),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Instala un socket UDP nuevo en el primer descriptor libre de `slot`.
pub fn fd_socket_alloc(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Udp(UdpSocket::new()))),
        cloexec,
    )
}

/// Instala un socket TCP cliente nuevo en el primer descriptor libre.
pub fn fd_tcp_socket_alloc(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Tcp(TcpSocket::new()))),
        cloexec,
    )
}

/// Instala un socket `AF_UNIX` nuevo (`SOCK_STREAM` o `SOCK_DGRAM`).
///
/// `nonblock` reflects `SOCK_NONBLOCK` at creation; `cloexec` is the slot's
/// close-on-exec bit. The socket starts unbound and unconnected.
pub fn fd_unix_socket_alloc(
    slot: usize,
    kind: crate::net::UnixSocketType,
    nonblock: bool,
    cloexec: bool,
) -> KernelResult<u64> {
    let socket = UnixSocket::new(kind);
    socket.set_nonblock(nonblock);
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Unix(socket))),
        cloexec,
    )
}

/// Clona el socket (UDP o TCP) que hay detrás de `fd`.
///
/// Un descriptor cerrado o fuera de rango conserva el `EBADF` de
/// [`fd_object`]; un descriptor abierto que no es un socket devuelve
/// `ENOTSOCK`.
pub fn fd_socket(slot: usize, fd: u64) -> KernelResult<Arc<NetSocket>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Socket(socket) => Ok(Arc::clone(socket)),
        _ => Err(KernelError::Abi(Errno::ENOTSOCK)),
    }
}

/// Close `fd`. Console and pipe descriptors may be closed like any other.
pub fn fd_close(slot: usize, fd: u64) -> KernelResult<()> {
    let index = fd_index(fd)?;
    let removed = {
        let mut tables = FD_TABLES.lock();
        let table = table_mut(&mut tables, slot)?;
        table
            .slots
            .get_mut(index)
            .and_then(|entry| entry.take())
            .ok_or(KernelError::Abi(Errno::EBADF))?
    };
    // Closing one socketpair endpoint must wake a blocked reader or acceptor
    // on the peer. The wake takes `PROCESSES`, so it runs only after the
    // descriptor table and object locks are gone. A writable regular file that
    // loses its last description also emits `IN_CLOSE_WRITE`.
    let (socket, close_write) = {
        let entry = removed.object.lock();
        let socket = matches!(&*entry, FdObject::Socket(_));
        let close_write = match &*entry {
            FdObject::File(file) if !file.path_only() && file.access_flags() != 0 => (
                Arc::strong_count(&removed.object) == 1,
                file.path().map(String::from),
            ),
            _ => (false, None),
        };
        (socket, close_write)
    };
    // The end `Drop` may wake waiters through `PROCESSES`; never run it under
    // the descriptor table lock.
    drop(removed);
    if socket {
        crate::process::wake_net_waiters();
    }
    if let (true, Some(path)) = close_write {
        super::inotify::notify_close_write(&path);
    }
    Ok(())
}

/// True when `fd` names an open descriptor, console and pipes included.
pub fn fd_is_open(slot: usize, fd: u64) -> bool {
    fd_object(slot, fd).is_ok()
}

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
        | FdObject::FsContext(_) => return Err(KernelError::Abi(Errno::EINVAL)),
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
fn is_devfs_console_file(file: &FileObject) -> bool {
    file.inode().file_type() == FileType::CharDevice
        && file.path().is_some_and(|path| {
            ["console", "tty", "tty1", "ttyS0"].iter().any(|name| {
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
fn blocking_char_read(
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

/// Requested read length from which the page cache is bypassed.
///
/// Large reads go straight to [`kernel_fs::vfs::Inode::read`], which still
/// benefits from the filesystem block cache, read-ahead and bulk DMA, instead
/// of evicting hot pages and filling the page cache with streaming data.
pub const LARGE_READ_BYPASS: usize = 128 * 1024;

/// Read regular file bytes through the page cache in 4 KiB pages.
///
/// Only `min(buffer.len(), size - offset)` bytes are requested; a page that
/// starts beyond EOF is never fetched. Requests of at least
/// [`LARGE_READ_BYPASS`] bytes are read directly from the inode without
/// inserting pages, while respecting EOF, partial reads and signed `off_t`
/// bounds. Errors from the underlying [`kernel_fs::vfs::Inode::read`]
/// propagate unchanged.
fn read_paged(
    inode: &InodeRef,
    id: CacheId,
    offset: u64,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let size = inode.size();
    if offset >= size {
        return Ok(0);
    }
    let requested = u64::try_from(buffer.len()).map_err(|_| KernelError::InvalidArgument)?;
    let count = usize::try_from(core::cmp::min(size - offset, requested))
        .map_err(|_| KernelError::InvalidArgument)?;
    if buffer.len() >= LARGE_READ_BYPASS {
        let count64 = u64::try_from(count).map_err(|_| KernelError::InvalidArgument)?;
        let end = offset
            .checked_add(count64)
            .ok_or(KernelError::InvalidArgument)?;
        if offset > i64::MAX as u64 || end > i64::MAX as u64 {
            return Err(KernelError::InvalidArgument);
        }
        let destination = buffer
            .get_mut(..count)
            .ok_or(KernelError::InvalidArgument)?;
        let read = inode.read(offset, destination)?;
        if read > count {
            return Err(KernelError::Corrupted);
        }
        return Ok(read);
    }
    let mut done = 0usize;
    let mut position = offset;
    while done < count {
        let page_index = position / crate::page_cache::PAGE as u64;
        let within = (position % crate::page_cache::PAGE as u64) as usize;
        let take = core::cmp::min(crate::page_cache::PAGE - within, count - done);
        let page = crate::page_cache::read_page(id, inode, page_index)?;
        let source = page
            .as_slice()
            .get(within..within + take)
            .ok_or(KernelError::Corrupted)?;
        let destination = buffer
            .get_mut(done..done + take)
            .ok_or(KernelError::InvalidArgument)?;
        destination.copy_from_slice(source);
        done += take;
        position = position
            .checked_add(take as u64)
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(done)
}

/// Read bytes from an open [`FileObject`].
///
/// Regular files with a cache identity use the read-through page cache for
/// small requests and read directly from the inode for requests of at least
/// [`LARGE_READ_BYPASS`] bytes; both advance the file cursor by the returned
/// count. Write-only descriptors, inodes without a cache id, directories,
/// symlinks and character/device inodes keep the generic
/// [`kernel_fs::vfs::File::read`] path.
fn read_file(file: &mut FileObject, buffer: &mut [u8]) -> KernelResult<usize> {
    if file.access_flags() & 0o3 == 0o1 {
        return file.read(buffer);
    }
    let inode = Arc::clone(file.inode());
    if inode.file_type() == FileType::File
        && let Some(id) = inode.cache_id()
    {
        let offset = file.offset();
        let length = u64::try_from(buffer.len()).map_err(|_| KernelError::InvalidArgument)?;
        let end = offset.checked_add(length);
        if offset <= i64::MAX as u64 && end.is_some_and(|end| end <= i64::MAX as u64) {
            let read = read_paged(&inode, id, offset, buffer)?;
            if read > 0 {
                let next = offset
                    .checked_add(read as u64)
                    .ok_or(KernelError::InvalidArgument)?;
                let next_off = i64::try_from(next).map_err(|_| KernelError::InvalidArgument)?;
                file.seek(Off::new(next_off), seek::SET)?;
            }
            return Ok(read);
        }
    }
    file.read(buffer)
}

/// Read from `fd` respecting the console direction flags.
///
/// Pipes are tried once: `WouldBlock` means the buffer is empty and a writer
/// still exists. The syscall layer turns that into `EAGAIN` or a blocking
/// [`crate::process::Pending::PipeRead`]; non-syscall callers that cannot sleep
/// see `EAGAIN`.
pub fn fd_read(slot: usize, fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::Console { read: true, .. } => crate::syscall::console_read(buffer),
        FdObject::Console { .. } => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            read_file(file, buffer)
        }
        FdObject::CharDevice(object) => {
            if !object.read {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let device = Arc::clone(&object.device);
            let nonblock = object.nonblock;
            drop(entry);
            if device.is_tty() {
                return match crate::syscall::console_read(buffer) {
                    Ok(read) => Ok(read),
                    Err(KernelError::WouldBlock) if nonblock => {
                        Err(KernelError::Abi(Errno::EAGAIN))
                    }
                    Err(error) => Err(error),
                };
            }
            if nonblock {
                device.read(0, buffer)
            } else {
                blocking_char_read(device.as_ref(), buffer)
            }
        }
        FdObject::PipeRead(end) => {
            let end = Arc::clone(end);
            drop(entry);
            end.read(buffer)
        }
        FdObject::PipeDual(end) => {
            let end = end.clone_read();
            drop(entry);
            end.read(buffer)
        }
        FdObject::PipeWrite(_) => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::Epoll(_) => Err(KernelError::Abi(Errno::EINVAL)),
        FdObject::Eventfd(eventfd) => {
            let eventfd = Arc::clone(eventfd);
            drop(entry);
            eventfd.read(buffer)
        }
        FdObject::Inotify(inotify) => {
            let inotify = Arc::clone(inotify);
            drop(entry);
            inotify.read(buffer)
        }
        FdObject::Signalfd(signalfd) => {
            let signalfd = Arc::clone(signalfd);
            drop(entry);
            signalfd.read(slot, buffer)
        }
        FdObject::Timerfd(timerfd) => {
            let timerfd = Arc::clone(timerfd);
            drop(entry);
            timerfd.read(buffer)
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.read(buffer),
        FdObject::Socket(socket) => {
            let socket = Arc::clone(socket);
            drop(entry);
            socket.read(buffer)
        }
        FdObject::FsContext(_) | FdObject::Mount(_) => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Read from `fd` at an explicit offset without moving the descriptor cursor.
///
/// Only regular files support positional reads. Regular files with a cache id
/// use the same page-cache path as [`read_file`], including the large-read
/// bypass. Console and pipe descriptors are streams and report `ESPIPE`;
/// epoll descriptors are not readable files and report `EINVAL`. Invalid slots
/// and closed descriptors keep the errors from [`fd_object`], so a missing
/// descriptor stays `EBADF`.
pub fn fd_pread(slot: usize, fd: u64, buffer: &mut [u8], offset: u64) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let inode = file.inode();
            if inode.file_type() == FileType::File
                && let Some(id) = inode.cache_id()
            {
                return read_paged(inode, id, offset, buffer);
            }
            inode.read(offset, buffer)
        }
        FdObject::CharDevice(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Console { .. }
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Epoll(_) | FdObject::FsContext(_) | FdObject::Mount(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
    }
}

/// Write to `fd` at an explicit offset without moving the descriptor cursor.
///
/// Only regular files support positional writes. Console, pipe and other
/// stream descriptors report `ESPIPE`; epoll and mount objects report
/// `EINVAL`; invalid slots and closed descriptors keep the errors from
/// [`fd_object`]. The caller must hold a writable descriptor or the request
/// fails with `EBADF`.
pub fn fd_pwrite(slot: usize, fd: u64, data: &[u8], offset: u64) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => {
            if file.path_only() || file.access_flags() == 0 {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            if file.seals() & super::table::F_SEAL_WRITE != 0 {
                return Err(KernelError::Abi(Errno::EPERM));
            }
            let path = file.path().map(String::from);
            let result = file.inode().write(offset, data);
            drop(entry);
            if let Ok(written) = &result
                && *written > 0
                && let Some(path) = path
            {
                super::inotify::notify_modify(&path);
            }
            result
        }
        FdObject::CharDevice(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Console { .. }
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Epoll(_) | FdObject::FsContext(_) | FdObject::Mount(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
    }
}

/// Deliver `SIGPIPE` after a pipe write failed with `EPIPE`.
fn pipe_write_result(result: KernelResult<usize>) -> KernelResult<usize> {
    if matches!(result, Err(KernelError::Abi(Errno::EPIPE))) {
        let pid = crate::process::current_pid();
        if let Ok(pid) = i64::try_from(pid) {
            let _ = crate::process::send_signal(pid, SIGPIPE);
        }
    }
    result
}

/// Write to `fd` respecting the console direction flags.
///
/// A pipe write that fails with `EPIPE` also queues `SIGPIPE` for the current
/// process, as Linux does. The signal is queued after the pipe lock is released
/// and delivered by the syscall-exit hook.
pub fn fd_write(slot: usize, fd: u64, data: &[u8]) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    // Regular-file writes emit `IN_MODIFY` after the data was accepted. The
    // path is cloned before the object lock is released so the notification
    // runs outside the descriptor state.
    if let FdObject::File(file) = &mut *entry {
        if file.path_only() {
            return Err(KernelError::Abi(Errno::EBADF));
        }
        if file.seals() & super::table::F_SEAL_WRITE != 0 {
            return Err(KernelError::Abi(Errno::EPERM));
        }
        let path = file.path().map(String::from);
        let result = file.write(data);
        drop(entry);
        if let Ok(written) = &result
            && *written > 0
            && let Some(path) = path
        {
            super::inotify::notify_modify(&path);
        }
        return result;
    }
    match &mut *entry {
        FdObject::Console { write: true, .. } => {
            crate::console::EARLY_CONSOLE.write(data);
            Ok(data.len())
        }
        FdObject::Console { .. } => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            if file.seals() & super::table::F_SEAL_WRITE != 0 {
                return Err(KernelError::Abi(Errno::EPERM));
            }
            file.write(data)
        }
        FdObject::CharDevice(object) => {
            if !object.write {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let device = Arc::clone(&object.device);
            drop(entry);
            device.write(0, data)
        }
        FdObject::PipeWrite(end) => {
            let end = Arc::clone(end);
            drop(entry);
            pipe_write_result(end.write(data))
        }
        FdObject::PipeDual(end) => {
            let end = end.clone_write();
            drop(entry);
            pipe_write_result(end.write(data))
        }
        FdObject::PipeRead(_) => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::Epoll(_) => Err(KernelError::Abi(Errno::EINVAL)),
        FdObject::Eventfd(eventfd) => {
            let eventfd = Arc::clone(eventfd);
            drop(entry);
            eventfd.write(data)
        }
        FdObject::Inotify(_) | FdObject::Signalfd(_) | FdObject::Timerfd(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.write(data),
        FdObject::Socket(socket) => {
            let socket = Arc::clone(socket);
            drop(entry);
            socket.write(data)
        }
        FdObject::FsContext(_) | FdObject::Mount(_) => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Reposition a file descriptor. Console, pipe and PTY descriptors report
/// `ESPIPE`.
pub fn fd_lseek(slot: usize, fd: u64, offset: i64, whence: i32) -> KernelResult<u64> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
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
        | FdObject::Mount(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            file.seek(Off::new(offset), whence)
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
        FdObject::Inotify(_) | FdObject::Signalfd(_) | FdObject::Timerfd(_) => Ok(Metadata {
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
    let table = tables.get(slot).ok_or(KernelError::InvalidArgument)?;
    table
        .slots
        .get(index)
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
        _ => false,
    };
    // Regular files report the mode they were opened with. glibc's
    // `fdopen("w")` refuses an `O_WRONLY` descriptor whose `F_GETFL` claims
    // `O_RDONLY` with `EINVAL`.
    let mut flags = match &*entry {
        FdObject::File(file) => file.access_flags(),
        FdObject::PipeDual(_) => OpenFlags::RDWR.bits(),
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
        _ => {}
    }
    Ok(())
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
        | FdObject::Mount(_) => false,
    })
}

/// `(readable, writable)` readiness used by `poll`.
pub fn fd_access(slot: usize, fd: u64) -> Option<(bool, bool)> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Console { read, write } => Some((*read, *write)),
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
        FdObject::FsContext(_) | FdObject::Mount(_) => Some((false, false)),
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
    })
}
