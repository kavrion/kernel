//! Opening descriptors, directory paths and flock identities.

use alloc::string::String;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{CacheId, FileType};

use crate::pty::{self, PtyEnd};

use super::super::fifo;
use super::super::table::{CharObject, FdObject, FileObject, fd_insert, fd_object};
use super::install_pty;

/// Parse a logical path naming an open descriptor (`/proc/self/fd/N`,
/// `/dev/fd/N`, `/dev/stdin|stdout|stderr` or `/proc/<current-pid>/fd/N`).
pub(crate) fn parse_proc_fd_path(logical: &str, _current_pid: u64) -> Option<u64> {
    match logical {
        "/dev/stdin" => return Some(0),
        "/dev/stdout" => return Some(1),
        "/dev/stderr" => return Some(2),
        _ => {}
    }
    let rest = logical.strip_prefix("/dev/fd/")?;
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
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
        if let Some(result) = crate::vfs::namespace_magic_ref(&absolute) {
            let reference = result?;
            return fd_insert(
                slot,
                FdObject::Namespace(crate::fd::NamespaceFd::new(reference)),
                flags.contains(OpenFlags::CLOEXEC),
            );
        }
        let file = crate::vfs::open_file(&absolute, flags, mode)?;
        let key = super::super::flock::key_for_inode(file.inode_ref().as_ref(), Some(&absolute));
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
    // Systemd runs after the initramfs chroot, so syscalls arrive with
    // canonical global paths such as `/mnt/dev/ptmx`. Match PTY nodes relative
    // to the process's logical root as well as the root `/` used by early boot
    // and host tests.
    let fs_root = crate::process::current_fs_root();
    let dev_path = pty::dev_path_in_root(fs_root.as_str(), path);
    // /dev/tty resolves to the controlling terminal of the current session
    // when one is installed; without a controlling PTY it keeps falling back
    // to the serial console node provided by devtmpfs.
    if dev_path == Some("/dev/tty")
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
    if let Some(node) = dev_path.and_then(pty::classify_path) {
        return install_pty(slot, node, flags);
    }
    let cwd = crate::process::current_cwd();
    let absolute = kernel_fs::path::resolve_at(cwd.as_str(), path)?;
    if let Some(result) = crate::vfs::namespace_magic_ref(&absolute) {
        let reference = result?;
        if access == 0o1 {
            return Err(KernelError::Abi(Errno::EACCES));
        }
        return fd_insert(
            slot,
            FdObject::Namespace(crate::fd::NamespaceFd::new(reference)),
            flags.contains(OpenFlags::CLOEXEC),
        );
    }
    let logical = crate::vfs::root_relative_global(fs_root.as_str(), &absolute)
        .unwrap_or_else(|_| absolute.clone());
    if let Some(target_fd) = parse_proc_fd_path(&logical, crate::process::current_pid()) {
        if !crate::fd::fd_is_open(slot, target_fd) {
            return Err(KernelError::Abi(Errno::ENOENT));
        }
        return super::super::dup::fd_dup_min(
            slot,
            target_fd,
            0,
            flags.contains(OpenFlags::CLOEXEC),
        );
    }
    let file = crate::vfs::open_file(&absolute, flags, mode)?;
    // Un nodo de caracteres dinámico se abre a través del driver: el objeto
    // por descriptor conserva el estado por fichero (por ejemplo la tabla de
    // handles de DRM) y sirve `ioctl`, `poll` y `mmap` directamente.
    let object = if let Some(node) = file.inode_ref().char_device() {
        let device = match node.open()? {
            Some(device) => device,
            None => node,
        };
        let mut metadata = crate::vfs::metadata_for(&**file.inode_ref());
        crate::vfs::apply_devfs_rdev(&mut metadata, &absolute);
        let access = flags.bits() & 0o3;
        let key = super::super::flock::key_for_inode(&**file.inode_ref(), Some(&absolute));
        FdObject::CharDevice(CharObject {
            device,
            ino: metadata.ino,
            mode: metadata.mode,
            rdev: metadata.rdev,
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
    } else if file.inode_ref().file_type() == FileType::Socket {
        return Err(KernelError::Abi(Errno::ENXIO));
    } else {
        let key = super::super::flock::key_for_inode(&**file.inode_ref(), Some(&absolute));
        let mut object = FileObject::new_open(alloc::boxed::Box::new(file), Some(absolute), access);
        object.set_nonblock(flags.contains(OpenFlags::NONBLOCK));
        object.set_flock_key(key);
        FdObject::File(object)
    };
    fd_insert(slot, object, flags.contains(OpenFlags::CLOEXEC))
}

/// Stable lock key of a [`FileObject`], deriving it lazily for internal files.
fn file_flock_key(file: &FileObject) -> CacheId {
    file.flock_key()
        .unwrap_or_else(|| super::super::flock::key_for_inode(&**file.inode(), file.path()))
}

fn ensure_lock_owner(owner: &mut Option<u64>) -> u64 {
    if let Some(owner) = *owner {
        owner
    } else {
        let fresh = super::super::flock::new_owner();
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
/// [`super::super::flock::key_for_inode`]. Other descriptor classes return `EINVAL`.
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
        super::super::flock::unlock(key, owner);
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
        FdObject::Mount(mount) => {
            if mount.path().is_empty() {
                Err(KernelError::Abi(Errno::EINVAL))
            } else {
                Ok(Some(String::from(mount.path())))
            }
        }
        FdObject::Namespace(_) => Err(KernelError::Abi(Errno::ENOTDIR)),
        _ => Err(KernelError::Abi(Errno::ENOTDIR)),
    }
}

/// Recorded absolute path behind `fd` for any file or mount descriptor.
pub fn fd_recorded_path(slot: usize, fd: u64) -> KernelResult<Option<String>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => Ok(file.path().map(String::from)),
        FdObject::Mount(mount) => {
            if mount.path().is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from(mount.path())))
            }
        }
        _ => Ok(None),
    }
}
