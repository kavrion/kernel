//! File-oriented descriptors: memfd, truncate, fallocate and seals.

use alloc::string::String;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::KernelResult;
use kernel_fs::vfs::{FileType, S_IFREG};

use super::super::table::{FdObject, FileObject, fd_insert, fd_object};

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
    crate::vfs::assign_new_inode_owner(inode.as_ref())?;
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
/// `O_PATH` references are `EBADF`; non-file and non-regular descriptors are
/// `EINVAL`, and read-only descriptors are `EINVAL` as in Linux
/// (`do_sys_ftruncate` checks `FMODE_WRITE`, not the inode mode bits again).
/// Permission was enforced at open time, so a descriptor opened writable keeps
/// working after `fchmod(fd, 0)` (the shm-pair pattern used by Wayland
/// compositors and Mesa).
pub fn fd_truncate(slot: usize, fd: u64, size: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let FdObject::File(file) = &*entry else {
        return Err(KernelError::Abi(Errno::EINVAL));
    };
    if file.path_only() {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    if file.access_flags() & 0o3 == 0 || file.inode().file_type() != FileType::File {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let current = file.inode().size();
    if size > current && file.seals() & super::super::table::F_SEAL_GROW != 0 {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if size < current && file.seals() & super::super::table::F_SEAL_SHRINK != 0 {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    let path = file.path().map(String::from);
    let inode = Arc::clone(file.inode());
    let result = file.inode().truncate(size);
    drop(entry);
    if result.is_ok()
        && let Some(path) = path
    {
        let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
        super::super::inotify::notify_modify_inode(&path, identity);
    }
    result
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
        let inode = Arc::clone(file.inode());
        file.inode().truncate(end)?;
        drop(entry);
        if let Some(path) = path {
            let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
            super::super::inotify::notify_modify_inode(&path, identity);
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
