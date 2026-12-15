//! Filesystem, path and metadata syscalls.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::{OpenFlags, StatxMask};
use kernel_abi::statfs as magic;
use kernel_abi::structs::{Fsid, Stat, Statfs, Statx, StatxTimestamp, Timespec};
use kernel_abi::types::{Mode, at, seek};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{MountFlags, MountPoint};
use kernel_fs::path::{MAX_PATH_LEN, resolve_at};
use kernel_fs::vfs::{S_IFDIR, S_IFMT};

use crate::vfs::Metadata;

use super::io::{iovec_count, read_iovec, validate_iovecs};
use super::user::{read_user, user_cstr, user_slice, user_slice_mut, write_user};

/// Linux `CGROUP2_SUPER_MAGIC`, reported for a mounted `cgroup2` hierarchy.
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

/// Maximum `mount(2)` data length copied from userland (one page, like Linux).
const MAX_MOUNT_DATA: usize = 4096;

/// Decode a Linux `dirfd` argument.
///
/// glibc passes `AT_FDCWD` (-100) as a 32-bit value in a 64-bit register, so
/// the upper half is zero. Linux syscalls receive an `int`; emulate the same
/// sign extension before comparing or using the low 32 bits as an fd.
pub(super) fn decode_dirfd(value: u64) -> i64 {
    i64::from(value as u32 as i32)
}

/// Resolve a user path against the current working directory and root.
///
/// With the default root `/` this keeps the historical lexical behavior, so
/// early-boot callers and host tests never need a mounted VFS. Inside a
/// `chroot` the path is anchored at the process root with
/// [`crate::vfs::resolve_root_path`] and the canonical global path is
/// returned.
fn resolve_path_with(path: &str, follow_final: bool) -> KernelResult<String> {
    let cwd = crate::process::current_cwd();
    let root = crate::process::current_fs_root();
    if root.as_str() == "/" {
        return resolve_at(cwd.as_str(), path);
    }
    crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, follow_final)
}

/// Resolve a user path against the current working directory.
///
/// The final symlink is followed; use the `_nofollow` variant for
/// `lstat`/`readlink`/`unlink`-style operations. Host tests exercise the
/// lexical `/` behavior through this entry point.
#[cfg(test)]
pub(super) fn resolve_path(path: &str) -> KernelResult<String> {
    resolve_path_with(path, true)
}

/// [`resolve_path`] with the syscall error mapping.
pub(super) fn resolve_user_path(path: &str) -> Result<String, Errno> {
    resolve_user_path_with(path, true)
}

/// Root-aware path resolution that keeps a final symlink unresolved.
pub(super) fn resolve_user_path_nofollow(path: &str) -> Result<String, Errno> {
    resolve_user_path_with(path, false)
}

fn resolve_user_path_with(path: &str, follow_final: bool) -> Result<String, Errno> {
    resolve_path_with(path, follow_final).map_err(KernelError::as_errno)
}

/// True when `base` is `root` or a path below it.
fn is_inside_root(root: &str, base: &str) -> bool {
    if root == "/" {
        return true;
    }
    base == root || (base.starts_with(root) && base.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Resolve a `*at` path against `dirfd`.
///
/// An absolute path is normalized and does not inspect `dirfd`, matching
/// Linux even when the descriptor is invalid. An empty path is `ENOENT`; the
/// `AT_EMPTY_PATH` callers handle that flag before reaching here. `AT_FDCWD`
/// resolves against the current working directory, and a real descriptor
/// requires an open directory whose recorded absolute path becomes the base
/// of the resolution. Inside a chroot the base is translated back into the
/// logical root; a descriptor opened before the chroot keeps its global base,
/// like Linux.
pub(super) fn resolve_dirfd(dirfd: i64, path: &str) -> Result<String, Errno> {
    resolve_dirfd_with(dirfd, path, true)
}

/// [`resolve_dirfd`] that keeps a final symlink unresolved.
pub(super) fn resolve_dirfd_nofollow(dirfd: i64, path: &str) -> Result<String, Errno> {
    resolve_dirfd_with(dirfd, path, false)
}

fn resolve_dirfd_with(dirfd: i64, path: &str, follow_final: bool) -> Result<String, Errno> {
    let dirfd = i64::from(dirfd as u32 as i32);
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    if path.starts_with('/') {
        if root.as_str() == "/" {
            return kernel_fs::path::normalize(path).map_err(KernelError::as_errno);
        }
        return crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, follow_final)
            .map_err(KernelError::as_errno);
    }
    if dirfd == i64::from(at::FDCWD) {
        return resolve_user_path_with(path, follow_final);
    }
    let fd = u64::try_from(dirfd).map_err(|_| Errno::EBADF)?;
    // Threads share the descriptor table of their group leader.
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let base = crate::fd::fd_dir_path(slot, fd)
        .map_err(KernelError::as_errno)?
        .ok_or(Errno::EINVAL)?;
    if root.as_str() == "/" || !is_inside_root(root.as_str(), &base) {
        return kernel_fs::path::resolve_at(&base, path).map_err(KernelError::as_errno);
    }
    crate::vfs::resolve_root_path(root.as_str(), &base, path, follow_final)
        .map_err(KernelError::as_errno)
}

/// `getcwd(buf, size)`: copy the absolute cwd plus a NUL into `buf`.
pub(super) fn sys_getcwd(ptr: u64, size: u64) -> i64 {
    let cwd = crate::process::current_cwd();
    let bytes = cwd.as_str().as_bytes();
    let needed = match bytes.len().checked_add(1) {
        Some(needed) => needed,
        None => return Errno::ERANGE.as_i64(),
    };
    let Ok(size) = usize::try_from(size) else {
        return Errno::ERANGE.as_i64();
    };
    if size < needed {
        return Errno::ERANGE.as_i64();
    }
    let Some(buffer) = user_slice_mut(ptr, needed) else {
        return Errno::EFAULT.as_i64();
    };
    buffer[..bytes.len()].copy_from_slice(bytes);
    buffer[bytes.len()] = 0;
    ptr as i64
}

/// `chdir(path)`: resolve against the cwd, require a directory and store it.
pub(super) fn sys_chdir(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::stat_path(&absolute) {
        Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
        Ok(_) => return Errno::ENOTDIR.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    }
    match crate::process::set_current_cwd(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `chroot(path)`: set the logical filesystem root and cwd of the process.
///
/// The path is resolved inside the current root, so a chroot can never climb
/// out of the existing one. The final component is followed and must be a
/// directory. The canonical global path is stored as the new root and the cwd
/// moves to it, so relative lookups start at the new `/`. Missing paths are
/// `ENOENT`, non-directories `ENOTDIR` and a process table that cannot store
/// the value reports `EPERM`.
pub(super) fn sys_chroot(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    let absolute = match crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), &path, true) {
        Ok(path) => path,
        Err(KernelError::PermissionDenied) => return Errno::EPERM.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    };
    match crate::vfs::stat_path(&absolute) {
        Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
        Ok(_) => return Errno::ENOTDIR.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    }
    if absolute.len() > crate::process::CWD_MAX {
        return Errno::ENAMETOOLONG.as_i64();
    }
    if let Err(error) = crate::process::set_current_fs_root(&absolute) {
        return match error {
            KernelError::Abi(errno) => errno.as_i64(),
            _ => Errno::EPERM.as_i64(),
        };
    }
    if let Err(error) = crate::process::set_current_cwd(&absolute) {
        return match error {
            KernelError::Abi(errno) => errno.as_i64(),
            _ => Errno::EPERM.as_i64(),
        };
    }
    0
}

/// `mount(source, target, fstype, flags, data)`: attach or reconfigure mounts.
///
/// A null `source` becomes an empty string. A null `fstype` selects the
/// operation identified by the flags (`MS_BIND`, `MS_MOVE`, `MS_REMOUNT` or
/// propagation); a null `data` becomes an empty string and any other value is
/// copied with [`user_cstr`] before [`crate::vfs::mount_with_data`] validates
/// the target and selects the driver. Returns 0 or `-errno`.
pub(super) fn sys_mount(
    source_ptr: u64,
    target_ptr: u64,
    fstype_ptr: u64,
    flags: u64,
    data_ptr: u64,
) -> i64 {
    let source = if source_ptr == 0 {
        String::new()
    } else {
        match user_cstr(source_ptr, MAX_PATH_LEN) {
            Ok(source) => source,
            Err(errno) => return errno.as_i64(),
        }
    };
    let target = match user_cstr(target_ptr, MAX_PATH_LEN) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let fstype = if fstype_ptr == 0 {
        None
    } else {
        match user_cstr(fstype_ptr, MAX_PATH_LEN) {
            Ok(fstype) => Some(fstype),
            Err(errno) => return errno.as_i64(),
        }
    };
    let data = if data_ptr == 0 {
        String::new()
    } else {
        match user_cstr(data_ptr, MAX_MOUNT_DATA) {
            Ok(data) => data,
            Err(errno) => return errno.as_i64(),
        }
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    // Target and bind/move sources are paths in the caller's logical root
    // (chroot + cwd), just like openat and friends. Keep filesystem label /
    // device sources (for example "tmpfs" or "/dev/vda1") untouched.
    let target = match resolve_user_path(&target) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    const MS_BIND: u32 = 4096;
    const MS_MOVE: u32 = 8192;
    let source = if flags & (MS_BIND | MS_MOVE) != 0 && !source.is_empty() {
        match resolve_user_path(&source) {
            Ok(source) => source,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        source
    };
    match crate::vfs::mount_with_data(&target, &source, fstype.as_deref(), flags, &data) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `umount2(target, flags)`: detach the mount at `target`.
///
/// The target is resolved in the caller's logical root (chroot + cwd).
/// `MNT_DETACH` removes the mount and any nested mounts; `MNT_FORCE` is
/// accepted as a normal unmount and `UMOUNT_NOFOLLOW` disables final symlink
/// following. Unknown flags are `EINVAL`; the root `/` stays busy.
pub(super) fn sys_umount2(target_ptr: u64, flags: u64) -> i64 {
    const UMOUNT_NOFOLLOW: u32 = 8;
    let target = match user_cstr(target_ptr, MAX_PATH_LEN) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let target = if flags & UMOUNT_NOFOLLOW != 0 {
        resolve_user_path_nofollow(&target)
    } else {
        resolve_user_path(&target)
    };
    let target = match target {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::umount_with_flags(&target, flags) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `unlink(path)`: remove a file, resolving relative paths against the cwd.
///
/// On the overlay demo a lower-only file becomes a whiteout in the upper
/// layer, so subsequent lookups return `ENOENT`.
pub(super) fn sys_unlink(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::unlink(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `unlinkat(dirfd, path, flags)`: `AT_REMOVEDIR` selects `rmdir`.
///
/// Resolution is shared through [`resolve_dirfd`]. Any flag other than
/// `AT_REMOVEDIR` returns `EINVAL`.
pub(super) fn sys_unlinkat(dirfd: u64, ptr: u64, flags: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let removedir = at::REMOVEDIR as u32;
    if flags & !removedir != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(dirfd, &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let result = if flags & removedir != 0 {
        crate::vfs::rmdir(&absolute)
    } else {
        crate::vfs::unlink(&absolute)
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Resolve the path of `readlink`/`readlinkat` and return the link payload.
///
/// Resolution is shared through [`resolve_dirfd`], so a real directory
/// descriptor resolves relative names against its recorded path.
pub(super) fn readlink_at(dirfd: i64, path: &str) -> KernelResult<Vec<u8>> {
    let dirfd = i64::from(dirfd as u32 as i32);
    let absolute = resolve_dirfd_nofollow(dirfd, path).map_err(KernelError::Abi)?;
    crate::vfs::readlink(&absolute)
}

/// `readlink(path, buf, bufsize)`: copy a symlink target without a NUL.
///
/// `bufsize == 0` is `EINVAL`. The returned byte count is the number of target
/// bytes copied, capped at `bufsize`; no terminating NUL is written.
pub(super) fn sys_readlink(ptr: u64, buf: u64, bufsize: u64) -> i64 {
    sys_readlinkat(at::FDCWD as i64 as u64, ptr, buf, bufsize)
}

/// `readlinkat(dirfd, path, buf, bufsize)`.
pub(super) fn sys_readlinkat(dirfd: u64, ptr: u64, buf: u64, bufsize: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let Ok(bufsize) = usize::try_from(bufsize) else {
        return Errno::EINVAL.as_i64();
    };
    if bufsize == 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let target = match readlink_at(dirfd, &path) {
        Ok(target) => target,
        Err(error) => return error.as_errno().as_i64(),
    };
    let count = target.len().min(bufsize);
    if count == 0 {
        return 0;
    }
    let Some(buffer) = user_slice_mut(buf, count) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(&target[..count]);
    match i64::try_from(count) {
        Ok(count) => count,
        Err(_) => Errno::EOVERFLOW.as_i64(),
    }
}

/// `openat(dirfd, path, flags, mode)`.
///
/// Absolute paths ignore `dirfd`, `AT_FDCWD` resolves against the cwd and a
/// real directory descriptor resolves relative names against its recorded
/// path. Flags and the access mode are validated before the path is copied.
pub(super) fn sys_openat(dirfd: i64, ptr: u64, flags: u64, mode: u64) -> i64 {
    let dirfd = i64::from(dirfd as u32 as i32);
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(mode) = u32::try_from(mode) else {
        return Errno::EINVAL.as_i64();
    };
    let flags = OpenFlags(flags);
    if flags.bits() & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd(dirfd, &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::open(&absolute, flags, Mode::new(mode & 0o7777)) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `stat(path, buf)` and `lstat(path, buf)`: the final component is not
/// followed by the walk, so a symlink reports its own mode and size.
/// both perform the same lookup. Relative paths resolve against the cwd.
pub(super) fn sys_stat(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let metadata = match crate::vfs::stat_path(&absolute) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// `fstat(fd, buf)`.
pub(super) fn sys_fstat(fd: u64, buf: u64) -> i64 {
    let metadata = match crate::vfs::stat_fd(fd) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// Resolve the path argument of a `*at` syscall and report its metadata.
///
/// Resolution is shared through [`resolve_dirfd`]. An empty path with
/// `AT_EMPTY_PATH` stats the descriptor itself; without the flag it is
/// `ENOENT`.
pub(super) fn metadata_at(dirfd: i64, path: &str, flags: u32) -> KernelResult<Metadata> {
    let dirfd = i64::from(dirfd as u32 as i32);
    if path.is_empty() {
        if flags & at::EMPTY_PATH as u32 == 0 {
            return Err(KernelError::Abi(Errno::ENOENT));
        }
        return crate::vfs::stat_fd(dirfd as u64);
    }
    let nofollow = flags & at::SYMLINK_NOFOLLOW as u32 != 0;
    let absolute = if nofollow {
        resolve_dirfd_nofollow(dirfd, path)
    } else {
        resolve_dirfd(dirfd, path)
    }
    .map_err(KernelError::Abi)?;
    if nofollow {
        crate::vfs::lstat_path(&absolute)
    } else {
        crate::vfs::stat_path(&absolute)
    }
}

/// `lstat(path, buf)`: like [`sys_stat`] but keeps the final symbolic link.
pub(super) fn sys_lstat(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::lstat_path(&absolute) {
        Ok(metadata) => write_user(buf, stat_to_abi(metadata)),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `newfstatat(dirfd, path, buf, flags)`.
pub(super) fn sys_newfstatat(dirfd: u64, ptr: u64, buf: u64, flags: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let metadata = match metadata_at(dirfd, &path, flags as u32) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// `STATX_ATTR_MOUNT_ROOT`: the queried path is the root of a mount.
const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;

/// Path recorded by the file descriptor behind an `AT_EMPTY_PATH` lookup.
///
/// Only regular VFS files keep the path they were opened through; synthetic
/// descriptors (pipes, consoles, pidfds, sockets) return `None`. `statx` then
/// falls back to the root mount as a stand-in for the anonymous-inode mount
/// that this kernel does not model, so a requested mount ID is still nonzero.
fn fd_recorded_path(dirfd: i64) -> Option<String> {
    let fd = u64::try_from(dirfd).ok()?;
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_fs_class(slot, fd) {
        Ok(crate::fd::FdFsClass::File(Some(path))) => Some(path),
        _ => None,
    }
}

/// Apply the mount identity and mount-root attribute to a `statx` answer.
///
/// `STATX_MNT_ID` and `STATX_MNT_ID_UNIQUE` are reported only when the caller
/// asks for them. This kernel assigns one monotonic ID per mount and never
/// recycles it, so both bits carry the same value; that is documented in the
/// technical docs. The mount-root attribute is independent of the mask, like
/// the other attribute bits.
fn apply_statx_mount(abi: &mut Statx, mask: u64, mount: Option<&MountPoint>, path: Option<&str>) {
    // The kernel supports MOUNT_ROOT regardless of this path having a mount.
    abi.stx_attributes_mask |= STATX_ATTR_MOUNT_ROOT;
    let Some(mount) = mount else {
        return;
    };
    let requested = u64::from(StatxMask::MNT_ID.bits() | StatxMask::MNT_ID_UNIQUE.bits());
    let requested = u32::try_from(mask & requested).unwrap_or(0);
    if requested != 0 {
        abi.stx_mnt_id = mount.id();
        abi.stx_mask |= requested;
    }
    if path == Some(mount.target()) {
        abi.stx_attributes |= STATX_ATTR_MOUNT_ROOT;
    }
}

/// Resolve the `statx` answer without touching user memory.
///
/// Split from [`sys_statx`] so host tests can inspect the mask, mount ID and
/// attributes without mapping a user buffer.
fn statx_answer(dirfd: i64, path: &str, flags: u64, mask: u64) -> KernelResult<Statx> {
    let nofollow = flags & at::SYMLINK_NOFOLLOW as u64 != 0;
    let absolute = if path.is_empty() {
        None
    } else if nofollow {
        resolve_dirfd_nofollow(dirfd, path).ok()
    } else {
        resolve_dirfd(dirfd, path).ok()
    };
    let mount_path = match absolute {
        Some(path) => Some(path),
        None if path.is_empty() => fd_recorded_path(dirfd),
        None => None,
    };
    let metadata = metadata_at(dirfd, path, flags as u32)?;
    let mounts = crate::vfs::mount_table();
    let mount = mount_path
        .as_deref()
        .and_then(|path| kernel_fs::mount::covering_mount(&mounts, path))
        .or_else(|| kernel_fs::mount::covering_mount(&mounts, "/"));
    let mut abi = statx_to_abi(metadata);
    apply_statx_mount(&mut abi, mask, mount, mount_path.as_deref());
    Ok(abi)
}

/// `statx(dirfd, path, flags, mask, buf)`.
///
/// Resolution is the same as [`metadata_at`]: absolute paths ignore the
/// descriptor, `AT_FDCWD` resolves against the cwd, a real directory descriptor
/// resolves relative names against its recorded path and an empty path with
/// `AT_EMPTY_PATH` stats the descriptor itself.
/// The call always reports `STATX_BASIC_STATS`; `STATX_MNT_ID` and
/// `STATX_MNT_ID_UNIQUE` are added to `stx_mask` and `stx_mnt_id` when the
/// caller requests them and a mount covers the path. `STATX_ATTR_MOUNT_ROOT`
/// is reported for a mount target. The output is exactly 256 bytes.
pub(super) fn sys_statx(dirfd: u64, ptr: u64, flags: u64, mask: u64, buf: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    // Validate the output buffer before walking the path so a bad pointer is
    // EFAULT even when the path is missing.
    if user_slice_mut(buf, size_of::<Statx>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match statx_answer(dirfd, &path, flags, mask) {
        Ok(abi) => write_user(buf, abi),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `access(path, mode)`: existence only; there are no permission bits yet.
pub(super) fn sys_access(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::access_path(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `faccessat(dirfd, path, mode)`: same resolution as `newfstatat`, no buffer.
///
/// The plain syscall carries no flags, so empty paths are not resolved through
/// `AT_EMPTY_PATH`; `faccessat2` will add that.
pub(super) fn sys_faccessat(dirfd: u64, ptr: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match metadata_at(dirfd, &path, 0) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `faccessat2(dirfd, path, mode, flags)`: access with Linux2 flags.
///
/// The kernel has no permission model yet, so a non-empty path only checks
/// existence and the final-symlink policy. Empty paths with `AT_EMPTY_PATH`
/// validate the descriptor itself; this is what glibc's `access_fd(fd, "",
/// AT_EMPTY_PATH)` needs.
pub(super) fn sys_faccessat2(dirfd: u64, ptr: u64, _mode: u64, flags: u64) -> i64 {
    const AT_EACCESS: u32 = 0x200;
    const AT_SYMLINK_NOFOLLOW: u32 = at::SYMLINK_NOFOLLOW as u32;
    const AT_EMPTY_PATH: u32 = at::EMPTY_PATH as u32;
    let flags = match u32::try_from(flags) {
        Ok(flags) if flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) == 0 => flags,
        _ => return Errno::EINVAL.as_i64(),
    };
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        let slot = crate::process::current_resource_slot()
            .or_else(crate::process::current_index)
            .unwrap_or(0);
        return if crate::fd::fd_is_open(slot, fd) {
            0
        } else {
            Errno::EBADF.as_i64()
        };
    }
    let metadata_flags = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    match metadata_at(dirfd, &path, metadata_flags) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Synthetic major number used for every filesystem device identifier.
const FILESYSTEM_DEV_MAJOR: u32 = 0xfe;
/// Width of the filesystem device minor (24 bits).
const FILESYSTEM_DEV_MINOR_MASK: u64 = 0x00ff_ffff;

/// Split a portable VFS device id into `(major, minor)`.
fn filesystem_dev_major_minor(dev: u64) -> (u32, u32) {
    if dev == 0 {
        (0, 0)
    } else {
        (
            FILESYSTEM_DEV_MAJOR,
            (dev & FILESYSTEM_DEV_MINOR_MASK) as u32,
        )
    }
}

/// Encode `(major, minor)` in the Linux x86_64 `st_dev` layout.
fn encode_st_dev(dev: u64) -> u64 {
    let (major, minor) = filesystem_dev_major_minor(dev);
    if major == 0 && minor == 0 {
        return 0;
    }
    let major = u64::from(major & 0xfff) << 8;
    let minor_low = u64::from(minor & 0xff);
    let minor_high = u64::from(minor & !0xff) << 12;
    major | minor_low | minor_high
}

/// Split a Linux `dev_t` value into `(major, minor)`.
fn decode_dev(dev: u64) -> (u32, u32) {
    if dev == 0 {
        return (0, 0);
    }
    let raw = (dev & 0xffff_ffff) as u32;
    let major = (raw >> 8) & 0xfff;
    let minor = (raw & 0xff) | ((raw >> 12) & 0xfff00);
    (major, minor)
}

/// Build the Linux x86_64 `struct stat` from the portable VFS metadata.
///
/// `st_dev` identifies the filesystem instance and `st_rdev` the device node
/// numbers. Owner, link count and timestamp fields come from the inode;
/// drivers that do not track them use the trait defaults. `st_blocks` uses
/// 512-byte units.
pub fn stat_to_abi(meta: Metadata) -> Stat {
    let size = meta.size.min(i64::MAX as u64) as i64;
    let blocks = meta.size.saturating_add(511) / 512;
    let blocks = blocks.min(i64::MAX as u64) as i64;
    Stat {
        st_dev: encode_st_dev(meta.dev),
        st_ino: meta.ino,
        st_nlink: u64::from(meta.nlink),
        st_mode: meta.mode,
        st_uid: meta.uid,
        st_gid: meta.gid,
        __pad0: 0,
        st_rdev: meta.rdev,
        st_size: size,
        st_blksize: 4096,
        st_blocks: blocks,
        st_atim: meta.atime,
        st_mtim: meta.mtime,
        st_ctim: meta.ctime,
        __unused: [0; 3],
    }
}

fn statx_timestamp(time: Timespec) -> StatxTimestamp {
    StatxTimestamp {
        tv_sec: time.tv_sec,
        tv_nsec: u32::try_from(time.tv_nsec).unwrap_or(0),
        __reserved: 0,
    }
}

/// Build the Linux x86_64 `struct statx` from the portable VFS metadata.
///
/// `stx_mask` is `STATX_BASIC_STATS`; ownership, link count and timestamps come
/// from the inode (root/1/zero for drivers with defaults). The filesystem
/// device is reported in `stx_dev_major`/`stx_dev_minor` and device nodes in
/// `stx_rdev_major`/`stx_rdev_minor`. `stx_blocks` uses 512-byte units. The
/// result is exactly the 256 bytes userspace expects.
pub fn statx_to_abi(meta: Metadata) -> Statx {
    let zero = StatxTimestamp::default();
    let (dev_major, dev_minor) = filesystem_dev_major_minor(meta.dev);
    let (rdev_major, rdev_minor) = decode_dev(meta.rdev);
    Statx {
        stx_mask: StatxMask::BASIC_STATS.bits(),
        stx_blksize: 4096,
        stx_attributes: 0,
        stx_nlink: meta.nlink,
        stx_uid: meta.uid,
        stx_gid: meta.gid,
        stx_mode: (meta.mode & 0xffff) as u16,
        __spare0: [0; 1],
        stx_ino: meta.ino,
        stx_size: meta.size,
        stx_blocks: meta.size.saturating_add(511) / 512,
        stx_attributes_mask: 0,
        stx_atime: statx_timestamp(meta.atime),
        stx_btime: zero,
        stx_ctime: statx_timestamp(meta.ctime),
        stx_mtime: statx_timestamp(meta.mtime),
        stx_rdev_major: rdev_major,
        stx_rdev_minor: rdev_minor,
        stx_dev_major: dev_major,
        stx_dev_minor: dev_minor,
        stx_mnt_id: 0,
        __spare: [0; 13],
    }
}

/// Build the `struct statfs` answer for a filesystem name and mount flags.
///
/// Only the identifiers and the portable capacity subset are modelled: every
/// filesystem reports a coherent `bsize`/`frsize`/`namelen` and non-negative
/// counters, `procfs`/`sysfs` report zero capacity like Linux and `tmpfs`/
/// `devtmpfs`/`ext4` report a plausible fixed size. The magic values are the
/// ones userspace tools use to classify the mount.
pub(crate) fn statfs_for_name(name: &str, readonly: bool) -> Statfs {
    let (f_type, blocks, bfree, files, ffree) = match name {
        "proc" | "sysfs" => (
            if name == "proc" {
                magic::PROC_SUPER_MAGIC
            } else {
                magic::SYSFS_MAGIC
            },
            0,
            0,
            0,
            0,
        ),
        "cgroup2" => (CGROUP2_SUPER_MAGIC, 0, 0, 0, 0),
        "ext4" => (
            magic::EXT4_SUPER_MAGIC,
            1_048_576,
            786_432,
            262_144,
            200_000,
        ),
        "overlay" => (
            magic::OVERLAYFS_SUPER_MAGIC,
            262_144,
            196_608,
            65_536,
            49_152,
        ),
        "9p" => (magic::V9FS_MAGIC, 262_144, 196_608, 65_536, 49_152),
        "pipe" => (magic::PIPEFS_MAGIC, 0, 0, 0, 0),
        "sockfs" => (magic::SOCKFS_MAGIC, 0, 0, 0, 0),
        "anon_inodefs" => (magic::ANON_INODE_FS_MAGIC, 0, 0, 0, 0),
        "devpts" => (magic::DEVPTS_SUPER_MAGIC, 0, 0, 0, 0),
        "rootfs" | "cpio" | "initramfs" | "ramfs" => (magic::RAMFS_MAGIC, 0, 0, 0, 0),
        _ => (magic::TMPFS_MAGIC, 262_144, 196_608, 65_536, 49_152),
    };
    let flags = if readonly { magic::st::RDONLY } else { 0 };
    Statfs {
        f_type,
        f_bsize: 4096,
        f_blocks: blocks,
        f_bfree: bfree,
        f_bavail: bfree,
        f_files: files,
        f_ffree: ffree,
        f_fsid: Fsid {
            __val: [f_type as i32, (f_type >> 32) as i32],
        },
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: flags,
        f_spare: [0; 4],
    }
}

/// Mount that covers `path`, preferring the longest target.
fn mount_for_path(path: &str) -> Option<MountPoint> {
    crate::vfs::mount_table()
        .into_iter()
        .filter(|mount| mount.covers(path))
        .max_by_key(|mount| mount.target().len())
}

fn statfs_for_mount(mount: &MountPoint) -> Statfs {
    statfs_for_name(mount.fs_name(), mount.flags().contains(MountFlags::RDONLY))
}

/// `statfs(path, buf)`: report filesystem identifiers and capacity.
///
/// Relative paths resolve against the cwd. A missing path keeps `ENOENT` and
/// an invalid output pointer is `EFAULT`.
pub(super) fn sys_statfs(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(error) = crate::vfs::stat_path(&absolute) {
        return error.as_errno().as_i64();
    }
    let Some(mount) = mount_for_path(&absolute) else {
        return Errno::ENOENT.as_i64();
    };
    write_user(buf, statfs_for_mount(&mount))
}

/// `fstatfs(fd, buf)`: report the filesystem behind an open descriptor.
///
/// Regular files report their covering mount; pipes, sockets and anonymous
/// inodes report their synthetic filesystem magic and devtmpfs/devpts report
/// their own. A closed descriptor is `EBADF` and a bad output pointer is
/// `EFAULT`.
pub(super) fn sys_fstatfs(fd: u64, buf: u64) -> i64 {
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let class = match crate::fd::fd_fs_class(slot, fd) {
        Ok(class) => class,
        Err(error) => return error.as_errno().as_i64(),
    };
    let statfs = match class {
        crate::fd::FdFsClass::File(path) => match path.and_then(|path| mount_for_path(&path)) {
            Some(mount) => statfs_for_mount(&mount),
            None => match mount_for_path("/") {
                Some(mount) => statfs_for_mount(&mount),
                None => statfs_for_name("tmpfs", false),
            },
        },
        crate::fd::FdFsClass::Console | crate::fd::FdFsClass::CharDevice => {
            statfs_for_name("devtmpfs", false)
        }
        crate::fd::FdFsClass::Pipe => statfs_for_name("pipe", false),
        crate::fd::FdFsClass::Socket => statfs_for_name("sockfs", false),
        crate::fd::FdFsClass::Epoll
        | crate::fd::FdFsClass::Eventfd
        | crate::fd::FdFsClass::Signalfd
        | crate::fd::FdFsClass::Timerfd
        | crate::fd::FdFsClass::FsContext => statfs_for_name("anon_inodefs", false),
        crate::fd::FdFsClass::Pty => statfs_for_name("devpts", false),
        crate::fd::FdFsClass::Mount => statfs_for_name("tmpfs", false),
    };
    write_user(buf, statfs)
}

pub(super) fn sys_close(fd: u64) -> i64 {
    match crate::vfs::close(fd) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup(old)`: lowest free descriptor sharing the same open file.
pub(super) fn sys_dup(old: u64) -> i64 {
    match crate::vfs::dup(old) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup2(old, new)`: redirect `new` to `old`, closing the destination.
pub(super) fn sys_dup2(old: u64, new: u64) -> i64 {
    match crate::vfs::dup2(old, new) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup3(old, new, flags)`: flags may only contain `O_CLOEXEC`.
pub(super) fn sys_dup3(old: u64, new: u64, flags: u64) -> i64 {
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

pub(super) fn sys_getdents64(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, crate::vfs::getdents64)
}

/// `getdents(fd, buf, count)`: legacy `struct linux_dirent` records.
pub(super) fn sys_getdents(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, crate::vfs::getdents)
}

pub(super) fn sys_getdents_common(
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

fn read_path(ptr: u64) -> Result<String, Errno> {
    user_cstr(ptr, MAX_PATH_LEN)
}

/// `symlinkat(target, newdirfd, linkpath)`.
pub(super) fn sys_symlinkat(target_ptr: u64, newdirfd: u64, link_ptr: u64) -> i64 {
    let target = match read_path(target_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let link = match read_path(link_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &link) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::symlink(&target, &absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`.
///
/// Symlink following is only supported through the default path walk; the
/// `AT_SYMLINK_FOLLOW` flag does not change the result yet.
pub(super) fn sys_linkat(
    olddirfd: u64,
    old_ptr: u64,
    newdirfd: u64,
    new_ptr: u64,
    flags: u64,
) -> i64 {
    if flags & !u64::from(at::SYMLINK_FOLLOW as u32) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let old = match read_path(old_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new = match read_path(new_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let old_absolute = match resolve_dirfd(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::link(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `renameat(olddirfd, oldpath, newdirfd, newpath)`.
pub(super) fn sys_renameat(olddirfd: u64, old_ptr: u64, newdirfd: u64, new_ptr: u64) -> i64 {
    let old = match read_path(old_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new = match read_path(new_ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let old_absolute = match resolve_dirfd_nofollow(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::rename(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rename(old, new)`.
pub(super) fn sys_rename(old_ptr: u64, new_ptr: u64) -> i64 {
    sys_renameat(
        at::FDCWD as i64 as u64,
        old_ptr,
        at::FDCWD as i64 as u64,
        new_ptr,
    )
}

/// `chmod(path, mode)`.
pub(super) fn sys_chmod(ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7777);
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::chmod(&absolute, mode) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmod(fd, mode)`.
pub(super) fn sys_fchmod(fd: u64, mode: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    let inode = match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => inode,
        Err(error) => return error.as_errno().as_i64(),
    };
    match inode.set_mode(Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmodat(dirfd, path, mode)`.
pub(super) fn sys_fchmodat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::chmod(&absolute, Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmodat2(dirfd, path, mode, flags)`.
///
/// systemd's `fchmod_opath` uses `AT_EMPTY_PATH` to change the mode of an
/// already-open descriptor (for example the temporary `/etc/group` file that
/// `systemd-sysusers` creates). `AT_SYMLINK_NOFOLLOW` keeps the final symlink
/// unresolved; unknown flags are `EINVAL`.
pub(super) fn sys_fchmodat2(dirfd: u64, ptr: u64, mode: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7777);
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::process::current_resource_slot()
            .or_else(crate::process::current_index)
            .unwrap_or(0);
        let inode = match crate::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => inode,
            Err(error) => return error.as_errno().as_i64(),
        };
        return match inode.set_mode(mode) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(decode_dirfd(dirfd), &path)
    } else {
        resolve_dirfd(decode_dirfd(dirfd), &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::chmod(&absolute, mode) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

fn owner_ids(uid: u64, gid: u64) -> (Option<u32>, Option<u32>) {
    let uid = uid as u32;
    let gid = gid as u32;
    (
        (uid != u32::MAX).then_some(uid),
        (gid != u32::MAX).then_some(gid),
    )
}

fn apply_owner(inode: &dyn kernel_fs::vfs::Inode, uid: u64, gid: u64) -> i64 {
    let (uid, gid) = owner_ids(uid, gid);
    let current_uid = inode.uid();
    let current_gid = inode.gid();
    match inode.set_owner(uid.unwrap_or(current_uid), gid.unwrap_or(current_gid)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `chown(path, uid, gid)` and `lchown`.
pub(super) fn sys_chown(ptr: u64, uid: u64, gid: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::target_for_mutation(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchown(fd, uid, gid)`.
pub(super) fn sys_fchown(fd: u64, uid: u64, gid: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchownat(dirfd, path, uid, gid, flags)`.
pub(super) fn sys_fchownat(dirfd: u64, ptr: u64, uid: u64, gid: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::process::current_resource_slot()
            .or_else(crate::process::current_index)
            .unwrap_or(0);
        return match crate::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => apply_owner(&*inode, uid, gid),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(decode_dirfd(dirfd), &path)
    } else {
        resolve_dirfd(decode_dirfd(dirfd), &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::target_for_mutation(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `utimensat(dirfd, path, times, flags)`.
pub(super) fn sys_utimensat(dirfd: u64, ptr: u64, times_ptr: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    const UTIME_NOW: i64 = (1 << 30) - 1;
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let (atime, mtime) = if times_ptr == 0 {
        (Some(Timespec::ZERO), Some(Timespec::ZERO))
    } else {
        let atime = match super::user::read_user::<Timespec>(times_ptr) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let mtime = match super::user::read_user::<Timespec>(times_ptr + 16) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let convert = |time: Timespec| match time.tv_nsec {
            UTIME_OMIT => None,
            UTIME_NOW => Some(Timespec::ZERO),
            _ => Some(time),
        };
        (convert(atime), convert(mtime))
    };
    // `futimens` reaches the kernel as `utimensat(fd, NULL, times, 0)`.
    if ptr == 0 {
        if flags != 0 {
            return Errno::EINVAL.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::process::current_index().unwrap_or(0);
        let inode = match crate::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => inode,
            Err(error) => return error.as_errno().as_i64(),
        };
        return match inode.set_times(atime, mtime) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let fd = decode_dirfd(dirfd);
        if fd < 0 {
            return Errno::EBADF.as_i64();
        }
        let slot = crate::process::current_resource_slot()
            .or_else(crate::process::current_index)
            .unwrap_or(0);
        return match crate::vfs::fd_inode(slot, fd as u64) {
            Ok(inode) => match inode.set_times(atime, mtime) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            },
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(decode_dirfd(dirfd), &path)
    } else {
        resolve_dirfd(decode_dirfd(dirfd), &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::set_times(&absolute, atime, mtime) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdir(path, mode)`.
pub(super) fn sys_mkdir(ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mkdir(&absolute, Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdirat(dirfd, path, mode)`.
pub(super) fn sys_mkdirat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mkdir(&absolute, Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mknod(path, mode, dev)`: crea un fichero regular o una FIFO.
///
/// `mode` lleva el tipo (`S_IFREG`/`S_IFIFO`) y los permisos; el driver
/// rechaza dispositivos y sockets con `EOPNOTSUPP` y cualquier otro tipo con
/// `EINVAL`. `dev` se propaga al inodo pero tmpfs no crea nodos de dispositivo.
/// La ruta relativa se resuelve contra el cwd del proceso.
pub(super) fn sys_mknod(ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mknod(&absolute, Mode::new(mode as u32), dev) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mknodat(dirfd, path, mode, dev)`: `mknod` relativo a un descriptor.
///
/// Comparte la resolución `*at` con el resto de syscalls ([`resolve_dirfd`]);
/// una ruta absoluta ignora `dirfd`, `AT_FDCWD` usa el cwd y un descriptor
/// real exige un directorio abierto.
pub(super) fn sys_mknodat(dirfd: u64, ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mknod(&absolute, Mode::new(mode as u32), dev) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rmdir(path)`.
pub(super) fn sys_rmdir(ptr: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::rmdir(&absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sync()`: flush all filesystems.
///
/// Every writable filesystem in this kernel writes through synchronously and
/// ext4 barriers reach the block device as soon as a mutation completes, so a
/// global sync has no dirty state left to flush and returns success. The
/// syscall exists so userland tools (`sync`, fixtures) observe the Linux ABI.
pub(super) fn sys_sync() -> i64 {
    0
}

/// `ftruncate(fd, length)`: resize a regular file.
///
/// Negative lengths (as signed `off_t`) are `EINVAL`; the descriptor must be a
/// real file (not `O_PATH`). `memfd_create` files use this path.
pub(super) fn sys_ftruncate(fd: u64, length: u64) -> i64 {
    if length > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_truncate(slot, fd, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fallocate(fd, mode, offset, len)`: reserve space for a regular file.
///
/// The ABI uses signed `loff_t` values: negative arguments and a non-positive
/// length are `EINVAL`. Only mode 0 and `FALLOC_FL_KEEP_SIZE` are accepted by
/// the VFS helper; other modes report `EOPNOTSUPP`.
pub(super) fn sys_fallocate(fd: u64, mode: u64, offset: u64, len: u64) -> i64 {
    let Ok(mode) = u32::try_from(mode) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(offset) = i64::try_from(offset) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(len) = i64::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if offset < 0 || len <= 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_fallocate(slot, fd, mode, offset as u64, len as u64) {
        Ok(()) => 0,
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
/// handling in [`super::io::sys_fcntl`]. All other commands are delegated.
pub(super) fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    if !matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW) {
        return super::io::sys_fcntl(fd, cmd, arg);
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
pub(super) fn sys_pwrite64(fd: u64, ptr: u64, count: u64, offset: u64) -> i64 {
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
pub(super) fn sys_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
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
pub(super) fn sys_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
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
pub(super) fn sys_fsync(fd: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    match crate::vfs::fd_inode(slot, fd) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod mount_id_tests {
    use super::*;
    use kernel_fs::Tmpfs;

    fn mount_at(target: &str) -> MountPoint {
        let fs = Tmpfs::new();
        MountPoint::new(target, fs.root(), MountFlags::empty(), "tmpfs").expect("mount")
    }

    #[test]
    fn statx_mount_mask_reports_only_what_was_requested() {
        let mount = mount_at("/mnt");
        let base = statx_to_abi(Metadata::default());

        let mut none = base;
        apply_statx_mount(&mut none, 0, Some(&mount), Some("/mnt/file"));
        assert_eq!(none.stx_mask, StatxMask::BASIC_STATS.bits());
        assert_eq!(none.stx_mnt_id, 0);

        let mnt_id = u64::from(StatxMask::MNT_ID.bits());
        let mut plain = base;
        apply_statx_mount(&mut plain, mnt_id, Some(&mount), Some("/mnt/file"));
        assert_eq!(
            plain.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_eq!(plain.stx_mnt_id, mount.id());

        let unique_id = u64::from(StatxMask::MNT_ID_UNIQUE.bits());
        let mut unique = base;
        apply_statx_mount(&mut unique, unique_id, Some(&mount), Some("/mnt/file"));
        assert_eq!(
            unique.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID_UNIQUE.bits()
        );
        assert_eq!(unique.stx_mnt_id, mount.id());

        let mut both = base;
        apply_statx_mount(
            &mut both,
            mnt_id | unique_id,
            Some(&mount),
            Some("/mnt/file"),
        );
        assert_eq!(
            both.stx_mask,
            StatxMask::BASIC_STATS.bits()
                | StatxMask::MNT_ID.bits()
                | StatxMask::MNT_ID_UNIQUE.bits()
        );
        assert_eq!(both.stx_mnt_id, mount.id());
    }

    #[test]
    fn statx_mount_root_attribute_matches_the_target() {
        let mount = mount_at("/mnt");
        let mut at_root = statx_to_abi(Metadata::default());
        apply_statx_mount(&mut at_root, 0, Some(&mount), Some("/mnt"));
        assert_eq!(
            at_root.stx_attributes & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(
            at_root.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        let mut below = statx_to_abi(Metadata::default());
        apply_statx_mount(&mut below, 0, Some(&mount), Some("/mnt/file"));
        assert_eq!(below.stx_attributes & STATX_ATTR_MOUNT_ROOT, 0);
        assert_eq!(
            below.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        let mut no_mount = statx_to_abi(Metadata::default());
        apply_statx_mount(
            &mut no_mount,
            u64::from(StatxMask::MNT_ID.bits()),
            None,
            None,
        );
        assert_eq!(no_mount.stx_mask, StatxMask::BASIC_STATS.bits());
        assert_eq!(no_mount.stx_mnt_id, 0);
    }

    #[test]
    fn statx_reports_unique_ids_for_nested_mounts() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().expect("vfs init");
        crate::vfs::fd_init(0).expect("fd init");

        let _ = crate::vfs::umount("/mnt");
        crate::vfs::mount("/mnt", "tmpfs", "tmpfs", 0).expect("tmpfs mount");
        let file = crate::vfs::open(
            "/mnt/file",
            OpenFlags::CREAT | OpenFlags::RDWR,
            Mode::new(0o644),
        )
        .expect("create file");
        crate::vfs::close(file).expect("close file");

        let mask = u64::from(StatxMask::MNT_ID.bits());
        let root = statx_answer(i64::from(at::FDCWD), "/", 0, mask).expect("statx /");
        let mnt = statx_answer(i64::from(at::FDCWD), "/mnt", 0, mask).expect("statx /mnt");
        let child =
            statx_answer(i64::from(at::FDCWD), "/mnt/file", 0, mask).expect("statx /mnt/file");

        assert_eq!(
            root.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_ne!(root.stx_mnt_id, 0);
        assert_ne!(root.stx_mnt_id, mnt.stx_mnt_id);
        assert_eq!(mnt.stx_mnt_id, child.stx_mnt_id);

        let console =
            statx_answer(0, "", u64::from(at::EMPTY_PATH as u32), mask).expect("statx fd 0");
        assert_eq!(console.stx_mnt_id, root.stx_mnt_id);
        assert_eq!(
            console.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_eq!(
            mnt.stx_attributes & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(child.stx_attributes & STATX_ATTR_MOUNT_ROOT, 0);
        assert_eq!(
            root.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(
            child.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        crate::vfs::umount("/mnt").expect("umount");
    }
}
