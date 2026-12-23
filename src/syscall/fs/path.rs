//! Path resolution, mount, open and readlink syscalls.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_CHROOT;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::at;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{MountFlags, covering_mount};
use kernel_fs::path::{MAX_PATH_LEN, resolve_at};
use kernel_fs::vfs::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT};

use super::super::user::{user_cstr, user_slice_mut};

const MAX_MOUNT_DATA: usize = 4096;
/// Kernel-tracked `nosymfollow` bit in `MountFlags::bits()`.
const MOUNT_FLAG_NOSYMFOLLOW: u32 = 1 << 31;

/// Mount flags covering `path` in the calling namespace.
pub(crate) fn mount_flags_for_path(path: &str) -> MountFlags {
    let mounts = crate::vfs::mount_table();
    covering_mount(&mounts, path)
        .map(|mount| mount.flags())
        .unwrap_or_default()
}

fn pop_path_component(current: &mut String, root: &str) {
    if current == root || current == "/" {
        return;
    }
    if let Some(position) = current.rfind('/') {
        if position == 0 {
            current.truncate(1);
        } else {
            current.truncate(position);
        }
    }
    if !is_inside_root(root, current) {
        *current = String::from(root);
    }
}

/// Check raw path components for symlinks on `nosymfollow` mounts.
pub(crate) fn violates_nosymfollow(raw: &str, base: &str, root: &str) -> bool {
    let mounts = crate::vfs::mount_table();
    if !mounts
        .iter()
        .any(|mount| mount.flags().bits() & MOUNT_FLAG_NOSYMFOLLOW != 0)
    {
        return false;
    }
    let mut current = if raw.starts_with('/') {
        String::from(root)
    } else {
        String::from(base)
    };
    if current.is_empty() {
        current = String::from("/");
    }
    for component in raw.split('/') {
        match component {
            "" | "." => continue,
            ".." => {
                pop_path_component(&mut current, root);
                continue;
            }
            _ => {}
        }
        if current == "/" {
            current = format!("/{component}");
        } else {
            current.push('/');
            current.push_str(component);
        }
        if let Ok(meta) = crate::vfs::lstat_path(&current)
            && meta.mode & S_IFMT == S_IFLNK
            && covering_mount(&mounts, &current)
                .is_some_and(|mount| mount.flags().bits() & MOUNT_FLAG_NOSYMFOLLOW != 0)
        {
            return true;
        }
    }
    false
}

/// Decode a Linux `dirfd` argument.
///
/// glibc passes `AT_FDCWD` (-100) as a 32-bit value in a 64-bit register, so
/// the upper half is zero. Linux syscalls receive an `int`; emulate the same
/// sign extension before comparing or using the low 32 bits as an fd.
pub(crate) fn decode_dirfd(value: u64) -> i64 {
    i64::from(value as u32 as i32)
}

/// Resolve a user path against the current working directory and root.
///
/// With the default root `/` this keeps the historical lexical behavior, so
/// early-boot callers and host tests never need a mounted VFS. Inside a
/// `chroot` the path is anchored at the process root with
/// [`crate::vfs::resolve_root_path`] and the canonical global path is
/// returned.
/// Return the global magic path for `/proc/self/fd/N`-style opens.
///
/// The procfs `fd` entries are ordinary symlinks whose target text is a
/// display string such as `pipe:[3]`; opening them must duplicate the live
/// descriptor instead of following that text. `resolve_root_path` therefore
/// preserves a synthetic magic path and `fd_open` performs the duplication.
fn magic_proc_fd_path(root: &str, cwd: &str, path: &str) -> Option<String> {
    let logical_cwd = if root == "/" {
        String::from(cwd)
    } else {
        crate::vfs::root_relative_global(root, cwd).ok()?
    };
    let logical = if path.starts_with('/') {
        kernel_fs::path::normalize(path).ok()?
    } else {
        kernel_fs::path::resolve_at(&logical_cwd, path).ok()?
    };
    let fd = crate::fd::parse_proc_fd_path(&logical, crate::process::current_pid())?;
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    if !crate::fd::fd_is_open(slot, fd) {
        return None;
    }
    let prefix = if root == "/" { "" } else { root };
    Some(format!("{prefix}{logical}"))
}

fn resolve_path_with(path: &str, follow_final: bool) -> KernelResult<String> {
    let cwd = crate::process::current_cwd();
    let root = crate::process::current_fs_root();
    if follow_final && let Some(magic) = magic_proc_fd_path(root.as_str(), cwd.as_str(), path) {
        return Ok(magic);
    }
    if violates_nosymfollow(path, cwd.as_str(), root.as_str()) {
        return Err(KernelError::Abi(Errno::ELOOP));
    }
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
pub(crate) fn resolve_path(path: &str) -> KernelResult<String> {
    resolve_path_with(path, true)
}

/// [`resolve_path`] with the syscall error mapping.
pub(crate) fn resolve_user_path(path: &str) -> Result<String, Errno> {
    resolve_user_path_with(path, true)
}

/// Root-aware path resolution that keeps a final symlink unresolved.
pub(crate) fn resolve_user_path_nofollow(path: &str) -> Result<String, Errno> {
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
pub(crate) fn resolve_dirfd(dirfd: i64, path: &str) -> Result<String, Errno> {
    resolve_dirfd_with(dirfd, path, true)
}

/// [`resolve_dirfd`] that keeps a final symlink unresolved.
pub(crate) fn resolve_dirfd_nofollow(dirfd: i64, path: &str) -> Result<String, Errno> {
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
        if violates_nosymfollow(path, root.as_str(), root.as_str()) {
            return Err(Errno::ELOOP);
        }
        if follow_final && let Some(magic) = magic_proc_fd_path(root.as_str(), cwd.as_str(), path) {
            return Ok(magic);
        }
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
    if violates_nosymfollow(path, &base, root.as_str()) {
        return Err(Errno::ELOOP);
    }
    if root.as_str() == "/" || !is_inside_root(root.as_str(), &base) {
        return kernel_fs::path::resolve_at(&base, path).map_err(KernelError::as_errno);
    }
    crate::vfs::resolve_root_path(root.as_str(), &base, path, follow_final)
        .map_err(KernelError::as_errno)
}

/// `getcwd(buf, size)`: copy the absolute cwd plus a NUL into `buf`.
///
/// The cwd is stored internally as a canonical global path including the
/// process root prefix; `getcwd` exposes it relative to the logical root so a
/// chroot sees `/` instead of the host mount path. On success returns the
/// pathname length including the terminating NUL, matching the Linux ABI
/// (glibc stores that return value in an `int` and rejects truncation).
pub(crate) fn sys_getcwd(ptr: u64, size: u64) -> i64 {
    let cwd = crate::process::current_cwd();
    let root = crate::process::current_fs_root();
    let logical = crate::vfs::root_relative_global(root.as_str(), cwd.as_str())
        .unwrap_or_else(|_| alloc::string::String::from("/"));
    let bytes = logical.as_bytes();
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
    i64::try_from(needed).unwrap_or(i64::MAX)
}

/// `chdir(path)`: resolve against the cwd, require a directory and store it.
pub(crate) fn sys_chdir(ptr: u64) -> i64 {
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
pub(crate) fn sys_chroot(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if !crate::process::current_credentials_or_root().has_cap_effective(CAP_SYS_CHROOT) {
        return Errno::EPERM.as_i64();
    }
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

/// `pivot_root(new_root, put_old)`: change the root to `new_root`.
///
/// The kernel models process roots as global path prefixes over a per-process
/// mount namespace. Both arguments are resolved inside the current logical
/// root, must be directories, `put_old` must lie at or below `new_root`, and
/// `new_root` must have a mount covering it. The process root and cwd move to
/// `new_root`, matching the observable effect needed by service namespace
/// setup. The old root mount is not re-attached at `put_old` in this model.
pub(crate) fn sys_pivot_root(new_root_ptr: u64, put_old_ptr: u64) -> i64 {
    let new_root_arg = match user_cstr(new_root_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let put_old_arg = match user_cstr(put_old_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(error) = crate::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    let new_root =
        match crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), &new_root_arg, true) {
            Ok(path) => path,
            Err(error) => return error.as_errno().as_i64(),
        };
    let put_old =
        match crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), &put_old_arg, true) {
            Ok(path) => path,
            Err(error) => return error.as_errno().as_i64(),
        };
    for path in [new_root.as_str(), put_old.as_str()] {
        match crate::vfs::stat_path(path) {
            Ok(metadata) if metadata.mode & S_IFMT == S_IFDIR => {}
            Ok(_) => return Errno::ENOTDIR.as_i64(),
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    if put_old != new_root && !is_inside_root(&new_root, &put_old) {
        return Errno::EINVAL.as_i64();
    }
    if new_root == root.as_str() {
        return Errno::EINVAL.as_i64();
    }
    if new_root.len() > crate::process::CWD_MAX {
        return Errno::ENAMETOOLONG.as_i64();
    }
    if let Err(error) = crate::process::set_current_fs_root(&new_root) {
        return error.as_errno().as_i64();
    }
    if let Err(error) = crate::process::set_current_cwd(&new_root) {
        return error.as_errno().as_i64();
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
pub(crate) fn sys_mount(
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
pub(crate) fn sys_umount2(target_ptr: u64, flags: u64) -> i64 {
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
    const MNT_DETACH: u32 = 2;
    if flags & MNT_DETACH != 0 && target == crate::process::current_fs_root().as_str() {
        return 0;
    }
    match crate::vfs::umount_with_flags(&target, flags) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `unlink(path)`: remove a file, resolving relative paths against the cwd.
///
/// On the overlay demo a lower-only file becomes a whiteout in the upper
/// layer, so subsequent lookups return `ENOENT`.
pub(crate) fn sys_unlink(ptr: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::unlink(&absolute) {
        Ok(()) => {
            crate::net::forget_unix_path(&path);
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `unlinkat(dirfd, path, flags)`: `AT_REMOVEDIR` selects `rmdir`.
///
/// Resolution is shared through [`resolve_dirfd`]. Any flag other than
/// `AT_REMOVEDIR` returns `EINVAL`.
pub(crate) fn sys_unlinkat(dirfd: u64, ptr: u64, flags: u64) -> i64 {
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
        Ok(()) => {
            if flags & removedir == 0 {
                crate::net::forget_unix_path(&path);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Resolve the path of `readlink`/`readlinkat` and return the link payload.
///
/// Resolution is shared through [`resolve_dirfd`], so a real directory
/// descriptor resolves relative names against its recorded path.
pub(crate) fn readlink_at(dirfd: i64, path: &str) -> KernelResult<Vec<u8>> {
    let dirfd = i64::from(dirfd as u32 as i32);
    // Linux allows readlinkat(fd, "", ...) to read the target of an O_PATH
    // descriptor referring to a symlink; systemd-tmpfiles relies on it after
    // opening a link with O_PATH|O_NOFOLLOW.
    if path.is_empty() {
        if dirfd == i64::from(at::FDCWD) || dirfd < 0 {
            return Err(KernelError::Abi(Errno::ENOENT));
        }
        let fd = u64::try_from(dirfd).map_err(|_| KernelError::Abi(Errno::EBADF))?;
        let slot = crate::process::current_resource_slot()
            .or_else(crate::process::current_index)
            .unwrap_or(0);
        let inode = crate::vfs::fd_inode(slot, fd)?;
        return crate::vfs::readlink_inode(inode.as_ref());
    }
    let absolute = resolve_dirfd_nofollow(dirfd, path).map_err(KernelError::Abi)?;
    crate::vfs::readlink(&absolute)
}

/// `readlink(path, buf, bufsize)`: copy a symlink target without a NUL.
///
/// `bufsize == 0` is `EINVAL`. The returned byte count is the number of target
/// bytes copied, capped at `bufsize`; no terminating NUL is written.
pub(crate) fn sys_readlink(ptr: u64, buf: u64, bufsize: u64) -> i64 {
    sys_readlinkat(at::FDCWD as i64 as u64, ptr, buf, bufsize)
}

/// `readlinkat(dirfd, path, buf, bufsize)`.
pub(crate) fn sys_readlinkat(dirfd: u64, ptr: u64, buf: u64, bufsize: u64) -> i64 {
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

/// `creat(path, mode)`: create or truncate a write-only file.
///
/// Linux implements `creat` as `open(path, O_CREAT|O_WRONLY|O_TRUNC, mode)`;
/// routing through [`sys_openat`] applies the same validation and umask.
pub(crate) fn sys_creat(ptr: u64, mode: u64) -> i64 {
    let flags = OpenFlags::CREAT.bits() | OpenFlags::WRONLY.bits() | OpenFlags::TRUNC.bits();
    sys_openat(at::FDCWD as i64, ptr, u64::from(flags), mode)
}

/// `openat(dirfd, path, flags, mode)`.
///
/// Absolute paths ignore `dirfd`, `AT_FDCWD` resolves against the cwd and a
/// real directory descriptor resolves relative names against its recorded
/// path. Flags and the access mode are validated before the path is copied.
/// The mode is masked by the process umask before reaching the VFS.
pub(crate) fn sys_openat(dirfd: i64, ptr: u64, flags: u64, mode: u64) -> i64 {
    let dirfd = i64::from(dirfd as u32 as i32);
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(mode) = u32::try_from(mode) else {
        return Errno::EINVAL.as_i64();
    };
    let mode = super::masked_mode(mode);
    let flags = OpenFlags(flags);
    if flags.bits() & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let resolved = if flags.contains(OpenFlags::NOFOLLOW) {
        resolve_dirfd_nofollow(dirfd, &path)
    } else {
        resolve_dirfd(dirfd, &path)
    };
    let absolute = match resolved {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    // O_NOFOLLOW on a real symlink is ELOOP, except O_PATH (which opens the
    // link itself) and O_CREAT|O_EXCL (which reports EEXIST).
    if flags.contains(OpenFlags::NOFOLLOW)
        && !flags.contains(OpenFlags::PATH)
        && let Ok(meta) = crate::vfs::lstat_path(&absolute)
        && meta.mode & S_IFMT == S_IFLNK
    {
        if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL) {
            return Errno::EEXIST.as_i64();
        }
        return Errno::ELOOP.as_i64();
    }
    if mount_flags_for_path(&absolute).contains(MountFlags::NODEV)
        && let Ok(meta) = crate::vfs::stat_path(&absolute)
    {
        let kind = meta.mode & S_IFMT;
        if kind == S_IFCHR || kind == S_IFBLK {
            return Errno::EACCES.as_i64();
        }
    }
    match crate::vfs::open(&absolute, flags, mode) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}
