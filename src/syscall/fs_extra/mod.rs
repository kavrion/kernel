//! Extra filesystem syscalls: `openat2`, `fadvise64`, `copy_file_range` and
//! `setxattrat`.
//!
//! The calls keep validated, non-blocking semantics over the existing VFS and
//! descriptor paths. `openat2` supports `open_how` v0 with the Linux
//! `RESOLVE_*` flag mask accepted and delegated to the existing path walker
//! (full containment and no-symlink enforcement remain best-effort),
//! `fadvise64` validates the advice,
//! offsets and descriptor class as a no-op for regular files/directories,
//! `copy_file_range` transfers between regular files with explicit or cursor
//! offsets, and `setxattrat` wires the new `xattr_args` ABI into the existing
//! xattr path.

use alloc::format;
use alloc::string::String;
use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::flags::xattr::{CREATE as XATTR_CREATE, REPLACE as XATTR_REPLACE};
use kernel_abi::structs::{OpenHow, XattrArgs};
use kernel_abi::types::at;
use kernel_core::KernelError;
use kernel_fs::mount::{MountFlags, covering_mount};
use kernel_fs::vfs::{S_IFBLK, S_IFCHR, S_IFLNK, S_IFMT};

use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow};
use super::user::{read_user, user_cstr, user_slice, user_slice_mut};
use super::xattr::{fd_inode, read_name, read_value, set_xattr_inode, write_inode_path};

mod copy;

#[cfg(test)]
pub(super) use copy::COPY_CHUNK;
pub(super) use copy::{clone_file_range, sys_copy_file_range};

const OPEN_HOW_SIZE: usize = size_of::<OpenHow>();
const MAX_OPEN_HOW_SIZE: usize = 4096;
const OPEN_HOW_RESOLVE_SUPPORTED: u64 = 0x3f;
const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;
const MOUNT_FLAG_NOSYMFOLLOW: u32 = 1 << 31;
const O_CREAT: u64 = 0o100;
const O_TMPFILE: u64 = 0o20200000;
const O_PATH: u64 = 0o10000000;
const OPENAT2_ALLOWED_FLAGS: u64 = 0o3
    | O_CREAT
    | 0o200
    | 0o400
    | 0o1000
    | 0o2000
    | 0o4000
    | 0o10000
    | 0o20000
    | 0o40000
    | 0o100000
    | 0o200000
    | 0o400000
    | 0o1000000
    | 0o2000000
    | 0o4010000
    | O_PATH
    | O_TMPFILE;

const AT_SYMLINK_NOFOLLOW: u32 = at::SYMLINK_NOFOLLOW as u32;
const AT_EMPTY_PATH: u32 = at::EMPTY_PATH as u32;

const FADV_NORMAL: i32 = 0;
const FADV_NOREUSE: i32 = 5;

const MAX_XATTR_ARGS_SIZE: usize = 4096;

fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

fn decode_fd(value: u64) -> Result<u64, Errno> {
    let fd = value as u32 as i32;
    if fd < 0 {
        Err(Errno::EBADF)
    } else {
        Ok(fd as u64)
    }
}

fn openat2_mount_flags(path: &str) -> MountFlags {
    let mounts = crate::vfs::mount_table();
    covering_mount(&mounts, path)
        .map(|mount| mount.flags())
        .unwrap_or_default()
}

fn openat2_mount_id(path: &str) -> Option<u64> {
    let mounts = crate::vfs::mount_table();
    covering_mount(&mounts, path).map(|mount| mount.id())
}

fn openat2_is_under(root: &str, path: &str) -> bool {
    root == "/"
        || path == root
        || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

fn openat2_pop_component(current: &mut String, root: &str) {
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
    if !openat2_is_under(root, current) {
        *current = String::from(root);
    }
}

fn openat2_is_magic_link(path: &str) -> bool {
    if let Some(position) = path.rfind("/proc/") {
        let rest = &path[position + 6..];
        if rest.contains("/ns/") || rest.contains("/fd/") {
            return true;
        }
    }
    path.contains("/dev/char/") || path.contains("/dev/block/")
}

#[allow(clippy::too_many_arguments)]
fn openat2_check_walk(
    raw: &str,
    start: &str,
    root: &str,
    beneath: Option<&str>,
    no_symlinks: bool,
    no_magiclinks: bool,
) -> Result<(), Errno> {
    let mounts = crate::vfs::mount_table();
    let mut current = String::from(start);
    if current.is_empty() {
        current = String::from("/");
    }
    for component in raw.split('/') {
        match component {
            "" | "." => continue,
            ".." => {
                if beneath.is_some_and(|base| current == base) {
                    return Err(Errno::EXDEV);
                }
                openat2_pop_component(&mut current, root);
                if let Some(base) = beneath
                    && !openat2_is_under(base, &current)
                {
                    return Err(Errno::EXDEV);
                }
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
        let Ok(meta) = crate::vfs::lstat_path(&current) else {
            continue;
        };
        if meta.mode & S_IFMT != S_IFLNK {
            continue;
        }
        if no_magiclinks && openat2_is_magic_link(&current) {
            return Err(Errno::ELOOP);
        }
        if no_symlinks {
            return Err(Errno::ELOOP);
        }
        if covering_mount(&mounts, &current)
            .is_some_and(|mount| mount.flags().bits() & MOUNT_FLAG_NOSYMFOLLOW != 0)
        {
            return Err(Errno::ELOOP);
        }
        if let Some(base) = beneath {
            let target = crate::vfs::readlink(&current).map_err(|_| Errno::ELOOP)?;
            let target = core::str::from_utf8(&target).map_err(|_| Errno::EINVAL)?;
            if target.starts_with('/') {
                return Err(Errno::EXDEV);
            }
            let parent = current.rsplit_once('/').map_or("/", |(parent, _)| parent);
            let resolved =
                kernel_fs::path::resolve_at(parent, target).map_err(KernelError::as_errno)?;
            if !openat2_is_under(base, &resolved) {
                return Err(Errno::EXDEV);
            }
        }
    }
    Ok(())
}

/// `openat2(dirfd, path, how, size)`: open with Linux `RESOLVE_*` containment.
///
/// `RESOLVE_BENEATH` rejects absolute paths and `..`/symlink escapes with
/// `EXDEV`, `RESOLVE_IN_ROOT` anchors absolute paths at the directory
/// descriptor, `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS` reject links
/// with `ELOOP`, and `RESOLVE_NO_XDEV` rejects crossing a mount point with
/// `EXDEV`. Symlink chains are checked component-by-component on the raw path;
/// the underlying walker still performs the final resolution.
#[allow(clippy::too_many_arguments)]
pub(super) fn sys_openat2(dirfd: u64, path_ptr: u64, how_ptr: u64, size: u64) -> i64 {
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if !(OPEN_HOW_SIZE..=MAX_OPEN_HOW_SIZE).contains(&size) {
        return Errno::EINVAL.as_i64();
    }
    let how = match read_user::<OpenHow>(how_ptr) {
        Ok(how) => how,
        Err(errno) => return errno.as_i64(),
    };
    if size > OPEN_HOW_SIZE {
        let extra = size - OPEN_HOW_SIZE;
        let Some(tail_ptr) = how_ptr.checked_add(OPEN_HOW_SIZE as u64) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(tail) = user_slice(tail_ptr, extra) else {
            return Errno::EFAULT.as_i64();
        };
        if tail.iter().any(|byte| *byte != 0) {
            return Errno::EINVAL.as_i64();
        }
    }
    if how.flags & !OPENAT2_ALLOWED_FLAGS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if how.flags & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    if how.mode & !0o7777 != 0 {
        return Errno::EINVAL.as_i64();
    }
    let creates = how.flags & (O_CREAT | O_TMPFILE) != 0;
    if !creates && how.mode != 0 {
        return Errno::EINVAL.as_i64();
    }
    if how.resolve & !OPEN_HOW_RESOLVE_SUPPORTED != 0
        || how.resolve & RESOLVE_BENEATH != 0 && how.resolve & RESOLVE_IN_ROOT != 0
    {
        return Errno::EINVAL.as_i64();
    }
    let path = match user_cstr(path_ptr, kernel_fs::path::MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        return Errno::ENOENT.as_i64();
    }
    let dirfd_i = decode_dirfd(dirfd);
    let beneath = how.resolve & RESOLVE_BENEATH != 0;
    let in_root = how.resolve & RESOLVE_IN_ROOT != 0;
    if beneath && path.starts_with('/') {
        return Errno::EXDEV.as_i64();
    }
    let root_obj = crate::process::current_fs_root();
    let cwd_obj = crate::process::current_cwd();
    let root = String::from(root_obj.as_str());
    let cwd = String::from(cwd_obj.as_str());
    let base = if path.starts_with('/') && !in_root {
        // Absolute paths ignore dirfd unless IN_ROOT anchors them.
        root.clone()
    } else if dirfd_i == i64::from(at::FDCWD) {
        cwd
    } else {
        let Ok(fd) = u64::try_from(dirfd_i) else {
            return Errno::EBADF.as_i64();
        };
        let slot = active_slot();
        match crate::fd::fd_dir_path(slot, fd) {
            Ok(Some(path)) => path,
            Ok(None) => return Errno::EINVAL.as_i64(),
            Err(error) => return error.as_errno().as_i64(),
        }
    };
    let walk_start = if in_root || beneath {
        base.clone()
    } else if path.starts_with('/') {
        root.clone()
    } else {
        base.clone()
    };
    let walk_root = if in_root || beneath {
        base.clone()
    } else {
        root
    };
    let needs_walk = beneath
        || how.resolve & RESOLVE_NO_SYMLINKS != 0
        || how.resolve & RESOLVE_NO_MAGICLINKS != 0
        || crate::vfs::mount_table()
            .iter()
            .any(|mount| mount.flags().bits() & MOUNT_FLAG_NOSYMFOLLOW != 0);
    if needs_walk
        && let Err(errno) = openat2_check_walk(
            &path,
            &walk_start,
            &walk_root,
            beneath.then_some(base.as_str()),
            how.resolve & RESOLVE_NO_SYMLINKS != 0,
            how.resolve & RESOLVE_NO_MAGICLINKS != 0,
        )
    {
        return errno.as_i64();
    }
    let flags = OpenFlags(how.flags as u32);
    let follow_final = !flags.contains(OpenFlags::NOFOLLOW);
    let absolute = if in_root || beneath {
        match crate::vfs::resolve_root_path(&base, &base, &path, follow_final) {
            Ok(path) => path,
            Err(error) => return error.as_errno().as_i64(),
        }
    } else if follow_final {
        match resolve_dirfd(dirfd_i, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match resolve_dirfd_nofollow(dirfd_i, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    if (beneath || in_root) && !openat2_is_under(&base, &absolute) {
        return Errno::EXDEV.as_i64();
    }
    if how.resolve & RESOLVE_NO_XDEV != 0 {
        let base_mount = openat2_mount_id(&base);
        let target_mount = openat2_mount_id(&absolute);
        if base_mount.is_none() || target_mount.is_none() || base_mount != target_mount {
            return Errno::EXDEV.as_i64();
        }
    }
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
    if openat2_mount_flags(&absolute).contains(MountFlags::NODEV)
        && let Ok(meta) = crate::vfs::stat_path(&absolute)
    {
        let kind = meta.mode & S_IFMT;
        if kind == S_IFCHR || kind == S_IFBLK {
            return Errno::EACCES.as_i64();
        }
    }
    let mode = super::fs::masked_mode(how.mode as u32);
    match crate::vfs::open(&absolute, flags, mode) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fadvise64(fd, offset, len, advice)`: validate and accept the hint as a
/// no-op for regular files and directories.
pub(super) fn sys_fadvise64(fd: u64, offset: u64, len: u64, advice: u64) -> i64 {
    let fd = match decode_fd(fd) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let advice = advice as u32 as i32;
    if !(FADV_NORMAL..=FADV_NOREUSE).contains(&advice) {
        return Errno::EINVAL.as_i64();
    }
    let offset = offset as i64;
    let len = len as i64;
    if offset < 0 || len < 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = active_slot();
    let class = match crate::fd::fd_fs_class(slot, fd) {
        Ok(class) => class,
        Err(error) => return error.as_errno().as_i64(),
    };
    match class {
        crate::fd::FdFsClass::File(_) => {
            let metadata = match crate::fd::fd_stat(slot, fd) {
                Ok(metadata) => metadata,
                Err(error) => return error.as_errno().as_i64(),
            };
            match metadata.mode & kernel_fs::vfs::S_IFMT {
                kernel_fs::vfs::S_IFREG | kernel_fs::vfs::S_IFDIR => 0,
                _ => Errno::ESPIPE.as_i64(),
            }
        }
        crate::fd::FdFsClass::Console
        | crate::fd::FdFsClass::CharDevice
        | crate::fd::FdFsClass::Pipe
        | crate::fd::FdFsClass::Pty
        | crate::fd::FdFsClass::Socket => Errno::ESPIPE.as_i64(),
        _ => Errno::EINVAL.as_i64(),
    }
}

fn read_offset(ptr: u64) -> Result<Option<u64>, Errno> {
    if ptr == 0 {
        return Ok(None);
    }
    let Some(bytes) = user_slice_mut(ptr, size_of::<i64>()) else {
        return Err(Errno::EFAULT);
    };
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    let value = i64::from_le_bytes(raw);
    if value < 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(value as u64))
}

fn write_offset(ptr: u64, value: u64) -> Result<(), Errno> {
    let value = i64::try_from(value).map_err(|_| Errno::EOVERFLOW)?;
    let Some(bytes) = user_slice_mut(ptr, size_of::<i64>()) else {
        return Err(Errno::EFAULT);
    };
    bytes.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn advance_offset(position: u64, bytes: usize) -> Result<u64, Errno> {
    let bytes = u64::try_from(bytes).map_err(|_| Errno::EOVERFLOW)?;
    let next = position.checked_add(bytes).ok_or(Errno::EOVERFLOW)?;
    if next > i64::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }
    Ok(next)
}

fn current_position(slot: usize, fd: u64) -> Result<u64, Errno> {
    let position = crate::fd::fd_lseek(slot, fd, 0, kernel_abi::types::seek::CUR)
        .map_err(|error| error.as_errno())?;
    if position > i64::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }
    Ok(position)
}

fn set_position(slot: usize, fd: u64, position: u64) -> Result<(), Errno> {
    let position = i64::try_from(position).map_err(|_| Errno::EOVERFLOW)?;
    crate::fd::fd_lseek(slot, fd, position, kernel_abi::types::seek::SET)
        .map(|_| ())
        .map_err(|error| error.as_errno())
}

/// `setxattrat(dfd, path, at_flags, name, args, size)`: path/dirfd-aware
/// `setxattr` using the extensible `xattr_args` structure.
pub(super) fn sys_setxattrat(
    dirfd: u64,
    path_ptr: u64,
    at_flags: u64,
    name_ptr: u64,
    args_ptr: u64,
    size: u64,
) -> i64 {
    let Ok(at_flags) = u32::try_from(at_flags) else {
        return Errno::EINVAL.as_i64();
    };
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if size < size_of::<XattrArgs>() || size > MAX_XATTR_ARGS_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let args = match read_user::<XattrArgs>(args_ptr) {
        Ok(args) => args,
        Err(errno) => return errno.as_i64(),
    };
    if size > size_of::<XattrArgs>() {
        let extra = size - size_of::<XattrArgs>();
        let Some(tail_ptr) = args_ptr.checked_add(size_of::<XattrArgs>() as u64) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(tail) = user_slice(tail_ptr, extra) else {
            return Errno::EFAULT.as_i64();
        };
        if tail.iter().any(|byte| *byte != 0) {
            return Errno::EINVAL.as_i64();
        }
    }
    if args.flags != 0 && args.flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let value = match read_value(args.value, u64::from(args.size)) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let path = match user_cstr(path_ptr, kernel_fs::path::MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let dirfd = decode_dirfd(dirfd);
    if path.is_empty() {
        if at_flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        let (inode, recorded) = match fd_inode(fd) {
            Ok(inode) => inode,
            Err(errno) => return errno.as_i64(),
        };
        return set_xattr_inode(&inode, recorded.as_deref(), &name, value, args.flags);
    }
    let absolute = if at_flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(dirfd, &path)
    } else {
        resolve_dirfd(dirfd, &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, absolute) = match write_inode_path(&absolute) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    set_xattr_inode(&inode, Some(&absolute), &name, value, args.flags)
}

/// Keep the file small and document the `OpenFlags` relation used by callers.
const _: () = assert!(OpenFlags::PATH.bits() as u64 == O_PATH);

#[cfg(test)]
mod tests;
