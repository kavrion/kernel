//! Linking, renaming, permission, ownership, time and file-size mutations.

use alloc::string::String;

use kernel_abi::Errno;
use kernel_abi::structs::Timespec;
use kernel_abi::types::{Mode, at};
use kernel_core::KernelError;
use kernel_fs::path::MAX_PATH_LEN;

use super::super::user::user_cstr;
use super::path::{
    decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, resolve_user_path,
    resolve_user_path_nofollow,
};

fn read_path(ptr: u64) -> Result<String, Errno> {
    user_cstr(ptr, MAX_PATH_LEN)
}

/// Wall-clock time from the boot epoch plus calibrated monotonic uptime.
fn current_timespec() -> Timespec {
    let monotonic = kernel_core::arch::monotonic_nanos();
    let seconds = kernel_core::time::realtime_seconds(
        kernel_core::time::realtime_epoch(),
        monotonic / 1_000_000_000,
    );
    let nanos = (monotonic % 1_000_000_000) as i64;
    Timespec::new(seconds, nanos)
}

/// `symlinkat(target, newdirfd, linkpath)`.
pub(crate) fn sys_symlinkat(target_ptr: u64, newdirfd: u64, link_ptr: u64) -> i64 {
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
pub(crate) fn sys_linkat(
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
pub(crate) fn sys_renameat(olddirfd: u64, old_ptr: u64, newdirfd: u64, new_ptr: u64) -> i64 {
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

/// `RENAME_NOREPLACE`: fail with `EEXIST` when the destination exists.
const RENAME_NOREPLACE: u64 = 0x1;

/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)`.
///
/// Only flags `0` and `RENAME_NOREPLACE` are supported through the regular
/// VFS rename; exchange, whiteout and unknown bits are rejected with `EINVAL`
/// so a caller cannot mistake an unsupported flag for a completed rename.
pub(crate) fn sys_renameat2(
    olddirfd: u64,
    old_ptr: u64,
    newdirfd: u64,
    new_ptr: u64,
    flags: u64,
) -> i64 {
    if flags & !RENAME_NOREPLACE != 0 {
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
    let old_absolute = match resolve_dirfd_nofollow(decode_dirfd(olddirfd), &old) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let new_absolute = match resolve_dirfd_nofollow(decode_dirfd(newdirfd), &new) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if flags & RENAME_NOREPLACE != 0 {
        match crate::vfs::lstat_path(&new_absolute) {
            Ok(_) => return Errno::EEXIST.as_i64(),
            Err(KernelError::NotFound) => {}
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    match crate::vfs::rename(&old_absolute, &new_absolute) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rename(old, new)`.
pub(crate) fn sys_rename(old_ptr: u64, new_ptr: u64) -> i64 {
    sys_renameat(
        at::FDCWD as i64 as u64,
        old_ptr,
        at::FDCWD as i64 as u64,
        new_ptr,
    )
}

/// `chmod(path, mode)`.
pub(crate) fn sys_chmod(ptr: u64, mode: u64) -> i64 {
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
pub(crate) fn sys_fchmod(fd: u64, mode: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    let inode = match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => inode,
        Err(error) => return error.as_errno().as_i64(),
    };
    if let Err(error) = crate::vfs::check_chmod_inode(&*inode) {
        return error.as_errno().as_i64();
    }
    match inode.set_mode(Mode::new((mode as u32) & 0o7777)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchmodat(dirfd, path, mode)`.
pub(crate) fn sys_fchmodat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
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
pub(crate) fn sys_fchmodat2(dirfd: u64, ptr: u64, mode: u64, flags: u64) -> i64 {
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
        if let Err(error) = crate::vfs::check_chmod_inode(&*inode) {
            return error.as_errno().as_i64();
        }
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
    let new_uid = uid.unwrap_or(current_uid);
    let new_gid = gid.unwrap_or(current_gid);
    let changed_uid = (new_uid != current_uid).then_some(new_uid);
    let changed_gid = (new_gid != current_gid).then_some(new_gid);
    if let Err(error) = crate::vfs::check_chown_inode(inode, changed_uid, changed_gid) {
        return error.as_errno().as_i64();
    }
    match inode.set_owner(new_uid, new_gid) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `chown(path, uid, gid)` and `lchown`.
pub(crate) fn sys_chown(ptr: u64, uid: u64, gid: u64) -> i64 {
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

/// `lchown(path, uid, gid)`: change ownership without following a final symlink.
pub(crate) fn sys_lchown(ptr: u64, uid: u64, gid: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::target_for_mutation_nofollow(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchown(fd, uid, gid)`.
pub(crate) fn sys_fchown(fd: u64, uid: u64, gid: u64) -> i64 {
    let slot = crate::process::current_index().unwrap_or(0);
    match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fchownat(dirfd, path, uid, gid, flags)`.
pub(crate) fn sys_fchownat(dirfd: u64, ptr: u64, uid: u64, gid: u64, flags: u64) -> i64 {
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
    if flags & AT_SYMLINK_NOFOLLOW != 0 {
        let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        };
        return match crate::vfs::target_for_mutation_nofollow(&absolute) {
            Ok(inode) => apply_owner(&*inode, uid, gid),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = match resolve_dirfd(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::target_for_mutation(&absolute) {
        Ok(inode) => apply_owner(&*inode, uid, gid),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `utimensat(dirfd, path, times, flags)`.
pub(crate) fn sys_utimensat(dirfd: u64, ptr: u64, times_ptr: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = at::SYMLINK_NOFOLLOW as u64;
    const AT_EMPTY_PATH: u64 = at::EMPTY_PATH as u64;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    const UTIME_NOW: i64 = (1 << 30) - 1;
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let (atime, mtime) = if times_ptr == 0 {
        let now = current_timespec();
        (Some(now), Some(now))
    } else {
        let atime = match super::super::user::read_user::<Timespec>(times_ptr) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let mtime = match super::super::user::read_user::<Timespec>(times_ptr + 16) {
            Ok(time) => time,
            Err(errno) => return errno.as_i64(),
        };
        let now = current_timespec();
        let convert = |time: Timespec| match time.tv_nsec {
            UTIME_OMIT => None,
            UTIME_NOW => Some(now),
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
    let result = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        crate::vfs::set_times_nofollow(&absolute, atime, mtime)
    } else {
        crate::vfs::set_times(&absolute, atime, mtime)
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdir(path, mode)`.
pub(crate) fn sys_mkdir(ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mkdir(&absolute, super::masked_mode(mode as u32)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mkdirat(dirfd, path, mode)`.
pub(crate) fn sys_mkdirat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mkdir(&absolute, super::masked_mode(mode as u32)) {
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
pub(crate) fn sys_mknod(ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mknod(&absolute, super::masked_mknod_mode(mode as u32), dev) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mknodat(dirfd, path, mode, dev)`: `mknod` relativo a un descriptor.
///
/// Comparte la resolución `*at` con el resto de syscalls ([`resolve_dirfd`]);
/// una ruta absoluta ignora `dirfd`, `AT_FDCWD` usa el cwd y un descriptor
/// real exige un directorio abierto.
pub(crate) fn sys_mknodat(dirfd: u64, ptr: u64, mode: u64, dev: u64) -> i64 {
    let path = match read_path(ptr) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd_nofollow(decode_dirfd(dirfd), &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::mknod(&absolute, super::masked_mknod_mode(mode as u32), dev) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rmdir(path)`.
pub(crate) fn sys_rmdir(ptr: u64) -> i64 {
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

/// `sync()`: flush every mounted filesystem to stable storage.
///
/// Each mount root's [`kernel_fs::vfs::Inode::sync`] flushes its block cache
/// and issues the device barrier (ext4) or host flush (9P). Errors are
/// best-effort because Linux `sync(2)` has no error return.
pub(crate) fn sys_sync() -> i64 {
    for mount in crate::vfs::mount_table() {
        let _ = mount.root().sync();
    }
    0
}

/// `ftruncate(fd, length)`: resize a regular file.
///
/// Negative lengths (as signed `off_t`) are `EINVAL`; the descriptor must be a
/// real file (not `O_PATH`). `memfd_create` files use this path.
pub(crate) fn sys_ftruncate(fd: u64, length: u64) -> i64 {
    if length > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    if length > crate::process::rlimit_cur_for_slot(slot, crate::process::RLIMIT_FSIZE as usize) {
        return Errno::EFBIG.as_i64();
    }
    match crate::fd::fd_truncate(slot, fd, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `truncate(path, length)`: resize a regular file by path.
pub(crate) fn sys_truncate(ptr: u64, length: u64) -> i64 {
    if length > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    if length > crate::process::rlimit_cur_for_slot(slot, crate::process::RLIMIT_FSIZE as usize) {
        return Errno::EFBIG.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::truncate_path(&absolute, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fallocate(fd, mode, offset, len)`: reserve space for a regular file.
///
/// The ABI uses signed `loff_t` values: negative arguments and a non-positive
/// length are `EINVAL`. Only mode 0 and `FALLOC_FL_KEEP_SIZE` are accepted by
/// the VFS helper; other modes report `EOPNOTSUPP`.
pub(crate) fn sys_fallocate(fd: u64, mode: u64, offset: u64, len: u64) -> i64 {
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
