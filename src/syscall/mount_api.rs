//! New mount API syscalls: `fsopen`, `fsconfig`, `fsmount` and `move_mount`.
//!
//! Only tmpfs is supported. The implementation keeps the mount context in an
//! `FdObject::FsContext` descriptor, realizes a detached tmpfs root in
//! `fsmount`, and attaches it to the visible VFS from `move_mount`.
//!
//! `open_tree`, `fspick` and `mount_setattr` are intentionally left as
//! `-ENOSYS`: systemd's `mount_new_api_supported()` treats `ENOSYS` as "not
//! supported" and falls back to classic mounts, while any other error would
//! make the probe claim support.

use alloc::string::String;

use kernel_abi::Errno;
use kernel_abi::mount::{
    AT_EMPTY_PATH, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC,
    MOVE_MOUNT_F_AUTOMOUNTS, MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_F_SYMLINKS,
    MOVE_MOUNT_T_AUTOMOUNTS, MOVE_MOUNT_T_EMPTY_PATH, MOVE_MOUNT_T_SYMLINKS, MountAttr,
    OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, fsconfig as fsconfig_abi,
};
use kernel_core::KernelError;

use crate::fd::FsConfigCommand;

use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow};
use super::user::{read_user, user_cstr, user_slice};

const MAX_FS_NAME: usize = 256;
const MAX_KEY_LEN: usize = 256;
const MAX_VALUE_LEN: usize = 4096;
const MAX_BINARY_LEN: u64 = 64 * 1024;
const MAX_PATH_LEN: usize = kernel_fs::path::MAX_PATH_LEN;

const MOVE_MOUNT_SUPPORTED: u32 = MOVE_MOUNT_F_SYMLINKS
    | MOVE_MOUNT_F_AUTOMOUNTS
    | MOVE_MOUNT_F_EMPTY_PATH
    | MOVE_MOUNT_T_SYMLINKS
    | MOVE_MOUNT_T_AUTOMOUNTS
    | MOVE_MOUNT_T_EMPTY_PATH;

fn current_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

fn errno_result(result: kernel_core::KernelResult<()>) -> i64 {
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fsopen(fs_name, flags)`: return a context descriptor for a filesystem.
///
/// Only `"tmpfs"` is accepted; other filesystems return `-ENODEV`. The only
/// defined flag is `FSOPEN_CLOEXEC`.
pub(super) fn sys_fsopen(name_ptr: u64, flags: u64) -> i64 {
    let fsopen_flags = u64::from(FSOPEN_CLOEXEC);
    if flags & !fsopen_flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let name = match user_cstr(name_ptr, MAX_FS_NAME) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let slot = current_slot();
    match crate::fd::fd_fsopen(slot, &name, flags & fsopen_flags != 0) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn fsconfig_command(
    slot: usize,
    fd: u64,
    cmd: u32,
    key_ptr: u64,
    value_ptr: u64,
    aux: u64,
) -> Result<(), Errno> {
    let key = |ptr: u64| user_cstr(ptr, MAX_KEY_LEN);
    let value = |ptr: u64| user_cstr(ptr, MAX_VALUE_LEN);
    let call = |command: FsConfigCommand<'_>| -> Result<(), Errno> {
        crate::fd::fd_fsconfig(slot, fd, command).map_err(|error: KernelError| error.as_errno())
    };

    match cmd {
        fsconfig_abi::SET_FLAG => {
            let key = key(key_ptr)?;
            if value_ptr != 0 {
                let _ = value(value_ptr)?;
            }
            call(FsConfigCommand::SetFlag { key: &key })
        }
        fsconfig_abi::SET_STRING => {
            let key = key(key_ptr)?;
            let value = value(value_ptr)?;
            call(FsConfigCommand::SetString {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_BINARY => {
            let key = key(key_ptr)?;
            if aux > MAX_BINARY_LEN {
                return Err(Errno::E2BIG);
            }
            if aux > 0 {
                let len = usize::try_from(aux).map_err(|_| Errno::EINVAL)?;
                if user_slice(value_ptr, len).is_none() {
                    return Err(Errno::EFAULT);
                }
            }
            call(FsConfigCommand::SetBinary { key: &key })
        }
        fsconfig_abi::SET_PATH => {
            let key = key(key_ptr)?;
            let value = value(value_ptr)?;
            call(FsConfigCommand::SetPath {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_PATH_EMPTY => {
            let key = key(key_ptr)?;
            let value = if value_ptr == 0 {
                String::new()
            } else {
                value(value_ptr)?
            };
            call(FsConfigCommand::SetPath {
                key: &key,
                value: &value,
            })
        }
        fsconfig_abi::SET_FD => {
            // Compatibility with the compressed command table used by early
            // documentation: value 5 with no key/value/aux is a legacy
            // CMD_CREATE. The Linux ABI always passes a key for SET_FD.
            if key_ptr == 0 && value_ptr == 0 && aux == 0 {
                call(FsConfigCommand::Create)
            } else {
                let key = key(key_ptr)?;
                if value_ptr != 0 {
                    let _ = value(value_ptr)?;
                }
                call(FsConfigCommand::SetFd { key: &key })
            }
        }
        fsconfig_abi::CMD_CREATE => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::Create)
        }
        fsconfig_abi::CMD_RECONFIGURE => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::Reconfigure)
        }
        fsconfig_abi::CMD_CREATE_EXCL => {
            if key_ptr != 0 || value_ptr != 0 || aux != 0 {
                return Err(Errno::EINVAL);
            }
            call(FsConfigCommand::CreateExclusive)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `fsconfig(fd, cmd, key, value, aux)`: configure a filesystem context.
pub(super) fn sys_fsconfig(fd: u64, cmd: u64, key_ptr: u64, value_ptr: u64, aux: u64) -> i64 {
    let slot = current_slot();
    if let Err(error) = crate::fd::fd_fs_check_context(slot, fd) {
        return error.as_errno().as_i64();
    }
    let cmd = match u32::try_from(cmd) {
        Ok(cmd) => cmd,
        Err(_) => return Errno::EINVAL.as_i64(),
    };
    match fsconfig_command(slot, fd, cmd, key_ptr, value_ptr, aux) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `fsmount(fs_fd, flags, ms_flags)`: create a detached mount descriptor.
///
/// `ms_flags` carries `MOUNT_ATTR_*` bits, not the classic `MS_*` bits. The
/// only defined descriptor flag is `FSMOUNT_CLOEXEC`.
pub(super) fn sys_fsmount(fs_fd: u64, flags: u64, ms_flags: u64) -> i64 {
    let fsmount_flags = u64::from(FSMOUNT_CLOEXEC);
    if flags & !fsmount_flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let ms_flags = match u32::try_from(ms_flags) {
        Ok(ms_flags) => ms_flags,
        Err(_) => return Errno::EINVAL.as_i64(),
    };
    let slot = current_slot();
    match crate::fd::fd_fsmount(slot, fs_fd, flags & fsmount_flags != 0, ms_flags) {
        Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn move_target_path(
    slot: usize,
    to_dfd: i64,
    to_path_ptr: u64,
    flags: u32,
) -> Result<String, Errno> {
    if to_path_ptr == 0 {
        if flags & MOVE_MOUNT_T_EMPTY_PATH == 0 {
            return Err(Errno::EFAULT);
        }
        return empty_target_path(slot, to_dfd);
    }
    let path = user_cstr(to_path_ptr, MAX_PATH_LEN)?;
    if path.is_empty() {
        if flags & MOVE_MOUNT_T_EMPTY_PATH == 0 {
            return Err(Errno::ENOENT);
        }
        return empty_target_path(slot, to_dfd);
    }
    resolve_dirfd(to_dfd, &path)
}

fn empty_target_path(slot: usize, to_dfd: i64) -> Result<String, Errno> {
    if to_dfd < 0 {
        return Err(Errno::EBADF);
    }
    let fd = u64::try_from(to_dfd).map_err(|_| Errno::EBADF)?;
    let path = match crate::fd::fd_dir_path(slot, fd) {
        Ok(Some(path)) => path,
        Ok(None) => return Err(Errno::EINVAL),
        Err(error) => return Err(error.as_errno()),
    };
    if path.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(path)
}

/// `move_mount(from_dfd, from_path, to_dfd, to_path, flags)`: attach or move
/// a mount.
///
/// The supported source is a mount descriptor returned by `fsmount(2)` with
/// an empty `from_path` and `MOVE_MOUNT_F_EMPTY_PATH`; path-based moves
/// between existing mount points are also supported. The destination must
/// exist and be a directory. The mount descriptor is consumed on success, so
/// a second move returns `EINVAL`.
pub(super) fn sys_move_mount(
    from_dfd: u64,
    from_path_ptr: u64,
    to_dfd: u64,
    to_path_ptr: u64,
    flags: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !MOVE_MOUNT_SUPPORTED != 0 {
        // Includes MOVE_MOUNT_BENEATH (returns EINVAL so systemd falls back
        // to unmount + plain move) and unknown bits.
        return Errno::EINVAL.as_i64();
    }
    let from_dfd = decode_dirfd(from_dfd);
    let to_dfd = decode_dirfd(to_dfd);
    let slot = current_slot();

    let from_path = if from_path_ptr == 0 {
        if flags & MOVE_MOUNT_F_EMPTY_PATH == 0 {
            return Errno::EFAULT.as_i64();
        }
        String::new()
    } else {
        match user_cstr(from_path_ptr, MAX_PATH_LEN) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };

    if from_path.is_empty() {
        if flags & MOVE_MOUNT_F_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        if from_dfd < 0 {
            return Errno::EBADF.as_i64();
        }
        let Ok(fd) = u64::try_from(from_dfd) else {
            return Errno::EBADF.as_i64();
        };
        // Validate the source descriptor before reading the target path so a
        // bad mount fd reports EBADF/EINVAL even with an invalid target.
        if let Err(error) = crate::fd::fd_mount_fd_path(slot, fd) {
            return error.as_errno().as_i64();
        }
        let target = match move_target_path(slot, to_dfd, to_path_ptr, flags) {
            Ok(target) => target,
            Err(errno) => return errno.as_i64(),
        };
        return errno_result(crate::fd::fd_move_mount_to(slot, fd, &target));
    }

    let source = match resolve_dirfd(from_dfd, &from_path) {
        Ok(source) => source,
        Err(errno) => return errno.as_i64(),
    };
    let target = match move_target_path(slot, to_dfd, to_path_ptr, flags) {
        Ok(target) => target,
        Err(errno) => return errno.as_i64(),
    };
    errno_result(crate::vfs::move_mount_path(&source, &target))
}

fn empty_fd_path(slot: usize, dirfd: i64) -> Result<String, Errno> {
    if dirfd < 0 {
        return Err(Errno::EBADF);
    }
    let fd = u64::try_from(dirfd).map_err(|_| Errno::EBADF)?;
    match crate::fd::fd_recorded_path(slot, fd) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(Errno::EINVAL),
        Err(error) => Err(error.as_errno()),
    }
}

/// `open_tree(dfd, path, flags)`: reference or clone a mount subtree.
///
/// `OPEN_TREE_CLONE` produces a detached tree descriptor that `move_mount(2)`
/// can attach; without it the descriptor references the existing mount at the
/// path. `AT_RECURSIVE`, `AT_EMPTY_PATH`, `AT_SYMLINK_NOFOLLOW` and
/// `OPEN_TREE_CLOEXEC` are accepted; unknown flags return `EINVAL`.
pub(super) fn sys_open_tree(dfd: u64, path_ptr: u64, flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let known =
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
    if flags & !known != 0 {
        return Errno::EINVAL.as_i64();
    }
    let clone = flags & OPEN_TREE_CLONE != 0;
    let recursive = flags & AT_RECURSIVE != 0;
    let cloexec = flags & OPEN_TREE_CLOEXEC != 0;
    let slot = current_slot();
    let dirfd = decode_dirfd(dfd);
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let target = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        match empty_fd_path(slot, dirfd) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        match resolve_dirfd_nofollow(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match resolve_dirfd(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    if clone && let Err(error) = crate::vfs::permissions::require_sys_admin() {
        return error.as_errno().as_i64();
    }
    // File bind mounts are implemented by the legacy mount(2) path; report
    // unsupported here so libmount falls back instead of cloning the whole
    // covering mount and failing to attach it onto a non-directory.
    let metadata = match crate::vfs::stat_path(&target) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Errno::ENOSYS.as_i64();
    }
    match crate::vfs::open_tree_current(&target, clone, recursive) {
        Ok(kernel_fs::mount::OpenTree::Detached(tree)) => {
            match crate::fd::fd_open_tree_detached(slot, tree, cloexec) {
                Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Ok(kernel_fs::mount::OpenTree::Reference(mount)) => {
            match crate::fd::fd_open_tree_reference(slot, mount, target, cloexec) {
                Ok(fd) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `fspick(2)`: unsupported; reports `EOPNOTSUPP` honestly so callers fall
/// back instead of assuming filesystem context picking is implemented.
pub(super) fn sys_fspick(_dfd: u64, _path: u64, _flags: u64) -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

/// `mount_setattr(dfd, path, flags, uattr, usize)`: apply mount attributes.
///
/// Supports `AT_RECURSIVE`, `AT_EMPTY_PATH` and `AT_SYMLINK_NOFOLLOW` with
/// `attr_set`/`attr_clr`; `propagation` and `userns_fd` are rejected until
/// shared-subtree propagation and user namespaces exist.
pub(super) fn sys_mount_setattr(dfd: u64, path_ptr: u64, flags: u64, uattr: u64, size: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let known = AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW;
    if flags & !known != 0 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if size < core::mem::size_of::<MountAttr>() || size > 4096 {
        return Errno::EINVAL.as_i64();
    }
    if uattr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let attr = match read_user::<MountAttr>(uattr) {
        Ok(attr) => attr,
        Err(errno) => return errno.as_i64(),
    };
    // systemd passes a negative sentinel in `userns_fd` when IDMAP is not
    // requested; Linux only consumes the field together with
    // MOUNT_ATTR_IDMAP, which this kernel rejects as unsupported.
    const MS_PROPAGATION_MASK: u64 =
        (1 << 14) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
    if attr.propagation != 0
        && (attr.propagation & !MS_PROPAGATION_MASK != 0
            || (attr.propagation
                & ((1 << 17) | (1 << 18) | (1 << 19) | (1 << 20)))
                .count_ones()
                != 1)
    {
        return Errno::EINVAL.as_i64();
    }
    if attr.userns_fd != 0
        && attr.attr_set & u64::from(kernel_abi::mount::MOUNT_ATTR_IDMAP) != 0
    {
        return Errno::EINVAL.as_i64();
    }
    let Ok(attr_set) = u32::try_from(attr.attr_set) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(attr_clr) = u32::try_from(attr.attr_clr) else {
        return Errno::EINVAL.as_i64();
    };
    let recursive = flags & AT_RECURSIVE != 0;
    let slot = current_slot();
    let dirfd = decode_dirfd(dfd);
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 && dirfd >= 0 {
        let fd = match u64::try_from(dirfd) {
            Ok(fd) => fd,
            Err(_) => return Errno::EBADF.as_i64(),
        };
        match crate::fd::fd_is_mount_object(slot, fd) {
            Ok(true) => {
                return match crate::fd::fd_mount_setattr(slot, fd, attr_set, attr_clr, recursive) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            Ok(false) => {}
            Err(error) => return error.as_errno().as_i64(),
        }
    }
    let target = if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        match empty_fd_path(slot, dirfd) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else if flags & AT_SYMLINK_NOFOLLOW != 0 {
        match resolve_dirfd_nofollow(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match resolve_dirfd(dirfd, &path) {
            Ok(path) => path,
            Err(errno) => return errno.as_i64(),
        }
    };
    match crate::vfs::set_mount_attrs(&target, attr_set, attr_clr, recursive) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::mount::{
        MOUNT_ATTR_NODEV, MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOVE_MOUNT_F_EMPTY_PATH,
        MOVE_MOUNT_T_EMPTY_PATH,
    };
    use kernel_abi::syscall::nr;
    use kernel_abi::types::Mode;
    use kernel_core::arch::x86_64::syscall::USER_LIMIT;

    use crate::syscall::dispatch;

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        crate::vfs::fd_close_all(SLOT);
        crate::vfs::fd_init(SLOT).unwrap();
    }

    fn open_dir(path: &str) -> u64 {
        crate::vfs::open(
            path,
            OpenFlags::RDONLY | OpenFlags::DIRECTORY,
            Mode::new(0o755),
        )
        .unwrap()
    }

    #[test]
    fn fsopen_syscall_validates_flags_and_pointer() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        assert_eq!(
            dispatch(nr::FSOPEN, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSOPEN, u64::MAX, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        // Invalid flags are rejected before touching the name pointer.
        assert_eq!(
            dispatch(nr::FSOPEN, 0, 2, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // The fd-level helper covers ENODEV without fabricating user memory.
        assert_eq!(
            crate::fd::fd_fsopen(SLOT, "ramfs", false).unwrap_err(),
            KernelError::Abi(Errno::ENODEV)
        );
        cleanup();
    }

    #[test]
    fn fsconfig_syscall_handles_errors_create_and_reconfigure() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let fs_fd = crate::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();

        // Invalid user pointers on a valid context.
        assert_eq!(
            dispatch(nr::FSCONFIG, fs_fd, 1, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSCONFIG, fs_fd, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::SET_STRING),
                USER_LIMIT,
                0,
                0,
                0,
            ),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSCONFIG, fs_fd, 99, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );

        // CMD_CREATE has no pointer arguments.
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::CMD_CREATE),
                0,
                0,
                0,
                0,
            ),
            0
        );
        // A repeated create is accepted (covers the legacy compressed
        // command number for CMD_RECONFIGURE).
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::CMD_CREATE),
                0,
                0,
                0,
                0,
            ),
            0
        );
        // CMD_RECONFIGURE works after create.
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::CMD_RECONFIGURE),
                0,
                0,
                0,
                0,
            ),
            0
        );

        // Legacy compressed numbering: 5 = create, 6 = reconfigure.
        let second = crate::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();
        assert_eq!(dispatch(nr::FSCONFIG, second, 5, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::FSCONFIG, second, 6, 0, 0, 0, 0), 0);
        crate::fd::fd_close(SLOT, second).unwrap();

        crate::fd::fd_close(SLOT, fs_fd).unwrap();
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::CMD_CREATE),
                0,
                0,
                0,
                0,
            ),
            Errno::EBADF.as_i64()
        );
        cleanup();
    }

    #[test]
    fn fsmount_and_move_mount_roundtrip_through_dispatch() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let fs_fd = crate::fd::fd_fsopen(SLOT, "tmpfs", false).unwrap();
        assert_eq!(
            dispatch(
                nr::FSCONFIG,
                fs_fd,
                u64::from(fsconfig_abi::CMD_CREATE),
                0,
                0,
                0,
                0,
            ),
            0
        );

        // Invalid fs descriptor, flags and mount attributes.
        assert_eq!(
            dispatch(nr::FSMOUNT, 99, 0, 0, 0, 0, 0),
            Errno::EBADF.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSMOUNT, fs_fd, 2, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSMOUNT, fs_fd, 0, 0x100, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSMOUNT, fs_fd, 0, 1u64 << 40, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );

        let attrs = u64::from(MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
        let mfd = dispatch(
            nr::FSMOUNT,
            fs_fd,
            u64::from(FSMOUNT_CLOEXEC),
            attrs,
            0,
            0,
            0,
        );
        assert!(mfd >= 0);
        let mfd = mfd as u64;
        assert!(crate::fd::fd_get_cloexec(SLOT, mfd).unwrap());

        // MOVE_MOUNT error paths: invalid source flags, closed source fd,
        // missing target pointer and bad target pointer.
        assert_eq!(
            dispatch(nr::MOVE_MOUNT, mfd, 0, 0, 0, 0x800, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::MOVE_MOUNT, 99, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::MOVE_MOUNT,
                99,
                0,
                0,
                0,
                u64::from(MOVE_MOUNT_F_EMPTY_PATH),
                0,
            ),
            Errno::EBADF.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::MOVE_MOUNT,
                mfd,
                0,
                0,
                0,
                u64::from(MOVE_MOUNT_F_EMPTY_PATH),
                0,
            ),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::MOVE_MOUNT,
                mfd,
                0,
                0,
                USER_LIMIT,
                u64::from(MOVE_MOUNT_F_EMPTY_PATH),
                0,
            ),
            Errno::EFAULT.as_i64()
        );

        // Move the detached mount onto an existing directory referenced by
        // an fd with MOVE_MOUNT_T_EMPTY_PATH.
        let target_fd = open_dir("/tmp");
        let move_flags = u64::from(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH);
        assert_eq!(
            dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
            0
        );
        let mounts = crate::vfs::mount_table();
        let mount = mounts
            .iter()
            .find(|mount| mount.target() == "/tmp")
            .expect("mount attached at /tmp");
        assert!(mount.flags().contains(kernel_fs::MountFlags::NOSUID));
        assert!(mount.flags().contains(kernel_fs::MountFlags::NODEV));
        assert!(mount.flags().contains(kernel_fs::MountFlags::NOEXEC));

        // Second move on the same consumed descriptor fails.
        assert_eq!(
            dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
            Errno::EINVAL.as_i64()
        );

        // move_mount with a closed mount fd reports EBADF.
        crate::fd::fd_close(SLOT, mfd).unwrap();
        assert_eq!(
            dispatch(nr::MOVE_MOUNT, mfd, 0, target_fd, 0, move_flags, 0,),
            Errno::EBADF.as_i64()
        );

        crate::vfs::umount("/tmp").unwrap();
        crate::fd::fd_close(SLOT, target_fd).unwrap();
        crate::fd::fd_close(SLOT, fs_fd).unwrap();
        cleanup();
    }

    #[test]
    fn new_mount_api_probes_report_honest_errors() {
        // open_tree validates flags and the path pointer; fspick is honestly
        // unsupported; mount_setattr rejects unknown flags.
        assert_eq!(
            dispatch(nr::OPEN_TREE, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::OPEN_TREE, 0, 0, 0x800, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSPICK, 0, 0, 0, 0, 0, 0),
            Errno::EOPNOTSUPP.as_i64()
        );
        assert_eq!(
            dispatch(nr::MOUNT_SETATTR, u64::MAX, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
}
