//! Filesystem, path and metadata syscalls.
//!
//! Split by responsibility:
//! - [`path`] resolves paths, mounts, opens files and reads links;
//! - [`meta`] implements stat/statx/access/statfs and ABI conversions;
//! - [`mutate`] implements entry, metadata, ownership and file-size changes;
//! - [`io`] implements close/dup/getdents/fcntl/positional I/O.

mod io;
mod meta;
mod mutate;
mod path;

#[cfg(test)]
mod tests;

use kernel_abi::types::Mode;

/// Apply an explicit umask to a regular file or directory creation mode.
///
/// Linux stores only the `rwx` bits in the per-process umask; setuid, setgid,
/// sticky and file-type bits pass through unchanged.
pub(super) fn apply_umask(mode: u32, umask: u32) -> u32 {
    (mode & 0o7777) & !(umask & 0o777)
}

/// Apply an explicit umask to a `mknod` mode while preserving type bits.
pub(super) fn apply_mknod_umask(mode: u32, umask: u32) -> u32 {
    mode & !(umask & 0o777)
}

/// Apply the process umask to a regular file or directory creation mode.
pub(super) fn masked_mode(mode: u32) -> Mode {
    Mode::new(apply_umask(mode, crate::process::current_umask()))
}

/// Apply the process umask to a `mknod` mode while preserving type bits.
pub(super) fn masked_mknod_mode(mode: u32) -> Mode {
    Mode::new(apply_mknod_umask(mode, crate::process::current_umask()))
}

pub(super) use io::{
    sys_close, sys_dup, sys_dup2, sys_dup3, sys_fcntl, sys_fsync, sys_getdents, sys_getdents64,
    sys_preadv, sys_pwrite64, sys_pwritev, sys_syncfs,
};
#[cfg(test)]
pub(super) use meta::metadata_at;
#[cfg(test)]
pub(crate) use meta::statfs_for_name;
pub use meta::{stat_to_abi, statx_to_abi};
pub(super) use meta::{
    sys_access, sys_faccessat, sys_faccessat2, sys_fstat, sys_fstatfs, sys_lstat, sys_newfstatat,
    sys_stat, sys_statfs, sys_statx,
};
pub(super) use mutate::{
    sys_chmod, sys_chown, sys_fallocate, sys_fchmod, sys_fchmodat, sys_fchmodat2, sys_fchown,
    sys_lchown,
    sys_fchownat, sys_ftruncate, sys_linkat, sys_mkdir, sys_mkdirat, sys_mknod, sys_mknodat,
    sys_rename, sys_renameat, sys_renameat2, sys_rmdir, sys_symlinkat, sys_sync, sys_truncate,
    sys_utimensat,
};
#[cfg(test)]
pub(super) use path::readlink_at;
#[cfg(test)]
pub(super) use path::resolve_path;
pub(super) use path::{
    decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, resolve_user_path,
    resolve_user_path_nofollow, sys_chdir, sys_chroot, sys_creat, sys_getcwd, sys_mount,
    sys_openat, sys_pivot_root, sys_readlink, sys_readlinkat, sys_umount2, sys_unlink,
    sys_unlinkat,
};
