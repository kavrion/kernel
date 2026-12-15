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

pub(super) use io::{
    sys_close, sys_dup, sys_dup2, sys_dup3, sys_fcntl, sys_fsync, sys_getdents, sys_getdents64,
    sys_preadv, sys_pwrite64, sys_pwritev,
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
    sys_fchownat, sys_ftruncate, sys_linkat, sys_mkdir, sys_mkdirat, sys_mknod, sys_mknodat,
    sys_rename, sys_renameat, sys_rmdir, sys_symlinkat, sys_sync, sys_truncate, sys_utimensat,
};
#[cfg(test)]
pub(super) use path::readlink_at;
#[cfg(test)]
pub(super) use path::resolve_path;
pub(super) use path::{
    decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, resolve_user_path,
    resolve_user_path_nofollow, sys_chdir, sys_chroot, sys_getcwd, sys_mount, sys_openat,
    sys_pivot_root, sys_readlink, sys_readlinkat, sys_umount2, sys_unlink, sys_unlinkat,
};
