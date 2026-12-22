//! Kernel VFS state: tmpfs root, mount registry and per-process namespaces.
//!
//! The mount registry lives in [`kernel_fs::Vfs`] behind the initial namespace
//! state. Open files are per-process descriptors managed by [`crate::fd`]; the
//! wrappers are re-exported here so callers keep using `crate::vfs::open` and
//! friends. Lock order is strict:
//!
//! 1. The VFS/namespace lock is taken only to resolve, create or open a path.
//! 2. The VFS guard is dropped before the descriptor table is taken.
//! 3. File operations take the descriptor table and the per-object lock; the
//!    per-inode locks inside `kernel-fs` are always acquired beneath them.
//!
//! [`init`] mounts a small demo tree used by the shell and initializes the
//! console descriptors of process slot 0 so the first user image can run
//! before `process::init` re-installs PID 1's table.
//!
//! The implementation is split by responsibility:
//! - [`state`] holds the global initial namespace, generations and boot setup;
//! - [`namespace`] maps process slots to private mount namespaces;
//! - [`mount`] implements `mount(2)`, `umount2(2)` and the mount drivers;
//! - [`path`] resolves paths, devtmpfs virtual links and inode identities;
//! - [`mutate`] implements local namespace and metadata mutations;
//! - [`permissions`] maps process credentials to `kernel-fs` DAC checks;
//! - [`security`] stores `security.capability` and namespace-magic entries.

mod backing;
mod mount;
mod mutate;
mod namespace;
mod path;
pub(crate) mod permissions;
mod security;
mod state;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use crate::fd::{DIRENT64_ALIGN, DIRENT64_HEADER};
pub use crate::fd::{
    FD_MAX, FdObject, FdSlot, access, close, dup, dup_min, dup2, dup3, eventfd, fd_access,
    fd_close, fd_close_all, fd_close_cloexec, fd_copy, fd_dup, fd_dup2, fd_dup3, fd_flock_target,
    fd_flock_unlock, fd_get_cloexec, fd_getdents, fd_getdents_classic, fd_init, fd_inode,
    fd_is_console, fd_is_tty, fd_lseek, fd_open, fd_pipe, fd_pipe_read, fd_pipe_write, fd_read,
    fd_set_cloexec, fd_set_status_flags, fd_stat, fd_status_flags, fd_write, get_cloexec, getdents,
    getdents64, is_console, is_open, is_tty, lseek, open, pipe, pipe_read_end, pipe_write_end,
    read, set_cloexec, set_status_flags, stat_fd, status_flags, write,
};

pub use mutate::{
    access_path, access_path_mode, chmod, chown, create_socket_node, lchown, link, mkdir, mknod,
    rename, rmdir, set_times, set_times_nofollow, symlink, truncate_path, unlink,
};
pub(crate) use path::readlink_inode;
pub use path::{inode_at, lstat_path, readlink, stat_path};
pub use state::{Metadata, init, is_detached_mount_path, mount_generation};

pub use mount::{
    mount, mount_9p, mount_ext4, mount_ext4_disk, mount_persistent_overlay, mount_table,
    mount_table_try, mount_with_data, umount, umount_with_flags,
};

pub(crate) use mount::{
    attach_detached_tree, mount_nosuid_for_path, open_tree_current, set_mount_attrs,
};
pub(crate) use namespace::{
    current_reference, forget as namespace_forget, inherit as namespace_inherit,
    reference_for_slot, setns_current, unshare_current,
};
#[cfg(test)]
pub(crate) use namespace::{namespace_id_for_slot, reset_namespaces};

pub(crate) use mount::mount_flags_from_attr;
#[cfg(test)]
pub(crate) use mount::mount_flags_from_ms;
pub(crate) use mount::mount_id_of_path;
#[cfg(test)]
pub(crate) use mount::{
    MNT_DETACH, MNT_FORCE, MS_BIND, MS_MOVE, MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_PRIVATE, MS_RDONLY,
    MS_REC, MS_REMOUNT, MS_SHARED, MS_SLAVE, MS_UNBINDABLE, block_device_from_source,
};
pub(crate) use mount::{
    attach_detached_mount, move_detached_mount, move_mount_path, remove_detached_mount,
    set_mount_flags,
};
pub(crate) use mutate::open_file;
pub(crate) use mutate::{access_fd_mode, access_path_mode_nofollow};
pub(crate) use path::{
    InodeIdentity, InodeKey, apply_devfs_rdev, identity_at, identity_for_inode, metadata_for,
    parent_identity, resolve_root_path, root_relative_global, target_for_mutation,
    target_for_mutation_nofollow,
};
pub(crate) use permissions::{
    assign_new_owner as assign_new_inode_owner, check_chmod as check_chmod_inode,
    check_chown as check_chown_inode,
};
pub(crate) use security::{
    NamespaceTarget, SECURITY_CAPABILITY, extend_xattr_list, namespace_magic_link,
    namespace_magic_meta, namespace_magic_ref, read_capability_inode, remove_capability,
    require_setfcap, store_capability, stored_capability,
};
#[cfg(test)]
pub(crate) use state::TEST_LOCK;
#[cfg(test)]
pub(crate) use state::VFS;
#[cfg(test)]
pub(crate) use state::mount_readlink_fixture;
pub(crate) use state::take_pending_notify_paths;

#[cfg(test)]
use alloc::sync::Arc;
#[cfg(test)]
use kernel_abi::Errno;
#[cfg(test)]
use kernel_abi::flags::OpenFlags;
#[cfg(test)]
use kernel_abi::structs::Timespec;
#[cfg(test)]
use kernel_abi::types::Mode;
#[cfg(test)]
use kernel_core::{KernelError, KernelResult};
#[cfg(test)]
use kernel_fs::block::BlockDevice;
#[cfg(test)]
use kernel_fs::mount::MountFlags;
#[cfg(test)]
use kernel_fs::vfs::{S_IFCHR, S_IFDIR, S_IFMT, S_IFREG};
