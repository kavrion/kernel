//! Per-process mount namespaces.
//!
//! Process slots without an entry share the global initial namespace stored in
//! [`crate::vfs::state::VFS`]. `unshare(CLONE_NEWNS)` installs a private
//! namespace cell; `fork`/`clone` inherit the same cell (Linux shares the
//! namespace until one side unshares) and `execve` preserves it. Path and mount
//! operations route through [`with_vfs`] / [`with_vfs_read`], which operate on
//! the calling slot's cell when present and on the initial namespace otherwise.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::Vfs;
use kernel_fs::mount::{MountNamespace, MountPoint};

use crate::process::MAX_PROCESSES;
use crate::vfs::permissions;
use crate::vfs::state::VFS;

/// Stable identifier of the initial mount namespace.
pub(crate) const INITIAL_NAMESPACE_ID: u64 = 1;
/// Next identifier handed to a private namespace clone.
static NEXT_NAMESPACE_ID: AtomicU64 = AtomicU64::new(2);

/// One per-slot namespace cell with a stable id for `/proc/.../ns/mnt`.
pub(crate) struct NamespaceCell {
    pub(crate) id: u64,
    pub(crate) namespace: MountNamespace,
}

impl NamespaceCell {
    fn new(namespace: MountNamespace) -> Self {
        Self {
            id: NEXT_NAMESPACE_ID.fetch_add(1, Ordering::Relaxed),
            namespace,
        }
    }
}

/// Per-process private namespace slots; `None` shares the initial namespace.
static NAMESPACES: SpinLock<[Option<Arc<SpinLock<NamespaceCell>>>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

/// Reference to a mount namespace for namespace file descriptors.
#[derive(Clone)]
pub(crate) enum NamespaceRef {
    Initial,
    Private(Arc<SpinLock<NamespaceCell>>),
}

impl NamespaceRef {
    /// Stable namespace identifier reported by `readlink` on `/proc/.../ns/mnt`.
    pub(crate) fn id(&self) -> u64 {
        match self {
            Self::Initial => INITIAL_NAMESPACE_ID,
            Self::Private(cell) => cell.lock().id,
        }
    }

    /// Clone a snapshot of the referenced namespace.
    pub(crate) fn snapshot(&self) -> MountNamespace {
        match self {
            Self::Initial => VFS.lock().namespace().clone(),
            Self::Private(cell) => cell.lock().namespace.clone(),
        }
    }
}

fn current_slot() -> usize {
    crate::process::current_slot_lenient()
}

fn cell_for_slot(slot: usize) -> Option<Arc<SpinLock<NamespaceCell>>> {
    NAMESPACES
        .lock()
        .get(slot)
        .and_then(|entry| entry.as_ref())
        .cloned()
}

fn current_cell() -> Option<Arc<SpinLock<NamespaceCell>>> {
    cell_for_slot(current_slot())
}

/// Clone the calling slot's current namespace.
pub(crate) fn current_namespace_clone() -> MountNamespace {
    if let Some(cell) = current_cell() {
        return cell.lock().namespace.clone();
    }
    VFS.lock().namespace().clone()
}

/// Run `f` against the calling process's VFS (mutable) with lock/writeback.
pub(crate) fn with_vfs<R>(f: impl FnOnce(&mut Vfs) -> KernelResult<R>) -> KernelResult<R> {
    if let Some(cell) = current_cell() {
        let mut guard = cell.lock();
        let mut vfs = Vfs::from_namespace(guard.namespace.clone());
        let result = f(&mut vfs);
        guard.namespace = vfs.into_namespace();
        result
    } else {
        let mut vfs = VFS.lock();
        f(&mut vfs)
    }
}

/// Run `f` against the calling process's VFS (read-only snapshot).
///
/// The private cell lock is held during the closure so reentrant
/// `mount_table_try` calls observe the busy registry and return `None` instead
/// of blocking, mirroring the initial-namespace behavior.
pub(crate) fn with_vfs_read<R>(f: impl FnOnce(&Vfs) -> KernelResult<R>) -> KernelResult<R> {
    if let Some(cell) = current_cell() {
        let guard = cell.lock();
        let vfs = Vfs::from_namespace(guard.namespace.clone());
        f(&vfs)
    } else {
        let vfs = VFS.lock();
        f(&vfs)
    }
}

/// Clone the mount covering `path` in the calling process's namespace.
pub(crate) fn mount_snapshot_current(path: &str) -> KernelResult<(MountPoint, String)> {
    with_vfs_read(|vfs| vfs.mount_snapshot_absolute(path))
}

/// Clone the visible mount table of the calling process's namespace.
pub(crate) fn mounts_current() -> Vec<MountPoint> {
    let mut mounts = if let Some(cell) = current_cell() {
        let guard = cell.lock();
        guard.namespace.mounts().to_vec()
    } else {
        VFS.lock().mounts().to_vec()
    };
    mounts.retain(|mount| !crate::vfs::is_detached_mount_path(mount.target()));
    mounts
}

/// Non-blocking variant of [`mounts_current`] for reentrant callbacks.
pub(crate) fn mounts_current_try() -> Option<Vec<MountPoint>> {
    if let Some(cell) = current_cell() {
        let guard = cell.try_lock()?;
        let mut mounts = guard.namespace.mounts().to_vec();
        mounts.retain(|mount| !crate::vfs::is_detached_mount_path(mount.target()));
        return Some(mounts);
    }
    VFS.try_lock().map(|vfs| {
        let mut mounts = vfs.mounts().to_vec();
        mounts.retain(|mount| !crate::vfs::is_detached_mount_path(mount.target()));
        mounts
    })
}

/// Remove a detached mount in the calling process's namespace without blocking.
pub(crate) fn remove_detached_current(path: &str) {
    if let Some(cell) = current_cell() {
        let Some(mut guard) = cell.try_lock() else {
            return;
        };
        let mut vfs = Vfs::from_namespace(guard.namespace.clone());
        if vfs.umount_detach(path).is_ok() {
            guard.namespace = vfs.into_namespace();
        }
        return;
    }
    let Some(mut vfs) = VFS.try_lock() else {
        return;
    };
    let _ = vfs.umount_detach(path);
}

fn install_current_cell(cell: Arc<SpinLock<NamespaceCell>>) -> KernelResult<()> {
    let slot = current_slot();
    let mut namespaces = NAMESPACES.lock();
    let entry = namespaces
        .get_mut(slot)
        .ok_or(KernelError::InvalidArgument)?;
    *entry = Some(cell);
    Ok(())
}

/// `unshare(CLONE_NEWNS)`: clone the caller's namespace so later mount changes
/// are private to the calling slot.
pub(crate) fn unshare_current() -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let namespace = current_namespace_clone();
    let cell = Arc::new(SpinLock::new(NamespaceCell::new(namespace)));
    install_current_cell(cell)
}

/// Inherit the parent's namespace cell for `fork`/`clone`.
pub(crate) fn inherit(parent_slot: usize, child_slot: usize) {
    if child_slot >= MAX_PROCESSES {
        return;
    }
    let parent = NAMESPACES
        .lock()
        .get(parent_slot)
        .and_then(|entry| entry.clone());
    if let Some(entry) = NAMESPACES.lock().get_mut(child_slot) {
        *entry = parent;
    }
}

/// Drop a slot's namespace reference when the slot is freed.
pub(crate) fn forget(slot: usize) {
    if slot >= MAX_PROCESSES {
        return;
    }
    if let Some(entry) = NAMESPACES.lock().get_mut(slot) {
        *entry = None;
    }
}

/// Namespace reference for a process slot.
pub(crate) fn reference_for_slot(slot: usize) -> NamespaceRef {
    match cell_for_slot(slot) {
        Some(cell) => NamespaceRef::Private(cell),
        None => NamespaceRef::Initial,
    }
}

/// Namespace reference of the calling slot.
pub(crate) fn current_reference() -> NamespaceRef {
    reference_for_slot(current_slot())
}

/// `setns(2)` for mount namespace descriptors: replace the caller's namespace
/// with a private clone of the referenced one.
pub(crate) fn setns_current(reference: &NamespaceRef) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let namespace = reference.snapshot();
    let cell = Arc::new(SpinLock::new(NamespaceCell::new(namespace)));
    install_current_cell(cell)
}

/// Namespace id currently used by `slot`, if the process exists.
#[cfg(test)]
pub(crate) fn namespace_id_for_slot(slot: usize) -> Option<u64> {
    match cell_for_slot(slot) {
        Some(cell) => Some(cell.lock().id),
        None => (slot < MAX_PROCESSES).then_some(INITIAL_NAMESPACE_ID),
    }
}

/// Reset all per-slot namespaces (host test cleanup).
#[cfg(test)]
pub(crate) fn reset_namespaces() {
    let mut namespaces = NAMESPACES.lock();
    for entry in namespaces.iter_mut() {
        *entry = None;
    }
}

#[cfg(test)]
mod tests;
