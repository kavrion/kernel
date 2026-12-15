//! Advisory `flock` locks keyed by open-file description.
//!
//! Locks are associated with the descriptor object shared by `dup` and `fork`,
//! not with a process or an fd number. Regular and filesystem-backed inodes use
//! their stable `(fs_id, ino)` `cache_id`; pseudo filesystems without a
//! `filesystem_id` (devtmpfs, procfs, sysfs, ...) use a synthetic domain
//! derived from the covering mount id, so equal inode numbers from different
//! filesystems never collide. The lock table never blocks; blocking is handled
//! by `Pending::Flock` in the process layer.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{CacheId, Inode};

/// High bit marking a synthetic filesystem domain derived from a mount id.
///
/// Real filesystem ids come from `kernel_fs::vfs::next_fs_id`, which starts at
/// one and stays far below this range, so the two namespaces cannot collide.
const MOUNT_KEY_FLAG: u64 = 1 << 63;
/// Second synthetic domain for inodes with neither a filesystem id nor a path.
const DETACHED_KEY_FLAG: u64 = 1 << 62;

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
static LOCKS: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

#[derive(Clone, Copy)]
struct Entry {
    key: CacheId,
    owner: u64,
    exclusive: bool,
}

/// Derive the stable lock key of `inode`.
///
/// Filesystems that expose a `cache_id` or an independent `filesystem_id`
/// keep their `(fs_id, ino)` identity. Nodes from pseudo filesystems without
/// one (devtmpfs console/tty nodes, procfs, sysfs, ...) are keyed by their
/// covering mount id and inode number, which keeps separate filesystems with
/// overlapping inode numbers isolated. `path` is `None` only for internal
/// objects; those fall back to a detached domain.
pub(crate) fn key_for_inode(inode: &dyn Inode, path: Option<&str>) -> CacheId {
    if let Some(id) = inode.cache_id() {
        return id;
    }
    if let Some(fs_id) = inode.filesystem_id().filter(|id| *id != 0) {
        return (fs_id, inode.ino().get());
    }
    let ino = inode.ino().get();
    if let Some(mount) = path.and_then(crate::vfs::mount_id_of_path) {
        return (MOUNT_KEY_FLAG | (mount & !MOUNT_KEY_FLAG), ino);
    }
    (DETACHED_KEY_FLAG, ino)
}

/// Allocate a fresh open-file-description owner token.
pub(crate) fn new_owner() -> u64 {
    NEXT_OWNER.fetch_add(1, Ordering::Relaxed)
}

/// Try to acquire or convert a lock for `owner`.
pub(crate) fn try_lock(key: CacheId, owner: u64, exclusive: bool) -> KernelResult<()> {
    let mut locks = LOCKS.lock();
    let conflict = locks
        .iter()
        .any(|entry| entry.key == key && entry.owner != owner && (exclusive || entry.exclusive));
    if conflict {
        return Err(KernelError::WouldBlock);
    }
    if let Some(entry) = locks
        .iter_mut()
        .find(|entry| entry.key == key && entry.owner == owner)
    {
        entry.exclusive = exclusive;
        return Ok(());
    }
    locks.push(Entry {
        key,
        owner,
        exclusive,
    });
    Ok(())
}

/// Release one `(inode, owner)` lock. Wakes blocked waiters outside the table
/// lock; a spurious wake is harmless because completion retries.
pub(crate) fn unlock(key: CacheId, owner: u64) {
    let removed = {
        let mut locks = LOCKS.lock();
        let before = locks.len();
        locks.retain(|entry| !(entry.key == key && entry.owner == owner));
        locks.len() != before
    };
    if removed {
        crate::process::wake_flock_waiters();
    }
}

/// Release every lock owned by an open-file description.
pub(crate) fn release_owner(owner: u64) {
    let removed = {
        let mut locks = LOCKS.lock();
        let before = locks.len();
        locks.retain(|entry| entry.owner != owner);
        locks.len() != before
    };
    if removed {
        crate::process::wake_flock_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_locks_coexist_and_exclusive_conflicts() {
        let key = (1, 10);
        assert_eq!(try_lock(key, 1, false), Ok(()));
        assert_eq!(try_lock(key, 2, false), Ok(()));
        assert_eq!(try_lock(key, 3, true), Err(KernelError::WouldBlock));
        unlock(key, 1);
        unlock(key, 2);
        assert_eq!(try_lock(key, 3, true), Ok(()));
        release_owner(3);
    }

    #[test]
    fn same_owner_can_convert() {
        let key = (1, 11);
        assert_eq!(try_lock(key, 4, false), Ok(()));
        assert_eq!(try_lock(key, 4, true), Ok(()));
        assert_eq!(try_lock(key, 5, false), Err(KernelError::WouldBlock));
        assert_eq!(try_lock(key, 4, false), Ok(()));
        assert_eq!(try_lock(key, 5, false), Ok(()));
        release_owner(4);
        release_owner(5);
    }
}
