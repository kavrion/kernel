//! Advisory `flock` locks keyed by open-file description.
//!
//! Locks are associated with the `FileObject` shared by `dup` and `fork`, not
//! with a process or an fd number. The inode supplies the stable `(fs_id, ino)`
//! key. The lock table never blocks; blocking is handled by
//! `Pending::Flock` in the process layer.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::CacheId;

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
static LOCKS: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

#[derive(Clone, Copy)]
struct Entry {
    key: CacheId,
    owner: u64,
    exclusive: bool,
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
