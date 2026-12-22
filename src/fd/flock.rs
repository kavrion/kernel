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

/// High bit tagging process-owned POSIX record locks (vs open-description
/// owners allocated by [`new_owner`], which start at one).
const POSIX_OWNER_FLAG: u64 = 1 << 63;

/// One byte-range record lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordLock {
    key: CacheId,
    owner: u64,
    pid: i32,
    exclusive: bool,
    start: u64,
    end: u64,
}

/// Conflicting record lock reported by `F_GETLK`/`F_OFD_GETLK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordConflict {
    pub pid: i32,
    pub exclusive: bool,
    pub start: u64,
    pub end: u64,
}

static RECORD_LOCKS: SpinLock<Vec<RecordLock>> = SpinLock::new(Vec::new());

/// Owner token for POSIX process-associated record locks.
pub(crate) fn posix_record_owner(pid: u64) -> u64 {
    POSIX_OWNER_FLAG | (pid & !POSIX_OWNER_FLAG)
}

/// Convert a Linux `struct flock` range into `[start, end)` byte offsets.
///
/// `whence` uses the Linux `SEEK_SET`/`SEEK_CUR`/`SEEK_END` values; `offset`
/// is the descriptor cursor and `size` the inode size. A zero `l_len` extends
/// to EOF (`u64::MAX`). Negative lengths lock the preceding range.
pub(crate) fn flock_range(
    whence: i32,
    l_start: i64,
    l_len: i64,
    offset: u64,
    size: u64,
) -> Result<(u64, u64), kernel_abi::Errno> {
    let base = match whence {
        0 => 0i64,
        1 => i64::try_from(offset).map_err(|_| kernel_abi::Errno::EOVERFLOW)?,
        2 => i64::try_from(size).map_err(|_| kernel_abi::Errno::EOVERFLOW)?,
        _ => return Err(kernel_abi::Errno::EINVAL),
    };
    let start = base
        .checked_add(l_start)
        .ok_or(kernel_abi::Errno::EOVERFLOW)?;
    if start < 0 {
        return Err(kernel_abi::Errno::EINVAL);
    }
    let start_u = start as u64;
    if l_len == 0 {
        return Ok((start_u, u64::MAX));
    }
    if l_len > 0 {
        let end = start_u
            .checked_add(l_len as u64)
            .ok_or(kernel_abi::Errno::EOVERFLOW)?;
        Ok((start_u, end))
    } else {
        let new_start = start_u
            .checked_sub(l_len.unsigned_abs())
            .ok_or(kernel_abi::Errno::EINVAL)?;
        Ok((new_start, start_u))
    }
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Remove or split the owner's locks overlapping `[start, end)`.
fn cut_owner_range(
    locks: &mut Vec<RecordLock>,
    key: CacheId,
    owner: u64,
    start: u64,
    end: u64,
) -> bool {
    let mut changed = false;
    let mut index = 0;
    while index < locks.len() {
        let entry = locks[index];
        if entry.key == key
            && entry.owner == owner
            && ranges_overlap(entry.start, entry.end, start, end)
        {
            locks.swap_remove(index);
            changed = true;
            if entry.start < start {
                locks.push(RecordLock {
                    start: entry.start,
                    end: start,
                    ..entry
                });
            }
            if end < entry.end {
                locks.push(RecordLock {
                    start: end,
                    end: entry.end,
                    ..entry
                });
            }
        } else {
            index += 1;
        }
    }
    changed
}

fn merge_owner_locks(locks: &mut Vec<RecordLock>, key: CacheId, owner: u64) {
    let mut index = 0;
    while index < locks.len() {
        let mut other = index + 1;
        while other < locks.len() {
            let left = locks[index];
            let right = locks[other];
            if left.key == key
                && left.owner == owner
                && right.key == key
                && right.owner == owner
                && left.exclusive == right.exclusive
                && left.start <= right.end
                && right.start <= left.end
            {
                locks[index].start = left.start.min(right.start);
                locks[index].end = left.end.max(right.end);
                locks.swap_remove(other);
                continue;
            }
            other += 1;
        }
        index += 1;
    }
}

/// Try to install or convert an owner's record lock on `[start, end)`.
pub(crate) fn record_try_lock(
    key: CacheId,
    owner: u64,
    pid: i32,
    exclusive: bool,
    start: u64,
    end: u64,
) -> KernelResult<()> {
    let mut locks = RECORD_LOCKS.lock();
    let conflict = locks.iter().any(|entry| {
        entry.key == key
            && entry.owner != owner
            && ranges_overlap(entry.start, entry.end, start, end)
            && (exclusive || entry.exclusive)
    });
    if conflict {
        return Err(KernelError::WouldBlock);
    }
    cut_owner_range(&mut locks, key, owner, start, end);
    locks.push(RecordLock {
        key,
        owner,
        pid,
        exclusive,
        start,
        end,
    });
    merge_owner_locks(&mut locks, key, owner);
    Ok(())
}

/// Remove an owner's record locks on `[start, end)`.
pub(crate) fn record_unlock(key: CacheId, owner: u64, start: u64, end: u64) -> bool {
    let changed = {
        let mut locks = RECORD_LOCKS.lock();
        cut_owner_range(&mut locks, key, owner, start, end)
    };
    if changed {
        crate::process::wake_flock_waiters();
    }
    changed
}

/// Release every record lock owned by `owner`.
pub(crate) fn record_release_owner(owner: u64) -> bool {
    let changed = {
        let mut locks = RECORD_LOCKS.lock();
        let before = locks.len();
        locks.retain(|entry| entry.owner != owner);
        locks.len() != before
    };
    if changed {
        crate::process::wake_flock_waiters();
    }
    changed
}

/// Release every POSIX record lock owned by process `pid`.
pub(crate) fn record_release_process(pid: u64) -> bool {
    record_release_owner(posix_record_owner(pid))
}

/// Find the first conflicting record lock for `owner` on `[start, end)`.
pub(crate) fn record_query(
    key: CacheId,
    owner: u64,
    exclusive: bool,
    start: u64,
    end: u64,
) -> Option<RecordConflict> {
    let locks = RECORD_LOCKS.lock();
    locks
        .iter()
        .filter(|entry| {
            entry.key == key
                && entry.owner != owner
                && ranges_overlap(entry.start, entry.end, start, end)
                && (exclusive || entry.exclusive)
        })
        .min_by_key(|entry| entry.start)
        .map(|entry| RecordConflict {
            pid: entry.pid,
            exclusive: entry.exclusive,
            start: entry.start,
            end: entry.end,
        })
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

#[cfg(test)]
mod record_tests {
    use super::*;

    #[test]
    fn record_locks_conflict_and_split_ranges() {
        let key = (7, 99);
        assert_eq!(record_try_lock(key, 1, 100, true, 0, 100), Ok(()));
        assert_eq!(
            record_try_lock(key, 2, 101, false, 50, 150),
            Err(KernelError::WouldBlock)
        );
        assert_eq!(record_try_lock(key, 2, 101, false, 100, 200), Ok(()));
        let conflict = record_query(key, 2, true, 0, 200).unwrap();
        assert_eq!(conflict.pid, 100);
        assert_eq!((conflict.start, conflict.end), (0, 100));
        assert!(record_unlock(key, 1, 0, 50));
        assert_eq!(record_query(key, 2, true, 0, 50), None);
        assert_eq!(record_try_lock(key, 2, 101, true, 0, 50), Ok(()));
        assert!(record_release_owner(1));
        assert!(record_release_owner(2));
        assert_eq!(record_query(key, 3, true, 0, 200), None);
    }

    #[test]
    fn negative_and_open_ended_ranges_follow_linux() {
        assert_eq!(flock_range(0, 10, 5, 0, 100), Ok((10, 15)));
        assert_eq!(flock_range(1, -4, 10, 20, 100), Ok((16, 26)));
        assert_eq!(flock_range(2, -10, 0, 0, 100), Ok((90, u64::MAX)));
        assert_eq!(flock_range(0, 30, -10, 0, 100), Ok((20, 30)));
        assert_eq!(
            flock_range(0, -1, 1, 0, 100),
            Err(kernel_abi::Errno::EINVAL)
        );
    }
}
