//! Read-through page cache for file-backed mappings.
//!
//! Pages are keyed by `(fs_id, ino, page_index)` and stored as immutable
//! 4 KiB heap buffers. In F2 every `mmap` materializes a private copy, so the
//! cache does not share PTEs and may evict any page at any time. Mapping
//! refcounts, dirty pages and writeback belong to the later shared-PTE design;
//! there is also no `Loading` state or wait queue yet because F2 runs on a
//! single CPU and a miss cannot race with another fill.
//!
//! Lock order is `PAGE_CACHE -> inode/FS -> block device`. The global lock is
//! taken only to probe and to insert. Fills call [`crate::fs::Inode::read`]
//! with the lock released, because the filesystem may take its own locks or
//! poll virtio-blk.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fs::InodeRef;

/// Size of one cached page.
pub const PAGE: usize = 4096;

/// Stable filesystem-wide inode identity: `(fs_id, ino)`.
pub type CacheId = (u64, u64);

/// Default number of cached pages (8 MiB at [`PAGE`] bytes per page).
const DEFAULT_CAPACITY: usize = 2048;

/// Cache counters. `pages` and `bytes` describe the current map; the rest are
/// cumulative event counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub pages: usize,
    pub bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub fills: u64,
    pub evictions: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    id: CacheId,
    page: u64,
}

struct Entry {
    page: Arc<[u8]>,
    last_used: u64,
}

/// Bounded LRU cache of file pages.
///
/// Every entry is exactly [`PAGE`] bytes. `capacity` is clamped to at least
/// one so a miss is always insertable; the eviction rule never removes the
/// entry being inserted.
pub struct PageCache {
    entries: BTreeMap<Key, Entry>,
    /// Inodes registered for file-backed mappings, including PROT_NONE VMAs
    /// that have no cached page yet. They let `mprotect` resolve a VMA's
    /// `(fs_id, ino)` back to an inode when it materializes pages.
    inodes: BTreeMap<CacheId, InodeRef>,
    capacity: usize,
    clock: u64,
    stats: CacheStats,
}

impl PageCache {
    /// Create a cache with the default capacity.
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// Create a cache with an explicit capacity (tests and tuning).
    pub const fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            inodes: BTreeMap::new(),
            capacity: if capacity == 0 { 1 } else { capacity },
            clock: 0,
            stats: CacheStats {
                pages: 0,
                bytes: 0,
                hits: 0,
                misses: 0,
                fills: 0,
                evictions: 0,
            },
        }
    }

    /// Return the page at `page_index`, filling it on a miss.
    ///
    /// A page that starts at or beyond EOF is a cached zero page. Short reads
    /// and `Ok(0)` leave the remainder zeroed; errors are propagated without
    /// inserting an entry.
    pub fn read_page(
        &mut self,
        id: CacheId,
        inode: &InodeRef,
        page_index: u64,
    ) -> KernelResult<Arc<[u8]>> {
        let key = Key {
            id,
            page: page_index,
        };
        self.inodes.entry(id).or_insert_with(|| Arc::clone(inode));
        if let Some(page) = self.probe(key) {
            return Ok(page);
        }
        let page = fill_page(inode, page_index)?;
        Ok(self.insert_filled(key, page))
    }

    /// Remember `inode` for later `mprotect` materialization.
    pub fn register_inode(&mut self, id: CacheId, inode: &InodeRef) {
        self.inodes.entry(id).or_insert_with(|| Arc::clone(inode));
    }

    /// Resolve a registered cache id back to its inode.
    pub fn inode(&self, id: CacheId) -> Option<InodeRef> {
        self.inodes.get(&id).cloned()
    }

    /// Drop every cached page of one inode.
    pub fn invalidate(&mut self, id: CacheId) {
        self.entries.retain(|key, _| key.id != id);
    }

    /// Drop every cached page.
    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }

    /// Snapshot the counters. `pages` and `bytes` are derived from the map so
    /// they cannot drift from the live entries.
    pub fn stats(&self) -> CacheStats {
        let pages = self.entries.len();
        CacheStats {
            pages,
            bytes: pages.saturating_mul(PAGE),
            hits: self.stats.hits,
            misses: self.stats.misses,
            fills: self.stats.fills,
            evictions: self.stats.evictions,
        }
    }

    /// Look up a key and stamp it as most recently used. Records a hit or a
    /// miss so callers can fill outside the cache lock.
    fn probe(&mut self, key: Key) -> Option<Arc<[u8]>> {
        let stamp = self.next_clock();
        let Some(entry) = self.entries.get_mut(&key) else {
            self.stats.misses += 1;
            return None;
        };
        entry.last_used = stamp;
        self.stats.hits += 1;
        Some(Arc::clone(&entry.page))
    }

    /// Insert a freshly filled page, evicting the least recently used entries
    /// until there is room. The new entry is stamped after eviction and is
    /// never a candidate.
    fn insert_filled(&mut self, key: Key, page: Arc<[u8]>) -> Arc<[u8]> {
        let stamp = self.next_clock();
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.page = Arc::clone(&page);
            entry.last_used = stamp;
            self.stats.fills += 1;
            return page;
        }
        while self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| *key);
            let Some(oldest) = oldest else {
                break;
            };
            if self.entries.remove(&oldest).is_some() {
                self.stats.evictions += 1;
            }
        }
        self.entries.insert(
            key,
            Entry {
                page: Arc::clone(&page),
                last_used: stamp,
            },
        );
        self.stats.fills += 1;
        page
    }

    fn next_clock(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }
}

impl Default for PageCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Build one page by reading `[offset, offset + want)` from the inode.
///
/// The buffer starts zeroed, so a page beyond EOF, a short read or `Ok(0)`
/// naturally pads the tail with zeros. `page_index * PAGE` is checked so a
/// bogus index cannot wrap into a valid file offset.
fn fill_page(inode: &InodeRef, page_index: u64) -> KernelResult<Arc<[u8]>> {
    let offset = page_index
        .checked_mul(PAGE as u64)
        .ok_or(KernelError::InvalidArgument)?;
    let size = inode.size();
    let mut buffer = [0u8; PAGE];
    if offset < size {
        let want = core::cmp::min(PAGE as u64, size - offset) as usize;
        inode.read(offset, &mut buffer[..want])?;
    }
    Ok(Arc::from(buffer))
}

static PAGE_CACHE: SpinLock<PageCache> = SpinLock::new(PageCache::new());

/// Global read-through entry point.
///
/// The lock is released while [`crate::fs::Inode::read`] runs; a concurrent
/// fill of the same key is impossible in F2, and SMP will need a `Loading`
/// state plus a wait queue here.
pub fn read_page(id: CacheId, inode: &InodeRef, page_index: u64) -> KernelResult<Arc<[u8]>> {
    let key = Key {
        id,
        page: page_index,
    };
    {
        let mut cache = PAGE_CACHE.lock();
        cache.register_inode(id, inode);
        if let Some(page) = cache.probe(key) {
            return Ok(page);
        }
    }
    let page = fill_page(inode, page_index)?;
    Ok(PAGE_CACHE.lock().insert_filled(key, page))
}

/// Register an inode that has no cached page yet (for example a PROT_NONE
/// file mapping that `mprotect` will materialize later).
pub fn register_inode(id: CacheId, inode: &InodeRef) {
    PAGE_CACHE.lock().register_inode(id, inode);
}

/// Resolve a registered cache id back to its inode.
pub fn inode(id: CacheId) -> Option<InodeRef> {
    PAGE_CACHE.lock().inode(id)
}

/// Drop every globally cached page of one inode.
pub fn invalidate(id: CacheId) {
    PAGE_CACHE.lock().invalidate(id);
}

/// Drop all globally cached pages.
pub fn invalidate_all() {
    PAGE_CACHE.lock().invalidate_all();
}

/// Snapshot the global cache counters.
pub fn stats() -> CacheStats {
    PAGE_CACHE.lock().stats()
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use kernel_abi::types::{Ino, Mode};
    use kernel_fs::vfs::{Inode, S_IFREG};

    const ID: CacheId = (1, 42);

    struct MockInode {
        ino: Ino,
        size: u64,
        data: Vec<u8>,
        reads: AtomicUsize,
        fail: AtomicBool,
        limit: usize,
    }

    impl MockInode {
        fn new(ino: u64, size: usize, seed: u8) -> Arc<Self> {
            Self::with_limit(ino, size, seed, usize::MAX)
        }

        fn with_limit(ino: u64, size: usize, seed: u8, limit: usize) -> Arc<Self> {
            let data = (0..size)
                .map(|index| seed.wrapping_add(index as u8))
                .collect();
            Arc::new(Self {
                ino: Ino::new(ino),
                size: size as u64,
                data,
                reads: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                limit,
            })
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }

        fn set_failing(&self, fail: bool) {
            self.fail.store(fail, Ordering::Relaxed);
        }
    }

    impl Inode for MockInode {
        fn ino(&self) -> Ino {
            self.ino
        }

        fn mode(&self) -> Mode {
            Mode::new(S_IFREG | 0o644)
        }

        fn size(&self) -> u64 {
            self.size
        }

        fn read(&self, offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                return Err(KernelError::Io);
            }
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if start >= self.data.len() {
                return Ok(0);
            }
            let available = self.data.len() - start;
            let count = core::cmp::min(core::cmp::min(buffer.len(), available), self.limit);
            buffer[..count].copy_from_slice(&self.data[start..start + count]);
            Ok(count)
        }
    }

    fn as_ref(mock: &Arc<MockInode>) -> InodeRef {
        Arc::clone(mock) as InodeRef
    }

    fn page(cache: &mut PageCache, inode: &Arc<MockInode>, index: u64) -> KernelResult<Arc<[u8]>> {
        cache.read_page(ID, &as_ref(inode), index)
    }

    #[test]
    fn miss_fills_and_hit_reuses_the_same_page() {
        let inode = MockInode::new(42, PAGE * 2, 7);
        let mut cache = PageCache::with_capacity(4);

        let first = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(first.len(), PAGE);
        assert_eq!(&first[..], &inode.data[..PAGE]);
        assert_eq!(inode.reads(), 1);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().fills, 1);

        let second = page(&mut cache, &inode, 0).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(inode.reads(), 1);
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn partial_tail_page_is_zero_padded() {
        let size = PAGE + 904;
        let inode = MockInode::new(42, size, 3);
        let mut cache = PageCache::with_capacity(4);

        let tail = page(&mut cache, &inode, 1).unwrap();
        assert_eq!(&tail[..904], &inode.data[PAGE..]);
        assert!(tail[904..].iter().all(|byte| *byte == 0));
        assert_eq!(inode.reads(), 1);
    }

    #[test]
    fn past_eof_is_a_cached_zero_page() {
        let inode = MockInode::new(42, 100, 9);
        let mut cache = PageCache::with_capacity(4);

        let zeros = page(&mut cache, &inode, 7).unwrap();
        assert!(zeros.iter().all(|byte| *byte == 0));
        assert_eq!(inode.reads(), 0);

        let again = page(&mut cache, &inode, 7).unwrap();
        assert!(Arc::ptr_eq(&zeros, &again));
        assert_eq!(inode.reads(), 0);
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn read_error_is_propagated_and_not_cached() {
        let inode = MockInode::new(42, PAGE, 1);
        inode.set_failing(true);
        let mut cache = PageCache::with_capacity(4);

        assert_eq!(page(&mut cache, &inode, 0).unwrap_err(), KernelError::Io);
        assert_eq!(inode.reads(), 1);
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.bytes), (0, 0));
        assert_eq!((stats.misses, stats.fills), (1, 0));

        inode.set_failing(false);
        let filled = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(&filled[..], &inode.data[..]);
        assert_eq!(inode.reads(), 2);
        assert_eq!(cache.stats().pages, 1);
    }

    #[test]
    fn short_read_leaves_the_tail_zeroed() {
        let inode = MockInode::with_limit(42, PAGE, 5, 100);
        let mut cache = PageCache::with_capacity(4);

        let short = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(&short[..100], &inode.data[..100]);
        assert!(short[100..].iter().all(|byte| *byte == 0));
        assert_eq!(inode.reads(), 1);
    }

    #[test]
    fn zero_read_with_positive_want_is_a_zero_page() {
        let inode = MockInode::with_limit(42, PAGE, 5, 0);
        let mut cache = PageCache::with_capacity(4);

        let zeros = page(&mut cache, &inode, 0).unwrap();
        assert!(zeros.iter().all(|byte| *byte == 0));
        assert_eq!(inode.reads(), 1);
        let _ = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(inode.reads(), 1);
    }

    #[test]
    fn exact_page_has_no_trailing_garbage() {
        let inode = MockInode::new(42, PAGE, 0xAA);
        let mut cache = PageCache::with_capacity(4);

        let full = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(full.len(), PAGE);
        assert_eq!(&full[..], &inode.data[..]);
        assert_ne!(full[PAGE - 1], 0);
    }

    #[test]
    fn invalidate_forces_a_refill_and_keeps_other_ids() {
        let inode = MockInode::new(42, PAGE, 2);
        let other = MockInode::new(43, PAGE, 4);
        let mut cache = PageCache::with_capacity(4);

        let _ = page(&mut cache, &inode, 0).unwrap();
        let other_page = cache.read_page((1, 43), &as_ref(&other), 0).unwrap();
        cache.invalidate(ID);
        assert_eq!(cache.stats().pages, 1);
        assert_eq!(cache.stats().bytes, PAGE);

        let refilled = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(&refilled[..], &inode.data[..]);
        assert_eq!(inode.reads(), 2);
        assert_eq!(other.reads(), 1);

        let other_again = cache.read_page((1, 43), &as_ref(&other), 0).unwrap();
        assert!(Arc::ptr_eq(&other_page, &other_again));
        assert_eq!(other.reads(), 1);
    }

    #[test]
    fn invalidate_all_forces_refills() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let mut cache = PageCache::with_capacity(4);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        cache.invalidate_all();
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.bytes), (0, 0));

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        assert_eq!(a.reads(), 2);
        assert_eq!(b.reads(), 2);
    }

    #[test]
    fn distinct_ids_do_not_collide() {
        let first = MockInode::new(42, PAGE, 1);
        let other_fs = MockInode::new(42, PAGE, 2);
        let other_ino = MockInode::new(43, PAGE, 3);
        let mut cache = PageCache::with_capacity(4);

        let a = cache.read_page((1, 42), &as_ref(&first), 0).unwrap();
        let b = cache.read_page((2, 42), &as_ref(&other_fs), 0).unwrap();
        let c = cache.read_page((1, 43), &as_ref(&other_ino), 0).unwrap();
        assert_eq!(&a[..], &first.data[..]);
        assert_eq!(&b[..], &other_fs.data[..]);
        assert_eq!(&c[..], &other_ino.data[..]);
        assert_eq!(cache.stats().pages, 3);
        assert_eq!(first.reads() + other_fs.reads() + other_ino.reads(), 3);

        let a2 = cache.read_page((1, 42), &as_ref(&first), 0).unwrap();
        let b2 = cache.read_page((2, 42), &as_ref(&other_fs), 0).unwrap();
        let c2 = cache.read_page((1, 43), &as_ref(&other_ino), 0).unwrap();
        assert!(Arc::ptr_eq(&a, &a2) && Arc::ptr_eq(&b, &b2) && Arc::ptr_eq(&c, &c2));
        assert_eq!(first.reads() + other_fs.reads() + other_ino.reads(), 3);
    }

    #[test]
    fn lru_evicts_the_oldest_entry_with_capacity_two() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let c = MockInode::new(3, PAGE, 3);
        let mut cache = PageCache::with_capacity(2);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();

        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(cache.stats().pages, 2);
        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
        assert_eq!(a.reads(), 1);
        assert_eq!(c.reads(), 1);

        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        assert_eq!(b.reads(), 2);
        assert_eq!(cache.stats().evictions, 2);
    }

    #[test]
    fn lru_evicts_the_oldest_entry_with_capacity_three() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let c = MockInode::new(3, PAGE, 3);
        let d = MockInode::new(4, PAGE, 4);
        let mut cache = PageCache::with_capacity(3);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();

        assert_eq!(cache.stats().evictions, 1);
        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
        let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();
        assert_eq!(a.reads(), 1);
        assert_eq!(c.reads(), 1);
        assert_eq!(d.reads(), 1);

        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        assert_eq!(b.reads(), 2);
    }

    #[test]
    fn capacity_one_replaces_the_previous_page() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let mut cache = PageCache::with_capacity(1);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        assert_eq!(cache.stats().pages, 1);
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        let stats = cache.stats();
        assert_eq!(stats.pages, 1);
        assert_eq!(stats.evictions, 1);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        assert_eq!(a.reads(), 2);
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.fills, stats.evictions), (1, 3, 2));
    }

    #[test]
    fn stats_describe_state_and_events() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let mut cache = PageCache::with_capacity(1);

        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        let stats = cache.stats();
        assert_eq!(stats.pages, 1);
        assert_eq!(stats.bytes, PAGE);
        assert_eq!((stats.hits, stats.misses), (1, 2));
        assert_eq!((stats.fills, stats.evictions), (2, 1));

        cache.invalidate_all();
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.bytes), (0, 0));
        assert_eq!((stats.hits, stats.misses), (1, 2));
        assert_eq!((stats.fills, stats.evictions), (2, 1));
    }

    #[test]
    fn overflowing_page_index_is_rejected() {
        let inode = MockInode::new(42, PAGE, 1);
        let mut cache = PageCache::with_capacity(4);

        assert_eq!(
            page(&mut cache, &inode, u64::MAX).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(inode.reads(), 0);
        assert_eq!(cache.stats().pages, 0);
    }
}
