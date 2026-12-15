//! Read-through page cache for file-backed mappings.
//!
//! Pages are keyed by `(fs_id, ino, page_index)` and stored in page-aligned
//! 4 KiB buffers. Read-only mappings share the buffer physical page through a
//! user PTE marked [`kernel_core::mem::PageFlags::SHARED`] and pin the cache
//! entry for as long as that PTE exists. Pinned entries are never evicted or
//! invalidated; writable private mappings keep using private copies and do
//! not pin.
//!
//! Inodes that opt into [`crate::fs::Inode::shared_writable`] (currently
//! `tmpfs`) also keep their `MAP_SHARED` writable mappings on the pinned page
//! buffers. Teardown writes those buffers back to the inode before dropping
//! the pins, so the page cache itself has no per-page dirty state; a VMA flag
//! tracks whether the mapping was ever writable. There is no `Loading` state
//! or wait queue yet because the kernel runs on a single CPU and a miss cannot
//! race with another fill.
//!
//! Lock order is `PAGE_CACHE -> inode/FS -> block device`. The global lock is
//! taken only to probe, pin, insert and look up resident pages. Fills and
//! writeback call [`crate::fs::Inode::read`]/`write` with the lock released,
//! because the filesystem may take its own locks or poll virtio-blk.

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::ops::Deref;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fs::InodeRef;

/// Size of one cached page.
pub const PAGE: usize = 4096;

/// Stable filesystem-wide inode identity: `(fs_id, ino)`.
pub type CacheId = (u64, u64);

#[repr(C, align(4096))]
struct PageData([u8; PAGE]);

/// One page-aligned, page-exclusive page-cache buffer.
///
/// The payload is a separate allocation so its address is 4 KiB aligned even
/// though the surrounding `Arc` header is not. The kernel identity map turns
/// that address into the physical page mapped into user page tables; the
/// cache keeps the buffer alive while a pin exists.
pub struct PageBuf {
    data: alloc::boxed::Box<PageData>,
}

impl PageBuf {
    fn new_zeroed() -> Option<Self> {
        let layout = Layout::new::<PageData>();
        // SAFETY: `PageData` has a non-zero size and a power-of-two alignment,
        // so the layout is valid. `alloc_zeroed` returns either null or a
        // valid pointer owned by the global allocator.
        let pointer = unsafe { alloc_zeroed(layout) }.cast::<PageData>();
        if pointer.is_null() {
            return None;
        }
        // SAFETY: `pointer` came from the global allocator with exactly this
        // layout and is now owned exclusively by the box.
        Some(Self {
            data: unsafe { alloc::boxed::Box::from_raw(pointer) },
        })
    }

    /// Immutable page bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.data.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data.0
    }

    /// Physical address of the page under the identity map.
    pub fn physical_address(&self) -> u64 {
        self.data.0.as_ptr() as u64
    }
}

impl Deref for PageBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl core::fmt::Debug for PageBuf {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PageBuf")
            .field("physical_address", &self.physical_address())
            .finish_non_exhaustive()
    }
}

/// Default number of cached pages (8 MiB at [`PAGE`] bytes per page).
const DEFAULT_CAPACITY: usize = 2048;

/// Cache counters. `pages` and `bytes` describe the current map; the rest are
/// cumulative event counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub pages: usize,
    pub bytes: usize,
    /// Entries with at least one live user PTE.
    pub pinned_pages: usize,
    /// Total live user PTEs across all entries.
    pub refs: usize,
    pub hits: u64,
    pub misses: u64,
    pub fills: u64,
    pub evictions: u64,
    pub pin_events: u64,
    pub unpin_events: u64,
    /// Invalidations or evictions that skipped a pinned entry.
    pub pinned_skips: u64,
    /// Unpins observed with a zero pin count.
    pub pin_underflows: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    id: CacheId,
    page: u64,
}

struct Entry {
    page: Arc<PageBuf>,
    /// Number of live user PTEs that map [`Entry::page`].
    pins: u32,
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
                pinned_pages: 0,
                refs: 0,
                hits: 0,
                misses: 0,
                fills: 0,
                evictions: 0,
                pin_events: 0,
                unpin_events: 0,
                pinned_skips: 0,
                pin_underflows: 0,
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
    ) -> KernelResult<Arc<PageBuf>> {
        let key = Key {
            id,
            page: page_index,
        };
        self.inodes.entry(id).or_insert_with(|| Arc::clone(inode));
        if let Some(page) = self.probe(key) {
            return Ok(page);
        }
        let page = fill_page(inode, page_index)?;
        Ok(self.insert_filled(key, page, 0))
    }

    /// Return the page at `page_index` and pin it for one shared user PTE.
    ///
    /// A miss fills the page and inserts it already pinned. The returned
    /// buffer stays resident and addressable until the matching [`Self::unpin`]
    /// call.
    pub fn pin_page(
        &mut self,
        id: CacheId,
        inode: &InodeRef,
        page_index: u64,
    ) -> KernelResult<Arc<PageBuf>> {
        let key = Key {
            id,
            page: page_index,
        };
        self.inodes.entry(id).or_insert_with(|| Arc::clone(inode));
        if let Some(page) = self.probe_shared(key) {
            return Ok(page);
        }
        let page = fill_page(inode, page_index)?;
        Ok(self.insert_filled(key, page, 1))
    }

    /// Return a resident page without filling it or changing its pin count.
    ///
    /// Shared writable writeback uses this to read the pinned page and then
    /// call `Inode::write` with the cache lock released.
    pub fn resident_page(&self, id: CacheId, page_index: u64) -> Option<Arc<PageBuf>> {
        self.entries
            .get(&Key {
                id,
                page: page_index,
            })
            .map(|entry| Arc::clone(&entry.page))
    }

    /// Pin an already cached page without filling it (used by `fork`).
    ///
    /// Returns [`KernelError::NotFound`] when the key is absent: a pinned VMA
    /// always has its page resident, so a miss signals a broken invariant
    /// rather than a reason to read the filesystem.
    pub fn pin_existing(&mut self, id: CacheId, page_index: u64) -> KernelResult<Arc<PageBuf>> {
        let key = Key {
            id,
            page: page_index,
        };
        let stamp = self.next_clock();
        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(KernelError::NotFound);
        };
        entry.last_used = stamp;
        entry.pins = entry.pins.checked_add(1).ok_or(KernelError::NoMemory)?;
        self.stats.pin_events += 1;
        Ok(Arc::clone(&entry.page))
    }

    /// Drop one pin. Returns `false` for a missing or unpinned entry and counts
    /// the event as an underflow.
    pub fn unpin(&mut self, id: CacheId, page_index: u64) -> bool {
        let key = Key {
            id,
            page: page_index,
        };
        let underflow = match self.entries.get_mut(&key) {
            Some(entry) if entry.pins > 0 => {
                entry.pins -= 1;
                self.stats.unpin_events += 1;
                false
            }
            _ => true,
        };
        if underflow {
            self.stats.pin_underflows += 1;
        }
        !underflow
    }

    /// Drop `count` consecutive pins starting at `first_page`.
    pub fn unpin_range(&mut self, id: CacheId, first_page: u64, count: u64) {
        for offset in 0..count {
            let Some(page_index) = first_page.checked_add(offset) else {
                break;
            };
            self.unpin(id, page_index);
        }
    }

    /// Remember `inode` for later `mprotect` materialization.
    pub fn register_inode(&mut self, id: CacheId, inode: &InodeRef) {
        self.inodes.entry(id).or_insert_with(|| Arc::clone(inode));
    }

    /// Resolve a registered cache id back to its inode.
    pub fn inode(&self, id: CacheId) -> Option<InodeRef> {
        self.inodes.get(&id).cloned()
    }

    /// Drop every unpinned cached page of one inode.
    ///
    /// Pinned pages stay resident because live user PTEs still reference them;
    /// the mutation hook that calls this only runs for filesystems that do not
    /// advertise sharable inodes.
    pub fn invalidate(&mut self, id: CacheId) {
        let mut skipped = 0usize;
        self.entries.retain(|key, entry| {
            if key.id != id {
                return true;
            }
            if entry.pins > 0 {
                skipped += 1;
                return true;
            }
            false
        });
        self.stats.pinned_skips += skipped as u64;
    }

    /// Drop every unpinned cached page.
    pub fn invalidate_all(&mut self) {
        let mut skipped = 0usize;
        self.entries.retain(|_, entry| {
            if entry.pins > 0 {
                skipped += 1;
                return true;
            }
            false
        });
        self.stats.pinned_skips += skipped as u64;
    }

    /// Snapshot the counters. `pages`, `bytes`, `pinned_pages` and `refs` are
    /// derived from the map so they cannot drift from the live entries.
    pub fn stats(&self) -> CacheStats {
        let pages = self.entries.len();
        let mut pinned_pages = 0usize;
        let mut refs = 0usize;
        for entry in self.entries.values() {
            if entry.pins > 0 {
                pinned_pages += 1;
                refs = refs.saturating_add(entry.pins as usize);
            }
        }
        CacheStats {
            pages,
            bytes: pages.saturating_mul(PAGE),
            pinned_pages,
            refs,
            hits: self.stats.hits,
            misses: self.stats.misses,
            fills: self.stats.fills,
            evictions: self.stats.evictions,
            pin_events: self.stats.pin_events,
            unpin_events: self.stats.unpin_events,
            pinned_skips: self.stats.pinned_skips,
            pin_underflows: self.stats.pin_underflows,
        }
    }

    /// Look up a key and stamp it as most recently used. Records a hit or a
    /// miss so callers can fill outside the cache lock.
    fn probe(&mut self, key: Key) -> Option<Arc<PageBuf>> {
        let stamp = self.next_clock();
        let Some(entry) = self.entries.get_mut(&key) else {
            self.stats.misses += 1;
            return None;
        };
        entry.last_used = stamp;
        self.stats.hits += 1;
        Some(Arc::clone(&entry.page))
    }

    /// Look up a key, stamp it and add one pin. Records a hit or miss like
    /// [`Self::probe`].
    fn probe_shared(&mut self, key: Key) -> Option<Arc<PageBuf>> {
        let stamp = self.next_clock();
        let Some(entry) = self.entries.get_mut(&key) else {
            self.stats.misses += 1;
            return None;
        };
        entry.last_used = stamp;
        entry.pins = entry.pins.saturating_add(1);
        self.stats.hits += 1;
        self.stats.pin_events += 1;
        Some(Arc::clone(&entry.page))
    }

    /// Insert a freshly filled page, evicting least recently used unpinned
    /// entries until the evictable part fits the capacity.
    ///
    /// Pinned entries are exempt from eviction; the map may therefore grow
    /// above `capacity` while many pages are mapped. A live key is never
    /// replaced under a pinned entry.
    fn insert_filled(&mut self, key: Key, page: Arc<PageBuf>, pins: u32) -> Arc<PageBuf> {
        let stamp = self.next_clock();
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.pins > 0 {
                self.stats.pinned_skips += 1;
                return Arc::clone(&entry.page);
            }
            entry.page = Arc::clone(&page);
            entry.pins = pins;
            entry.last_used = stamp;
            self.stats.fills += 1;
            if pins > 0 {
                self.stats.pin_events += 1;
            }
            return page;
        }
        while self.evictable_count() >= self.capacity {
            if !self.evict_one_unpinned() {
                break;
            }
        }
        self.entries.insert(
            key,
            Entry {
                page: Arc::clone(&page),
                pins,
                last_used: stamp,
            },
        );
        self.stats.fills += 1;
        if pins > 0 {
            self.stats.pin_events += 1;
        }
        page
    }

    fn evictable_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.pins == 0)
            .count()
    }

    fn evict_one_unpinned(&mut self) -> bool {
        let oldest = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.pins == 0)
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| *key);
        let Some(oldest) = oldest else {
            self.stats.pinned_skips += 1;
            return false;
        };
        if self.entries.remove(&oldest).is_some() {
            self.stats.evictions += 1;
            true
        } else {
            false
        }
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
fn fill_page(inode: &InodeRef, page_index: u64) -> KernelResult<Arc<PageBuf>> {
    let offset = page_index
        .checked_mul(PAGE as u64)
        .ok_or(KernelError::InvalidArgument)?;
    let size = inode.size();
    let mut buffer = PageBuf::new_zeroed().ok_or(KernelError::NoMemory)?;
    if offset < size {
        let want = core::cmp::min(PAGE as u64, size - offset) as usize;
        inode.read(offset, &mut buffer.as_mut_slice()[..want])?;
    }
    Ok(Arc::new(buffer))
}

static PAGE_CACHE: SpinLock<PageCache> = SpinLock::new(PageCache::new());

/// Global read-through entry point.
///
/// The lock is released while [`crate::fs::Inode::read`] runs; a concurrent
/// fill of the same key is impossible in F2, and SMP will need a `Loading`
/// state plus a wait queue here.
///
/// Read-through callers (`read(2)`/`pread(2)` on regular files) already own an
/// [`InodeRef`] and do not need the `CacheId -> InodeRef` registry used by
/// mappings, so this entry point does not retain the inode in that map.
/// File-backed `mmap` paths call [`register_inode`] explicitly when they
/// create a VMA and then use this same cache.
pub fn read_page(id: CacheId, inode: &InodeRef, page_index: u64) -> KernelResult<Arc<PageBuf>> {
    let key = Key {
        id,
        page: page_index,
    };
    {
        let mut cache = PAGE_CACHE.lock();
        if let Some(page) = cache.probe(key) {
            return Ok(page);
        }
    }
    let page = fill_page(inode, page_index)?;
    Ok(PAGE_CACHE.lock().insert_filled(key, page, 0))
}

/// Global shared-page entry point: fill if needed and pin one user PTE.
pub fn pin_page(id: CacheId, inode: &InodeRef, page_index: u64) -> KernelResult<Arc<PageBuf>> {
    let key = Key {
        id,
        page: page_index,
    };
    {
        let mut cache = PAGE_CACHE.lock();
        cache.register_inode(id, inode);
        if let Some(page) = cache.probe_shared(key) {
            return Ok(page);
        }
    }
    let page = fill_page(inode, page_index)?;
    Ok(PAGE_CACHE.lock().insert_filled(key, page, 1))
}

/// Return a resident page without filling it or touching its pin count.
pub fn resident_page(id: CacheId, page_index: u64) -> Option<Arc<PageBuf>> {
    PAGE_CACHE.lock().resident_page(id, page_index)
}

/// Pin a page that must already be resident (used when duplicating pinned
/// VMAs in `fork`).
pub fn pin_existing(id: CacheId, page_index: u64) -> KernelResult<Arc<PageBuf>> {
    PAGE_CACHE.lock().pin_existing(id, page_index)
}

/// Drop one global pin.
pub fn unpin(id: CacheId, page_index: u64) -> bool {
    PAGE_CACHE.lock().unpin(id, page_index)
}

/// Drop `count` consecutive global pins starting at `first_page`.
pub fn unpin_range(id: CacheId, first_page: u64, count: u64) {
    PAGE_CACHE.lock().unpin_range(id, first_page, count);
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

    fn page(
        cache: &mut PageCache,
        inode: &Arc<MockInode>,
        index: u64,
    ) -> KernelResult<Arc<PageBuf>> {
        cache.read_page(ID, &as_ref(inode), index)
    }

    fn pin(
        cache: &mut PageCache,
        inode: &Arc<MockInode>,
        index: u64,
    ) -> KernelResult<Arc<PageBuf>> {
        pin_id(cache, ID, inode, index)
    }

    fn pin_id(
        cache: &mut PageCache,
        id: CacheId,
        inode: &Arc<MockInode>,
        index: u64,
    ) -> KernelResult<Arc<PageBuf>> {
        cache.pin_page(id, &as_ref(inode), index)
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

    #[test]
    fn page_buffers_are_page_aligned_and_exactly_one_page() {
        let inode = MockInode::new(42, PAGE, 1);
        let mut cache = PageCache::with_capacity(1);

        let cached = page(&mut cache, &inode, 0).unwrap();
        assert_eq!(cached.len(), PAGE);
        assert_eq!(cached.as_slice().as_ptr() as usize % PAGE, 0);
        assert_eq!(cached.physical_address() as usize % PAGE, 0);
    }

    #[test]
    fn pinned_entries_are_never_evicted() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let c = MockInode::new(3, PAGE, 3);
        let mut cache = PageCache::with_capacity(1);

        let pinned = pin(&mut cache, &a, 0).unwrap();
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
        let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();

        let again = page(&mut cache, &a, 0).unwrap();
        assert!(Arc::ptr_eq(&pinned, &again));
        assert_eq!(a.reads(), 1);
        assert_eq!(cache.stats().pinned_pages, 1);
        assert_eq!(cache.stats().refs, 1);
    }

    #[test]
    fn pinned_entries_may_exceed_capacity() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let mut cache = PageCache::with_capacity(1);

        let _ = pin(&mut cache, &a, 0).unwrap();
        let _ = pin_id(&mut cache, (1, 2), &b, 0).unwrap();

        let stats = cache.stats();
        assert_eq!((stats.pages, stats.pinned_pages, stats.refs), (2, 2, 2));
        assert_eq!(stats.evictions, 0);
        assert_eq!(stats.pin_events, 2);
    }

    #[test]
    fn unpin_allows_eviction() {
        let a = MockInode::new(1, PAGE, 1);
        let b = MockInode::new(2, PAGE, 2);
        let mut cache = PageCache::with_capacity(1);

        let _ = pin(&mut cache, &a, 0).unwrap();
        assert!(cache.unpin(ID, 0));
        let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();

        let _ = page(&mut cache, &a, 0).unwrap();
        assert_eq!(a.reads(), 2);
        assert_eq!(cache.stats().unpin_events, 1);
    }

    #[test]
    fn invalidate_skips_pinned_entries() {
        let a = MockInode::new(1, PAGE, 1);
        let mut cache = PageCache::with_capacity(2);

        let pinned = pin(&mut cache, &a, 0).unwrap();
        cache.invalidate(ID);
        assert_eq!(cache.stats().pages, 1);
        assert_eq!(cache.stats().pinned_skips, 1);

        let hit = page(&mut cache, &a, 0).unwrap();
        assert!(Arc::ptr_eq(&pinned, &hit));
        assert_eq!(a.reads(), 1);

        assert!(cache.unpin(ID, 0));
        cache.invalidate(ID);
        assert_eq!(cache.stats().pages, 0);
        let _ = page(&mut cache, &a, 0).unwrap();
        assert_eq!(a.reads(), 2);
    }

    #[test]
    fn double_unpin_counts_underflow_without_changing_the_page() {
        let a = MockInode::new(1, PAGE, 1);
        let mut cache = PageCache::with_capacity(1);

        let _ = pin(&mut cache, &a, 0).unwrap();
        assert!(cache.unpin(ID, 0));
        assert!(!cache.unpin(ID, 0));
        assert!(!cache.unpin(ID, 9));
        let stats = cache.stats();
        assert_eq!(stats.pin_underflows, 2);
        assert_eq!(stats.pinned_pages, 0);
        assert_eq!(stats.refs, 0);
    }

    #[test]
    fn resident_page_lookup_does_not_fill_or_change_pins() {
        let a = MockInode::new(1, PAGE, 1);
        let mut cache = PageCache::with_capacity(2);

        assert!(cache.resident_page(ID, 0).is_none());
        let pinned = pin(&mut cache, &a, 0).unwrap();
        let found = cache.resident_page(ID, 0).unwrap();
        assert!(Arc::ptr_eq(&pinned, &found));
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.fills, stats.misses), (1, 1, 1));
        assert_eq!((stats.pinned_pages, stats.refs), (1, 1));
        assert!(cache.resident_page(ID, 1).is_none());
    }

    #[test]
    fn pin_existing_requires_a_resident_page() {
        let a = MockInode::new(1, PAGE, 1);
        let mut cache = PageCache::with_capacity(1);

        assert_eq!(
            cache.pin_existing(ID, 0).unwrap_err(),
            KernelError::NotFound
        );
        let _ = page(&mut cache, &a, 0).unwrap();
        let _ = cache.pin_existing(ID, 0).unwrap();
        assert_eq!(cache.stats().refs, 1);
        assert_eq!(a.reads(), 1);
    }

    #[test]
    fn fork_style_pins_are_counted_per_pte() {
        let a = MockInode::new(1, PAGE, 1);
        let mut cache = PageCache::with_capacity(1);

        let parent = pin(&mut cache, &a, 0).unwrap();
        let child = cache.pin_existing(ID, 0).unwrap();
        assert!(Arc::ptr_eq(&parent, &child));
        assert_eq!(cache.stats().refs, 2);

        assert!(cache.unpin(ID, 0));
        assert_eq!(cache.stats().pinned_pages, 1);
        assert!(cache.unpin(ID, 0));
        assert_eq!(cache.stats().pinned_pages, 0);
        assert_eq!(a.reads(), 1);
    }

    #[test]
    fn pin_and_unpin_range_cover_multiple_pages() {
        let a = MockInode::new(1, PAGE * 3, 1);
        let mut cache = PageCache::with_capacity(4);

        for index in 0..3 {
            let _ = pin(&mut cache, &a, index).unwrap();
        }
        assert_eq!(cache.stats().refs, 3);
        cache.unpin_range(ID, 0, 3);
        assert_eq!(cache.stats().refs, 0);
        assert_eq!(cache.stats().pin_underflows, 0);
    }

    #[test]
    fn fill_error_does_not_insert_or_pin() {
        let a = MockInode::new(1, PAGE, 1);
        a.set_failing(true);
        let mut cache = PageCache::with_capacity(2);

        assert_eq!(pin(&mut cache, &a, 0).unwrap_err(), KernelError::Io);
        let stats = cache.stats();
        assert_eq!((stats.pages, stats.pinned_pages, stats.refs), (0, 0, 0));
        assert_eq!(stats.pin_events, 0);
    }

    #[test]
    fn fd_read_uses_pages_and_write_invalidates_them() {
        use crate::fd::{fd_close, fd_init, fd_lseek, fd_open, fd_read, fd_write};
        use kernel_abi::flags::OpenFlags;
        use kernel_abi::types::seek;

        let _guard = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        fd_init(0).unwrap();
        let path = "/tmp/fd-read-page-cache";
        let fd = fd_open(
            0,
            path,
            OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
            Mode::new(0o600),
        )
        .unwrap();
        let mut payload = Vec::new();
        for index in 0..5000u32 {
            payload.push((index % 251) as u8);
        }
        assert_eq!(fd_write(0, fd, &payload).unwrap(), payload.len());

        // Read the first bytes twice; the second read is served from page 0.
        assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
        let mut first = [0u8; 100];
        assert_eq!(fd_read(0, fd, &mut first).unwrap(), first.len());
        assert_eq!(&first[..], &payload[..100]);
        assert_eq!(fd_lseek(0, fd, 0, seek::CUR).unwrap(), 100);
        let hits_before = crate::page_cache::stats().hits;
        assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
        let mut second = [0u8; 100];
        assert_eq!(fd_read(0, fd, &mut second).unwrap(), second.len());
        assert_eq!(&second[..], &payload[..100]);
        assert!(crate::page_cache::stats().hits > hits_before);

        // A read crossing the 4 KiB boundary fills page 1 and stops at EOF.
        assert_eq!(fd_lseek(0, fd, 4080, seek::SET).unwrap(), 4080);
        let mut tail = [0u8; 1024];
        assert_eq!(fd_read(0, fd, &mut tail).unwrap(), 5000 - 4080);
        assert_eq!(&tail[..5000 - 4080], &payload[4080..]);
        assert_eq!(fd_lseek(0, fd, 0, seek::CUR).unwrap(), 5000);
        let mut eof = [0u8; 16];
        assert_eq!(fd_read(0, fd, &mut eof).unwrap(), 0);

        // Writing through the descriptor invalidates the cached pages.
        assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
        assert_eq!(fd_write(0, fd, b"Z").unwrap(), 1);
        assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
        let mut changed = [0u8; 8];
        assert_eq!(fd_read(0, fd, &mut changed).unwrap(), changed.len());
        assert_eq!(changed[0], b'Z');
        assert_eq!(&changed[1..], &payload[1..8]);

        fd_close(0, fd).unwrap();
    }
}
