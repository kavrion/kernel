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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

use crate::fs::InodeRef;

/// Size of one cached page.
pub const PAGE: usize = 4096;

/// Stable filesystem-wide inode identity: `(fs_id, ino)`.
pub type CacheId = (u64, u64);

mod slab;

pub use slab::PageBuf;
use slab::SlabPool;

/// Default number of cached pages (160 MiB at [`PAGE`] bytes per page).
///
/// The kernel bootstrap heap is a 512 MiB arena shared with VFS, process and
/// driver allocations, so the global cache budget is capped here and may be
/// lowered at boot according to usable RAM via
/// [`crate::page_cache::set_capacity`]. Cached pages live in page-aligned
/// slabs, so each 4 KiB page costs roughly 4.1 KiB of heap instead of the
/// ~8 KiB paid by one aligned allocation per page; 160 MiB keeps the whole
/// 154 MiB libLLVM mapping warm across repeated demand-paging passes and
/// leaves ample headroom for process state.
pub const DEFAULT_CAPACITY: usize = 40_960;
/// Upper bound for the dynamic global cache budget (160 MiB).
pub const MAX_CAPACITY: usize = 40_960;
/// Lower bound for the dynamic global cache budget (4 MiB).
pub const MIN_CAPACITY: usize = 1024;
/// Number of pages read in one read-ahead window (256 * 4 KiB = 1 MiB).
///
/// Matches the largest single virtio-blk bulk request so a miss turns into
/// one million-byte DMA transfer instead of two 512 KiB requests.
pub const READAHEAD_PAGES: usize = 256;

/// Compute a page-cache budget in pages from usable RAM.
///
/// Reserves 1/16 of RAM for the page cache, clamped to the heap-safe bounds
/// above. With 4 GiB of RAM the cap (32 MiB) applies; smaller VMs shrink it.
pub fn capacity_for_memory(total_bytes: u64) -> usize {
    let budget_pages = total_bytes / 16 / PAGE as u64;
    usize::try_from(budget_pages)
        .unwrap_or(MAX_CAPACITY)
        .clamp(MIN_CAPACITY, MAX_CAPACITY)
}

/// Cache counters. `pages` and `bytes` describe the current map; the rest are
/// cumulative event counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub capacity: usize,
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
    /// Read-ahead windows filled (including the single-page ones).
    pub readahead_windows: u64,
    /// Pages loaded by read-ahead windows.
    pub readahead_pages: u64,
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
/// entry being inserted. Only unpinned entries are eligible for eviction and
/// `capacity` bounds them; pinned entries are tracked separately and may make
/// the total map grow beyond `capacity`.
///
/// Besides the key index, `evictable` orders unpinned entries by
/// `(last_used, key)`. Touching, pinning and unpinning move a key in that set
/// in `O(log n)` and eviction removes its first element, so neither insertion
/// nor a hit scans the map.
pub struct PageCache {
    entries: BTreeMap<Key, Entry>,
    /// Unpinned entries ordered from least to most recently used.
    evictable: BTreeSet<(u64, Key)>,
    /// Inodes registered for file-backed mappings, including PROT_NONE VMAs
    /// that have no cached page yet. They let `mprotect` resolve a VMA's
    /// `(fs_id, ino)` back to an inode when it materializes pages.
    inodes: BTreeMap<CacheId, InodeRef>,
    capacity: usize,
    clock: u64,
    /// Reusable read-ahead staging buffer, filled by `fill_window`.
    scratch: Vec<u8>,
    /// Pool of page-aligned slab buffers backing this cache's entries,
    /// created lazily so `new`/`with_capacity` stay usable in const statics.
    pool: Option<Arc<SlabPool>>,
    stats: CacheStats,
}

impl PageCache {
    /// Create a cache with the default capacity.
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// Create a cache with an explicit capacity (tests and tuning).
    pub const fn with_capacity(capacity: usize) -> Self {
        let capacity = if capacity == 0 { 1 } else { capacity };
        Self {
            entries: BTreeMap::new(),
            evictable: BTreeSet::new(),
            inodes: BTreeMap::new(),
            capacity,
            clock: 0,
            scratch: Vec::new(),
            pool: None,
            stats: CacheStats {
                capacity,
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
                readahead_windows: 0,
                readahead_pages: 0,
            },
        }
    }

    /// Change the evictable page budget, immediately trimming unpinned
    /// entries when shrinking. Pinned entries remain until their PTEs go away.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.evictable.len() > self.capacity {
            if !self.evict_one_unpinned() {
                break;
            }
        }
    }

    /// Evict up to `max_pages` unpinned entries, returning how many were
    /// removed. Pinned entries stay resident. Used to return heap memory to
    /// the allocator when a large transient allocation needs it.
    pub fn evict_pages(&mut self, max_pages: usize) -> usize {
        let mut evicted = 0usize;
        while evicted < max_pages {
            if !self.evict_one_unpinned() {
                break;
            }
            evicted += 1;
        }
        evicted
    }

    /// Current evictable page budget.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Record one read-ahead fill for observability.
    pub fn note_readahead(&mut self, pages: usize) {
        if pages > 0 {
            self.stats.readahead_windows = self.stats.readahead_windows.saturating_add(1);
            self.stats.readahead_pages = self
                .stats
                .readahead_pages
                .saturating_add(u64::try_from(pages).unwrap_or(u64::MAX));
        }
    }

    /// Evict unpinned entries so `pages` new pages fit within the budget
    /// before their buffers are allocated (avoids a transient heap peak).
    pub(super) fn make_room(&mut self, pages: usize) {
        let target = self.capacity.saturating_sub(pages);
        while self.evictable.len() > target {
            if !self.evict_one_unpinned() {
                break;
            }
        }
    }

    /// Allocate one page buffer from the slab pool, using a free slot from an
    /// existing slab before asking for a new 512 KiB slab.
    fn allocate_page(&mut self) -> Option<PageBuf> {
        let pool = self.pool.get_or_insert_with(SlabPool::new);
        pool.take()
    }

    /// Take one page buffer from the slab pool.
    pub(super) fn take_page(&mut self) -> Option<PageBuf> {
        self.allocate_page()
    }

    /// Take exactly `count` page buffers, reusing free slab slots first.
    pub(super) fn take_buffers(&mut self, count: usize) -> KernelResult<Vec<PageBuf>> {
        let mut buffers = Vec::new();
        buffers
            .try_reserve_exact(count)
            .map_err(|_| KernelError::NoMemory)?;
        while buffers.len() < count {
            let Some(page) = self.allocate_page() else {
                drop(buffers);
                return Err(KernelError::NoMemory);
            };
            buffers.push(page);
        }
        Ok(buffers)
    }

    /// Take the reusable read-ahead staging buffer.
    pub(super) fn take_scratch(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.scratch)
    }

    /// Return the read-ahead staging buffer for reuse.
    pub(super) fn return_scratch(&mut self, scratch: Vec<u8>) {
        if scratch.capacity() <= 1024 * 1024 {
            self.scratch = scratch;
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
        let buffer = self.take_page().ok_or(KernelError::NoMemory)?;
        let page = fill_page(inode, page_index, buffer)?;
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
        let buffer = self.take_page().ok_or(KernelError::NoMemory)?;
        let page = fill_page(inode, page_index, buffer)?;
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
        let (previous, was_unpinned, page) = {
            let Some(entry) = self.entries.get_mut(&key) else {
                return Err(KernelError::NotFound);
            };
            let new_pins = entry.pins.checked_add(1).ok_or(KernelError::NoMemory)?;
            let previous = entry.last_used;
            let was_unpinned = entry.pins == 0;
            entry.last_used = stamp;
            entry.pins = new_pins;
            (previous, was_unpinned, Arc::clone(&entry.page))
        };
        if was_unpinned {
            self.evictable.remove(&(previous, key));
        }
        self.stats.pin_events += 1;
        Ok(page)
    }

    /// Drop one pin. Returns `false` for a missing or unpinned entry and counts
    /// the event as an underflow.
    pub fn unpin(&mut self, id: CacheId, page_index: u64) -> bool {
        let key = Key {
            id,
            page: page_index,
        };
        let mut became_unpinned = None;
        let found = match self.entries.get_mut(&key) {
            Some(entry) if entry.pins > 0 => {
                entry.pins -= 1;
                if entry.pins == 0 {
                    became_unpinned = Some(entry.last_used);
                }
                true
            }
            _ => false,
        };
        if let Some(stamp) = became_unpinned {
            self.evictable.insert((stamp, key));
        }
        if found {
            self.stats.unpin_events += 1;
            true
        } else {
            self.stats.pin_underflows += 1;
            false
        }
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

    /// Drop the inode-registry reference once no VMA maps `id` anymore.
    ///
    /// Page-cache data pages are independent of the registry and remain
    /// available to read-through users until normal eviction.
    pub fn unregister_inode(&mut self, id: CacheId) {
        self.inodes.remove(&id);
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
        let mut page_cursor = 0u64;
        loop {
            let start = Key {
                id,
                page: page_cursor,
            };
            let Some((&key, entry)) = self.entries.range(start..).next() else {
                break;
            };
            if key.id != id {
                break;
            }
            if entry.pins > 0 {
                skipped += 1;
                if key.page == u64::MAX {
                    break;
                }
                page_cursor = key.page + 1;
                continue;
            }
            let stamp = entry.last_used;
            self.evictable.remove(&(stamp, key));
            self.entries.remove(&key);
        }
        self.stats.pinned_skips += skipped as u64;
    }

    /// Drop every unpinned cached page.
    pub fn invalidate_all(&mut self) {
        let mut kept = BTreeMap::new();
        let mut skipped = 0usize;
        for (key, entry) in core::mem::take(&mut self.entries) {
            if entry.pins > 0 {
                skipped += 1;
                kept.insert(key, entry);
            }
        }
        self.entries = kept;
        self.evictable.clear();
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
            capacity: self.capacity,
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
            readahead_windows: self.stats.readahead_windows,
            readahead_pages: self.stats.readahead_pages,
        }
    }

    /// Look up a key and stamp it as most recently used. Records a hit or a
    /// miss so callers can fill outside the cache lock.
    fn probe(&mut self, key: Key) -> Option<Arc<PageBuf>> {
        let stamp = self.next_clock();
        let (previous, unpinned, page) = match self.entries.get_mut(&key) {
            Some(entry) => {
                let previous = entry.last_used;
                let unpinned = entry.pins == 0;
                entry.last_used = stamp;
                (previous, unpinned, Arc::clone(&entry.page))
            }
            None => {
                self.stats.misses += 1;
                return None;
            }
        };
        if unpinned {
            self.evictable.remove(&(previous, key));
            self.evictable.insert((stamp, key));
        }
        self.stats.hits += 1;
        Some(page)
    }

    /// Look up a key without touching the LRU order.
    ///
    /// Read-ahead windows probe dozens of consecutive pages under one lock;
    /// updating the eviction index for every page dominated the batch cost.
    /// The window's first page is still touched by [`Self::probe`].
    fn probe_untouched(&mut self, key: Key) -> Option<Arc<PageBuf>> {
        match self.entries.get(&key) {
            Some(entry) => {
                self.stats.hits += 1;
                Some(Arc::clone(&entry.page))
            }
            None => {
                self.stats.misses += 1;
                None
            }
        }
    }

    /// Look up a key, stamp it and add one pin. Records a hit or miss like
    /// [`Self::probe`].
    fn probe_shared(&mut self, key: Key) -> Option<Arc<PageBuf>> {
        let stamp = self.next_clock();
        let (previous, was_unpinned, page) = match self.entries.get_mut(&key) {
            Some(entry) => {
                let previous = entry.last_used;
                let was_unpinned = entry.pins == 0;
                entry.last_used = stamp;
                entry.pins = entry.pins.saturating_add(1);
                (previous, was_unpinned, Arc::clone(&entry.page))
            }
            None => {
                self.stats.misses += 1;
                return None;
            }
        };
        if was_unpinned {
            self.evictable.remove(&(previous, key));
        }
        self.stats.hits += 1;
        self.stats.pin_events += 1;
        Some(page)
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
            let previous = entry.last_used;
            let old_page = core::mem::replace(&mut entry.page, Arc::clone(&page));
            entry.pins = pins;
            entry.last_used = stamp;
            self.evictable.remove(&(previous, key));
            drop(old_page);
            if pins == 0 {
                self.evictable.insert((stamp, key));
            }
            self.stats.fills += 1;
            if pins > 0 {
                self.stats.pin_events += 1;
            }
            return page;
        }
        if pins == 0 {
            while self.evictable.len() >= self.capacity {
                if !self.evict_one_unpinned() {
                    break;
                }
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
        if pins == 0 {
            self.evictable.insert((stamp, key));
        }
        self.stats.fills += 1;
        if pins > 0 {
            self.stats.pin_events += 1;
        }
        page
    }

    fn evict_one_unpinned(&mut self) -> bool {
        let Some((_, oldest)) = self.evictable.pop_first() else {
            self.stats.pinned_skips += 1;
            return false;
        };
        if let Some(entry) = self.entries.remove(&oldest) {
            self.stats.evictions += 1;
            drop(entry);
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

/// Fill one page buffer by reading `[offset, offset + want)` from the inode.
///
/// The buffer starts zeroed, so a page beyond EOF, a short read or `Ok(0)`
/// naturally pads the tail with zeros. `page_index * PAGE` is checked so a
/// bogus index cannot wrap into a valid file offset.
fn fill_page(inode: &InodeRef, page_index: u64, mut buffer: PageBuf) -> KernelResult<Arc<PageBuf>> {
    let offset = page_index
        .checked_mul(PAGE as u64)
        .ok_or(KernelError::InvalidArgument)?;
    let size = inode.size();
    buffer.as_mut_slice().fill(0);
    if offset < size {
        let want = core::cmp::min(PAGE as u64, size - offset) as usize;
        inode.read(offset, &mut buffer.as_mut_slice()[..want])?;
    }
    Ok(Arc::new(buffer))
}

/// Fill `count` consecutive pages starting at `first_page` with one inode read.
///
/// The multi-page read is a single call into the filesystem so ext4 can map
/// the range once and the block cache/device layer can issue one large DMA
/// request per prefetch window. The tail of a short read stays zeroed, and an
/// I/O error propagates without inserting any page.
fn fill_window(
    inode: &InodeRef,
    first_page: u64,
    count: usize,
    buffers: &mut Vec<PageBuf>,
    scratch: &mut Vec<u8>,
) -> KernelResult<Vec<Arc<PageBuf>>> {
    if count == 0 || buffers.len() != count {
        return Err(KernelError::InvalidArgument);
    }
    let offset = first_page
        .checked_mul(PAGE as u64)
        .ok_or(KernelError::InvalidArgument)?;
    let total = count.checked_mul(PAGE).ok_or(KernelError::NoMemory)?;
    let size = inode.size();
    if scratch.len() < total {
        scratch
            .try_reserve_exact(total - scratch.len())
            .map_err(|_| KernelError::NoMemory)?;
        scratch.resize(total, 0);
    }
    if offset < size {
        let available = size - offset;
        let want = usize::try_from(core::cmp::min(total as u64, available))
            .map_err(|_| KernelError::InvalidArgument)?;
        let read = inode.read(offset, &mut scratch[..want])?;
        let written = read.min(total);
        // Pad a short read or the byte range past EOF with zeros. A full
        // window overwrites every scratch byte, so avoid zeroing 1 MiB per
        // window on the common streaming path.
        if written < total {
            scratch[written..total].fill(0);
        }
    } else {
        scratch[..total].fill(0);
    }
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(count)
        .map_err(|_| KernelError::NoMemory)?;
    for (index, mut buffer) in buffers.drain(..).enumerate() {
        let start = index * PAGE;
        let end = start + PAGE;
        let Some(source) = scratch.get(start..end) else {
            return Err(KernelError::Corrupted);
        };
        buffer.as_mut_slice().copy_from_slice(source);
        pages.push(Arc::new(buffer));
    }
    Ok(pages)
}

mod global;

pub(crate) use global::read_pages_window_with;
pub use global::{
    inode, invalidate, invalidate_all, pin_existing, pin_page, read_page, read_page_limited,
    read_pages_window, reclaim, register_inode, resident_page, set_capacity, stats, unpin,
    unpin_range, unregister_inode,
};

#[cfg(test)]
mod tests;
