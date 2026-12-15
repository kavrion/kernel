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
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;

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

/// Default number of cached pages (16 MiB at [`PAGE`] bytes per page).
pub const DEFAULT_CAPACITY: usize = 4096;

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
            evictable: BTreeSet::new(),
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
        let mut removed = Vec::new();
        self.evictable.retain(|(_, key)| {
            if key.id == id {
                removed.push(*key);
                false
            } else {
                true
            }
        });
        for key in removed {
            self.entries.remove(&key);
        }
        let skipped = self.entries.keys().filter(|key| key.id == id).count();
        self.stats.pinned_skips += skipped as u64;
    }

    /// Drop every unpinned cached page.
    pub fn invalidate_all(&mut self) {
        let mut skipped = 0usize;
        self.entries.retain(|_, entry| {
            if entry.pins > 0 {
                skipped += 1;
                true
            } else {
                false
            }
        });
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
            entry.page = Arc::clone(&page);
            entry.pins = pins;
            entry.last_used = stamp;
            self.evictable.remove(&(previous, key));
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

mod global;

pub use global::{
    inode, invalidate, invalidate_all, pin_existing, pin_page, read_page, register_inode,
    resident_page, stats, unpin, unpin_range,
};

#[cfg(test)]
mod tests;
