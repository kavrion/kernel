//! Page-aligned slab allocator for page-cache buffers.
//!
//! Each slab is one `Vec<UnsafeCell<PageData>>` carved from a single aligned
//! allocation. Slots are exclusive to one live [`PageBuf`]; a free bitmap in
//! the slab tracks available slots and the owning cache's [`SlabPool`] hands
//! out holes before allocating another slab, releasing a slab when its last
//! buffer drops.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_core::sync::SpinLock;

use super::PAGE;

#[repr(C, align(4096))]
struct PageData([u8; PAGE]);

/// Maximum pages carved from one page-aligned slab allocation.
///
/// A slab pays the bootstrap allocator's 4 KiB alignment padding once and
/// then hands out 4 KiB pages from one contiguous `Vec<PageData>`. Keeping the
/// allocation small (16 KiB) avoids depending on a large contiguous block in
/// a long-lived fragmented kernel heap while still amortizing the alignment
/// padding and slab metadata over several pages. Slots are handed to at most
/// one live `PageBuf` at a time; a slot is written before its `Arc<PageBuf>`
/// is published, and returned to the slab's free bitmap only when the last
/// handle drops, so concurrent readers never observe a mutation. Free slots
/// are reused across the cache so the heap holds only the slabs that actually
/// back live buffers.
pub(super) const SLAB_MAX_PAGES: usize = 4;

/// `u64` words in the per-slab free bitmap (two words cover up to 128 pages).
const SLAB_WORDS: usize = 2;

/// A run of page-aligned cache buffers carved from one allocation.
///
/// The free bitmap tracks which slots are currently owned by a live
/// [`PageBuf`]. Slabs with at least one free slot and at least one live slot
/// sit in the owning cache's slab pool so a new page reuses a hole before a
/// fresh 512 KiB slab is allocated. When the last buffer of a slab drops, the
/// slab leaves the pool and its allocation is returned to the heap.
struct PageSlab {
    pages: Vec<UnsafeCell<PageData>>,
    /// Bit `i` set means slot `i` is free. Bits past `pages.len()` stay clear.
    /// The pool lock serializes claim/release; reads of the page contents do
    /// not touch this bitmap.
    free: [AtomicU64; SLAB_WORDS],
    /// Whether this slab is currently present in its pool's partial list.
    /// Checked and updated under the pool lock to keep push/remove O(1) for
    /// the common full-slab release path.
    pooled: AtomicBool,
    /// Pool that owns this slab's free slots. Empty for slabs created outside
    /// a cache (host tests construct a single-page buffer directly).
    pool: Weak<SlabPool>,
}

// SAFETY: a slot is mutated only through a unique `PageBuf` that is not yet
// published in the cache, and shared reads use immutable references while the
// containing `Arc<PageBuf>` is alive. The page-cache spinlock serializes
// lookup, eviction and publication, and the slab-pool spinlock serializes
// slot ownership changes, so two live `PageBuf`s never own the same slot.
unsafe impl Sync for PageSlab {}

/// Bit mask of the slots present in a slab of `len` pages.
fn slab_masks(len: usize) -> (u64, u64) {
    let first = if len >= 64 {
        u64::MAX
    } else {
        (1u64 << len) - 1
    };
    let second = if len <= 64 {
        0
    } else if len >= 128 {
        u64::MAX
    } else {
        (1u64 << (len - 64)) - 1
    };
    (first, second)
}

impl PageSlab {
    /// Allocate a slab of `count` zeroed page slots attached to `pool`.
    fn zeroed(count: usize, pool: Weak<SlabPool>) -> Option<Arc<Self>> {
        if count == 0 || count > SLAB_MAX_PAGES {
            return None;
        }
        let mut pages: Vec<UnsafeCell<PageData>> = Vec::new();
        pages.try_reserve_exact(count).ok()?;
        for _ in 0..count {
            pages.push(UnsafeCell::new(PageData([0u8; PAGE])));
        }
        let (first, second) = slab_masks(count);
        Some(Arc::new(Self {
            pages,
            free: [AtomicU64::new(first), AtomicU64::new(second)],
            pooled: AtomicBool::new(false),
            pool,
        }))
    }

    /// Claim the lowest free slot. Callers must hold the slab-pool lock or
    /// own the slab exclusively.
    fn claim(&self) -> Option<usize> {
        for (word_index, word) in self.free.iter().enumerate() {
            let bits = word.load(Ordering::Relaxed);
            if bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                let mask = 1u64 << bit;
                word.store(bits & !mask, Ordering::Relaxed);
                return Some(word_index * 64 + bit);
            }
        }
        None
    }

    /// Return slot `index` to the slab. Returns `true` when every slot is now
    /// free (the slab has no live buffer and can leave the pool).
    fn release(&self, index: usize) -> bool {
        if index < 64 {
            self.free[0].fetch_or(1u64 << index, Ordering::Relaxed);
        } else if index < SLAB_MAX_PAGES {
            self.free[1].fetch_or(1u64 << (index - 64), Ordering::Relaxed);
        }
        let (first, second) = slab_masks(self.pages.len());
        self.free[0].load(Ordering::Relaxed) == first
            && self.free[1].load(Ordering::Relaxed) == second
    }

    /// Whether any slot is free.
    fn has_free(&self) -> bool {
        self.free[0].load(Ordering::Relaxed) != 0 || self.free[1].load(Ordering::Relaxed) != 0
    }

    /// Borrow slot `index` immutably.
    fn page(&self, index: usize) -> Option<&PageData> {
        let cell = self.pages.get(index)?;
        // SAFETY: callers only hold `&PageBuf`; the slot is not mutated until
        // every `PageBuf` handle to it has been dropped and recovered.
        Some(unsafe { &*cell.get() })
    }

    /// Borrow slot `index` mutably.
    ///
    /// `self` stays shared because the slab lives behind an `Arc`; each slot
    /// is exclusive to one `PageBuf` at a time, so the returned reference
    /// cannot alias another slot or a live reader.
    #[allow(clippy::mut_from_ref)]
    fn page_mut(&self, index: usize) -> Option<&mut PageData> {
        let cell = self.pages.get(index)?;
        // SAFETY: the slot belongs to exactly one live `PageBuf`; the caller
        // passes `&mut PageBuf`, and the slot is not shared with another
        // slice of this slab. The vector is never resized after construction.
        Some(unsafe { &mut *cell.get() })
    }
}

/// Slabs that currently have at least one free slot and one live buffer.
///
/// Each page cache owns one pool. Keeping the pool per cache bounds the heap
/// to the slabs backing that cache's live buffers: an evicted slot is reused
/// before a new 512 KiB slab is allocated, and a slab whose last buffer drops
/// leaves the pool and returns its allocation to the heap.
pub(super) struct SlabPool {
    slabs: SpinLock<Vec<Arc<PageSlab>>>,
}

impl SlabPool {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            slabs: SpinLock::new(Vec::new()),
        })
    }

    /// Take a page buffer from a slab with a free slot, or allocate a new
    /// 128-page slab.
    pub(super) fn take(self: &Arc<Self>) -> Option<PageBuf> {
        let mut slabs = self.slabs.lock();
        if let Some(slab) = slabs.first().cloned()
            && let Some(slot) = slab.claim()
        {
            if !slab.has_free() {
                slab.pooled.store(false, Ordering::Relaxed);
                slabs.swap_remove(0);
            }
            return Some(PageBuf { slab, index: slot });
        }
        let slab = PageSlab::zeroed(SLAB_MAX_PAGES, Arc::downgrade(self))?;
        let slot = slab.claim()?;
        if slab.has_free() {
            slab.pooled.store(true, Ordering::Relaxed);
            slabs.push(Arc::clone(&slab));
        }
        Some(PageBuf { slab, index: slot })
    }
}

/// One page-aligned page-cache buffer backed by a [`PageSlab`].
///
/// The kernel identity map turns the page address into the physical page
/// mapped into user page tables; the cache and the slab keep the buffer alive
/// while a pin exists. Dropping the last handle to a slot returns it to its
/// slab so the slab pool reuses it for the next page.
pub struct PageBuf {
    slab: Arc<PageSlab>,
    index: usize,
}

impl Drop for PageBuf {
    fn drop(&mut self) {
        let Some(pool) = self.slab.pool.upgrade() else {
            return;
        };
        let mut slabs = pool.slabs.lock();
        if self.slab.release(self.index) {
            if self.slab.pooled.swap(false, Ordering::Relaxed)
                && let Some(position) = slabs.iter().position(|slab| Arc::ptr_eq(slab, &self.slab))
            {
                slabs.swap_remove(position);
            }
        } else if !self.slab.pooled.swap(true, Ordering::Relaxed) {
            // The slab was full and now has a hole: make it reusable.
            slabs.push(Arc::clone(&self.slab));
        }
    }
}

impl PageBuf {
    #[cfg(test)]
    pub(super) fn new_zeroed() -> Option<Self> {
        let slab = PageSlab::zeroed(1, Weak::new())?;
        let index = slab.claim()?;
        Some(Self { slab, index })
    }

    /// Identity of the backing slab (tests only).
    #[cfg(test)]
    pub(super) fn slab_id(&self) -> usize {
        Arc::as_ptr(&self.slab) as usize
    }

    /// Immutable page bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.slab.page(self.index).map_or(&[][..], |page| &page.0)
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.slab
            .page_mut(self.index)
            .map_or(&mut [][..], |page| &mut page.0)
    }

    /// Physical address of the page under the identity map.
    pub fn physical_address(&self) -> u64 {
        self.slab
            .page(self.index)
            .map_or(0, |page| page.0.as_ptr() as u64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_pool_reuses_freed_slots_and_releases_empty_slabs() {
        let pool = SlabPool::new();
        let mut buffers = Vec::new();
        for _ in 0..SLAB_MAX_PAGES {
            buffers.push(pool.take().expect("slab buffer"));
        }
        let slab = Arc::clone(&buffers[0].slab);
        assert!(
            buffers
                .iter()
                .all(|buffer| Arc::ptr_eq(&buffer.slab, &slab))
        );

        // A full slab is not pooled; the next allocation starts a second slab,
        // and dropping its only live slot releases it again.
        let extra = pool.take().expect("second slab");
        assert!(!Arc::ptr_eq(&extra.slab, &slab));
        let extra_weak = Arc::downgrade(&extra.slab);
        drop(extra);
        assert!(extra_weak.upgrade().is_none());

        // Freeing half of the first slab makes those slots reusable.
        let weak = Arc::downgrade(&slab);
        let first_half = buffers.split_off(SLAB_MAX_PAGES / 2);
        drop(first_half);
        let refill: Vec<PageBuf> = (0..SLAB_MAX_PAGES / 2)
            .map(|_| pool.take().expect("reused slot"))
            .collect();
        assert!(refill.iter().all(|buffer| Arc::ptr_eq(&buffer.slab, &slab)));

        drop(refill);
        drop(buffers);
        drop(slab);
        assert!(weak.upgrade().is_none());
    }
}
