//! Global page-cache entry points over the shared `PAGE_CACHE` lock.

use alloc::sync::Arc;

use kernel_core::sync::SpinLock;

use crate::fs::InodeRef;

use super::{CacheId, CacheStats, Key, PageBuf, PageCache, fill_page};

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
pub fn read_page(
    id: CacheId,
    inode: &InodeRef,
    page_index: u64,
) -> kernel_core::KernelResult<Arc<PageBuf>> {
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
pub fn pin_page(
    id: CacheId,
    inode: &InodeRef,
    page_index: u64,
) -> kernel_core::KernelResult<Arc<PageBuf>> {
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
pub fn pin_existing(id: CacheId, page_index: u64) -> kernel_core::KernelResult<Arc<PageBuf>> {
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
