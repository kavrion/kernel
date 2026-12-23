//! Global page-cache entry points over the shared `PAGE_CACHE` lock.

use alloc::sync::Arc;

use kernel_core::sync::SpinLock;

use crate::fs::InodeRef;

use super::{CacheId, CacheStats, Key, PAGE, PageBuf, PageCache, READAHEAD_PAGES, fill_window};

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
    fill_with_readahead(id, inode, page_index, false, READAHEAD_PAGES)
}

/// Read one page while capping the read-ahead window to `max_pages`.
///
/// `read(2)`/`pread(2)` callers pass the number of pages needed by the current
/// buffer so a small read does not pull hundreds of KiB from a large file.
pub fn read_page_limited(
    id: CacheId,
    inode: &InodeRef,
    page_index: u64,
    max_pages: usize,
) -> kernel_core::KernelResult<Arc<PageBuf>> {
    let max_pages = max_pages.clamp(1, READAHEAD_PAGES);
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
    fill_with_readahead(id, inode, page_index, false, max_pages)
}

/// Return a contiguous run of pages, filling misses with aligned read-ahead.
///
/// Used by demand paging to materialize a window of pages per fault: resident
/// pages are probed under one cache lock, the first miss runs the normal
/// aligned read-ahead window and the remaining pages are probed again. Fewer
/// lock acquisitions and inode lookups keep a 32-page fault window cheap.
pub fn read_pages_window(
    id: CacheId,
    inode: &InodeRef,
    first_page: u64,
    count: usize,
) -> kernel_core::KernelResult<alloc::vec::Vec<Arc<PageBuf>>> {
    read_pages_window_with(id, inode, first_page, count, READAHEAD_PAGES)
}

/// [`read_pages_window`] with an explicit read-ahead cap.
///
/// Demand paging uses a small cap for isolated faults and grows it once the
/// access pattern is confirmed sequential, so inspecting one ELF header does
/// not pull a megabyte into the cache.
pub(crate) fn read_pages_window_with(
    id: CacheId,
    inode: &InodeRef,
    first_page: u64,
    count: usize,
    max_readahead: usize,
) -> kernel_core::KernelResult<alloc::vec::Vec<Arc<PageBuf>>> {
    let max_readahead = max_readahead.clamp(1, READAHEAD_PAGES);
    use alloc::vec::Vec;
    use kernel_core::KernelError;

    if count == 0 {
        return Ok(Vec::new());
    }
    // Validate the whole range up front so a bogus index cannot partially
    // fill the cache before returning an error.
    if first_page
        .checked_add(u64::try_from(count - 1).map_err(|_| KernelError::InvalidArgument)?)
        .is_none()
    {
        return Err(KernelError::InvalidArgument);
    }
    let mut slots: Vec<Option<Arc<PageBuf>>> = Vec::new();
    slots
        .try_reserve_exact(count)
        .map_err(|_| KernelError::NoMemory)?;
    slots.resize_with(count, || None);
    let mut remaining = count;
    while remaining > 0 {
        let mut first_missing = None;
        {
            let mut cache = PAGE_CACHE.lock();
            cache.register_inode(id, inode);
            for (offset, slot) in slots.iter_mut().enumerate() {
                if slot.is_some() {
                    continue;
                }
                let page_index =
                    first_page + u64::try_from(offset).map_err(|_| KernelError::InvalidArgument)?;
                let key = Key {
                    id,
                    page: page_index,
                };
                let page = if offset == 0 {
                    cache.probe(key)
                } else {
                    cache.probe_untouched(key)
                };
                if let Some(page) = page {
                    *slot = Some(page);
                    remaining -= 1;
                } else if first_missing.is_none() {
                    first_missing = Some((offset, page_index));
                }
            }
        }
        let Some((offset, page_index)) = first_missing else {
            break;
        };
        let page = fill_with_readahead(id, inode, page_index, false, max_readahead)?;
        if let Some(slot) = slots.get_mut(offset)
            && slot.is_none()
        {
            *slot = Some(page);
            remaining -= 1;
        }
    }
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(count)
        .map_err(|_| KernelError::NoMemory)?;
    for slot in slots {
        let page = slot.ok_or(KernelError::Corrupted)?;
        pages.push(page);
    }
    Ok(pages)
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
    fill_with_readahead(id, inode, page_index, true, READAHEAD_PAGES)
}

/// Fill a miss with an aligned multi-page read-ahead window.
///
/// The requested page is inserted last so it stays most-recently-used and is
/// retained even when the budget is smaller than one read-ahead window.
/// Pages beyond EOF are handled as one cached zero page without touching the
/// inode, preserving the historical behavior of `read_page`.
fn fill_with_readahead(
    id: CacheId,
    inode: &InodeRef,
    page_index: u64,
    pin_requested: bool,
    max_pages: usize,
) -> kernel_core::KernelResult<Arc<PageBuf>> {
    let size = inode.size();
    let file_pages = size.div_ceil(PAGE as u64);
    if page_index >= file_pages {
        let key = Key {
            id,
            page: page_index,
        };
        let mut cache = PAGE_CACHE.lock();
        let mut buffer = cache
            .take_page()
            .ok_or(kernel_core::KernelError::NoMemory)?;
        buffer.as_mut_slice().fill(0);
        let page = Arc::new(buffer);
        cache.note_readahead(1);
        let pins = u32::from(pin_requested);
        return Ok(cache.insert_filled(key, page, pins));
    }
    let window_pages_limit = max_pages.clamp(1, READAHEAD_PAGES) as u64;
    let window_start = page_index - page_index % window_pages_limit;
    let window_pages =
        core::cmp::min(window_pages_limit, file_pages.saturating_sub(window_start)) as usize;
    let (mut buffers, mut scratch) = {
        let mut cache = PAGE_CACHE.lock();
        let buffers = cache.take_buffers(window_pages)?;
        let scratch = cache.take_scratch();
        cache.make_room(window_pages);
        (buffers, scratch)
    };
    let filled = fill_window(
        inode,
        window_start,
        window_pages,
        &mut buffers,
        &mut scratch,
    );
    let pages = match filled {
        Ok(pages) => pages,
        Err(error) => {
            let mut cache = PAGE_CACHE.lock();
            cache.return_scratch(scratch);
            drop(buffers);
            return Err(error);
        }
    };
    let requested_index = (page_index - window_start) as usize;
    let requested = pages
        .get(requested_index)
        .cloned()
        .ok_or(kernel_core::KernelError::Corrupted)?;
    let mut cache = PAGE_CACHE.lock();
    cache.return_scratch(scratch);
    cache.note_readahead(window_pages);
    for (offset, page) in pages.iter().enumerate() {
        if offset == requested_index {
            continue;
        }
        let this_page = window_start + offset as u64;
        if cache.resident_page(id, this_page).is_some() {
            continue;
        }
        let key = Key {
            id,
            page: this_page,
        };
        let _ = cache.insert_filled(key, Arc::clone(page), 0);
    }
    let key = Key {
        id,
        page: page_index,
    };
    let pins = u32::from(pin_requested);
    Ok(cache.insert_filled(key, requested, pins))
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

/// Drop a file-mapping inode reference after its last VMA is gone.
pub fn unregister_inode(id: CacheId) {
    let mut cache = PAGE_CACHE.lock();
    cache.unregister_inode(id);
    cache.invalidate(id);
}

/// Drop every globally cached page of one inode.
pub fn invalidate(id: CacheId) {
    PAGE_CACHE.lock().invalidate(id);
}

/// Drop all globally cached pages.
pub fn invalidate_all() {
    PAGE_CACHE.lock().invalidate_all();
}

/// Change the global evictable page budget.
pub fn set_capacity(capacity: usize) {
    PAGE_CACHE.lock().set_capacity(capacity);
}

/// Evict up to `bytes` of unpinned cached pages, returning the bytes freed.
///
/// The heap allocator calls this when a large allocation fails: the page
/// cache is reclaimable memory, so transient buffers (executable images,
/// shared-memory files) can be served without permanently shrinking the
/// read-ahead budget. `try_lock` avoids deadlocking when an allocation
/// happens while the cache lock is already held.
pub fn reclaim(bytes: usize) -> usize {
    let pages = bytes.div_ceil(PAGE).max(1);
    let Some(mut cache) = PAGE_CACHE.try_lock() else {
        return 0;
    };
    cache.evict_pages(pages).saturating_mul(PAGE)
}

/// Snapshot the global cache counters.
pub fn stats() -> CacheStats {
    PAGE_CACHE.lock().stats()
}
