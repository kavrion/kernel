//! Fork/rollback helpers for page-cache pins of shared file VMAs.
//!
//! Every growth is fallible so an exhausted heap returns `ENOMEM` and cleanup
//! never allocates or panics.

use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

use super::super::vma::with_table;
use super::PAGE;

type PinnedRange = (crate::page_cache::CacheId, u64, u64);

fn collect_pinned_ranges(parent_slot: usize) -> KernelResult<Vec<PinnedRange>> {
    with_table(parent_slot, |vmas| -> KernelResult<Vec<PinnedRange>> {
        let mut ranges = Vec::new();
        for vma in vmas.as_slice().iter().flatten().filter(|vma| vma.pinned) {
            if let Some(id) = vma.file {
                ranges.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
                ranges.push((id, vma.file_offset / PAGE, (vma.end - vma.start) / PAGE));
            }
        }
        Ok(ranges)
    })
    .ok_or(KernelError::WouldBlock)?
}

/// Pin the child copies of the parent's shared file pages for `fork`.
///
/// The child page tables already point at the parent's physical cache pages;
/// this adds one page-cache pin per shared PTE. On failure every pin taken by
/// this call is released before returning.
pub(crate) fn pin_forked_file_pages(parent_slot: usize) -> KernelResult<()> {
    let ranges = collect_pinned_ranges(parent_slot)?;
    let mut pinned = Vec::new();
    pinned
        .try_reserve(ranges.len())
        .map_err(|_| KernelError::NoMemory)?;
    for (id, first, count) in ranges {
        let mut done = 0u64;
        while done < count {
            let Some(page) = first.checked_add(done) else {
                rollback_pins(&pinned, id, first, done);
                return Err(KernelError::InvalidArgument);
            };
            if let Err(error) = crate::page_cache::pin_existing(id, page) {
                rollback_pins(&pinned, id, first, done);
                return Err(error);
            }
            done += 1;
        }
        // The vector was reserved to `ranges.len()` above, so this push
        // cannot allocate.
        pinned.push((id, first, done));
    }
    Ok(())
}

fn rollback_pins(
    pinned: &[PinnedRange],
    current_id: crate::page_cache::CacheId,
    current_first: u64,
    current_done: u64,
) {
    for (done_id, done_first, done_count) in pinned.iter().rev() {
        crate::page_cache::unpin_range(*done_id, *done_first, *done_count);
    }
    if current_done > 0 {
        crate::page_cache::unpin_range(current_id, current_first, current_done);
    }
}

/// Release the child pins added by [`pin_forked_file_pages`].
pub(crate) fn unpin_forked_file_pages(parent_slot: usize) {
    let Ok(ranges) = collect_pinned_ranges(parent_slot) else {
        // Allocation failure must never turn cleanup into a leak or a panic:
        // walk the table while holding its lock instead. `unpin_range` only
        // touches the page-cache lock and never allocates.
        let _ = with_table(parent_slot, |vmas| {
            for vma in vmas.as_slice().iter().flatten() {
                if vma.pinned
                    && let Some(id) = vma.file
                {
                    crate::page_cache::unpin_range(
                        id,
                        vma.file_offset / PAGE,
                        (vma.end - vma.start) / PAGE,
                    );
                }
            }
        });
        return;
    };
    for (id, first, count) in ranges {
        crate::page_cache::unpin_range(id, first, count);
    }
}
