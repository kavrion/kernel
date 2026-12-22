//! Demand paging for private high mappings and fault-in of syscall buffers.
//!
//! Anonymous and private file mappings start without frames: the VMA records
//! the protection and the first user access materializes one zero page or a
//! private copy of the file page. The hardware page-fault hook calls
//! [`handle_page_fault`]; syscall buffer validation calls
//! [`fault_in_user_range`] / [`fault_in_user_range_try`] so kernel copies into
//! untouched lazy pages do not take a ring-0 fault.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::Frame;
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};

use super::super::MAX_PROCESSES;
use super::super::vma::{Vma, VmaKind};
use super::cow;
use super::{MEM_LOCK, PAGE, mapping_target, page_flags, with_table};

const PF_PRESENT: u64 = 1 << 0;
const PF_WRITE: u64 = 1 << 1;
const PF_FETCH: u64 = 1 << 4;
const PROT_WRITE_BIT: u8 = 1 << 1;
const PROT_EXEC_BIT: u8 = 1 << 2;
/// Per-slot sequential fault cursor for file read-ahead.
///
/// The first fault of a run materializes one page after a small read-ahead;
/// once consecutive faults advance page by page the window grows to 32 pages
/// and the cache read-ahead to 1 MiB. The VMA table is sorted and dense, so
/// the lookup is a binary search over the slice; a linear scan over thousands
/// of VMAs was measurable per fault.
static FAULT_LAST_PAGE: [AtomicU64; MAX_PROCESSES] = [const { AtomicU64::new(0) }; MAX_PROCESSES];
static FAULT_SEQUENTIAL: [AtomicU32; MAX_PROCESSES] = [const { AtomicU32::new(0) }; MAX_PROCESSES];

fn fault_window_for(slot: usize, page: u64) -> (usize, usize) {
    if slot >= MAX_PROCESSES {
        return (1, 8);
    }
    let previous = FAULT_LAST_PAGE[slot].load(Ordering::Relaxed);
    let sequential = previous != 0 && page == previous.wrapping_add(PAGE);
    let run = if sequential {
        FAULT_SEQUENTIAL[slot]
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    } else {
        FAULT_SEQUENTIAL[slot].store(1, Ordering::Relaxed);
        1
    };
    match run {
        0 | 1 => (1, 8),
        2 => (8, 32),
        3..=5 => (16, 64),
        _ => (32, 256),
    }
}

fn fault_record(slot: usize, last_page: u64) {
    if slot < MAX_PROCESSES {
        FAULT_LAST_PAGE[slot].store(last_page, Ordering::Relaxed);
    }
}

/// Invalidate user-page TLB entries on the running CPU only.
///
/// Parked APs keep their own idle address space and never run this process's
/// user mappings, so a cross-CPU shootdown IPI per fault only adds latency.
/// Kernel mapping changes still use the shooting-down path elsewhere.
fn flush_fault_tlb(start: u64, end: u64) {
    #[cfg(not(test))]
    kernel_core::arch::x86_64::ipi::flush_local_range(start, end);
    #[cfg(test)]
    let _ = (start, end);
}

fn vma_for_page(index: usize, page: u64) -> Option<Vma> {
    with_table(index, |vmas| vma_in_slice(vmas.as_slice(), page)).flatten()
}

/// Binary search the sorted VMA table for `page`.
fn vma_in_slice(slice: &[Option<Vma>], page: u64) -> Option<Vma> {
    let mut low = 0usize;
    let mut high = slice.len();
    while low < high {
        let middle = low + (high - low) / 2;
        let Some(vma) = slice.get(middle).and_then(|entry| *entry) else {
            high = middle;
            continue;
        };
        if page < vma.start {
            high = middle;
        } else if page >= vma.end {
            low = middle + 1;
        } else {
            return Some(vma);
        }
    }
    None
}

fn access_allowed(vma: &Vma, write: bool, fetch: bool) -> bool {
    if vma.prot == 0 {
        return false;
    }
    if write && vma.prot & PROT_WRITE_BIT == 0 {
        return false;
    }
    if fetch && vma.prot & PROT_EXEC_BIT == 0 {
        return false;
    }
    true
}

/// Materialize the faulting page and, for sequential file faults, a window
/// of following pages from the same VMA.
///
/// Returns true when the faulting page itself is mapped. File mappings use the
/// page cache read-ahead window to populate and copy a contiguous run in one
/// fault; pages already present are left untouched and permission or memory
/// failures for later read-ahead pages do not fail the faulting page.
fn materialize_window(root: Frame, slot: usize, vma: &Vma, start: u64, write: bool) -> bool {
    let flags = page_flags(u64::from(vma.prot));
    match vma.kind {
        VmaKind::Anon => crate::user::map_zero_page(root, start, flags).is_some(),
        VmaKind::File if !vma.pinned => {
            let (window, readahead) = if write {
                (1, 8)
            } else {
                fault_window_for(slot, start)
            };
            match materialize_file_window(root, vma, start, window, readahead) {
                Some(last_page) => {
                    if !write {
                        fault_record(slot, last_page);
                    }
                    true
                }
                None => false,
            }
        }
        VmaKind::File | VmaKind::Device => false,
    }
}

fn materialize_file_window(
    root: Frame,
    vma: &Vma,
    start: u64,
    max_pages: usize,
    max_readahead: usize,
) -> Option<u64> {
    let id = vma.file?;
    let inode = crate::page_cache::inode(id)?;
    let first_file_page = vma.file_page_for(start).ok()?;
    let pages_in_vma = vma.end.saturating_sub(start) / PAGE;
    let count = usize::try_from(pages_in_vma.min(max_pages as u64)).unwrap_or(0);
    let flags = page_flags(u64::from(vma.prot));
    let pages = crate::page_cache::read_pages_window_with(
        id,
        &inode,
        first_file_page,
        count.max(1),
        max_readahead,
    )
    .ok()?;
    let mut mapped_start: Option<u64> = None;
    let mut mapped_end = 0u64;
    let mut last_mapped: Option<u64> = None;
    let mut requested_mapped = false;
    let limit = pages.len().min(32);
    let mut offset = 0usize;
    while offset < limit {
        let Some(page) = start.checked_add((offset as u64) * PAGE) else {
            break;
        };
        if page >= vma.end {
            break;
        }
        // A concurrent or earlier read-ahead mapping already owns this page.
        if user_space::user_page_present(&IdentityPageMemory, root, page) {
            requested_mapped |= page == start;
            last_mapped = Some(page);
            offset += 1;
            continue;
        }
        let mut slices: [&[u8]; 32] = [&[]; 32];
        let mut run = 0usize;
        while offset + run < limit && run < 32 {
            let Some(candidate) = start.checked_add(((offset + run) as u64) * PAGE) else {
                break;
            };
            if candidate >= vma.end
                || user_space::user_page_present(&IdentityPageMemory, root, candidate)
            {
                break;
            }
            let Some(data) = pages.get(offset + run) else {
                break;
            };
            slices[run] = data.as_slice();
            run += 1;
        }
        if run == 0 {
            offset += 1;
            continue;
        }
        let Some(mapped) = crate::user::map_pages_bytes(root, page, &slices[..run], flags) else {
            break;
        };
        if mapped > 0 {
            if offset == 0 {
                requested_mapped = true;
            }
            if mapped_start.is_none() {
                mapped_start = Some(page);
            }
            let last = page + ((mapped - 1) as u64) * PAGE;
            mapped_end = last + PAGE;
            last_mapped = Some(last);
        }
        if mapped < run {
            break;
        }
        offset += run;
    }
    if let Some(first) = mapped_start {
        flush_fault_tlb(first, mapped_end);
    }
    if !requested_mapped {
        return None;
    }
    Some(last_mapped.unwrap_or(start))
}

/// Resolve a ring-3 page fault against the VMA table or a COW leaf.
///
/// Non-present faults in a private high mapping are materialized from the VMA
/// backing. Present write faults on a COW-shared leaf break the sharing by
/// copying the frame (or by restoring write permission when this process is
/// the last owner). Protection faults and shared/device mappings fall through
/// to `SIGSEGV`.
pub(crate) fn handle_page_fault(address: u64, error_code: u64) -> bool {
    let page = address & !(PAGE - 1);
    let write = error_code & PF_WRITE != 0;
    if error_code & PF_PRESENT != 0 {
        if !write {
            return false;
        }
        let low = (USER_BASE..USER_LIMIT).contains(&page);
        let high = (USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&page);
        if !low && !high {
            return false;
        }
        let _mem = MEM_LOCK.lock();
        let Ok((root, _index)) = mapping_target() else {
            return false;
        };
        if cow::break_cow_page_locked(root, page) {
            flush_fault_tlb(page, page + PAGE);
            return true;
        }
        return false;
    }
    if !(USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&page) {
        return false;
    }
    let _mem = MEM_LOCK.lock();
    let Ok((root, index)) = mapping_target() else {
        return false;
    };
    let Some(vma) = vma_for_page(index, page) else {
        return false;
    };
    if !access_allowed(&vma, write, error_code & PF_FETCH != 0) {
        return false;
    }
    materialize_window(root, index, &vma, page, write)
}

fn range_pages_present(root: Frame, ptr: u64, len: u64) -> bool {
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    let mut page = ptr & !(PAGE - 1);
    while page < end {
        if !user_space::user_page_present(&IdentityPageMemory, root, page) {
            return false;
        }
        let Some(next) = page.checked_add(PAGE) else {
            return false;
        };
        page = next;
    }
    true
}

fn fault_page_locked(root: Frame, index: usize, page: u64, write: bool) -> bool {
    if user_space::user_page_present(&IdentityPageMemory, root, page) {
        if write && !cow::page_writable(root, page) {
            let _ = cow::break_cow_page_locked(root, page);
        }
        return true;
    }
    let Some(vma) = vma_for_page(index, page) else {
        return false;
    };
    access_allowed(&vma, write, false) && materialize_window(root, index, &vma, page, write)
}

fn fault_in_locked(root: Frame, ptr: u64, len: usize, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    let Ok(len) = u64::try_from(len) else {
        return false;
    };
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    let low = ptr >= USER_BASE && end <= USER_LIMIT;
    let high = ptr >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    if !low && !high {
        return true;
    }
    let Some(index) = super::super::vma::root_slot(root) else {
        return true;
    };
    let start = ptr & !(PAGE - 1);
    let mut page = start;
    let mut mapped = false;
    while page < end {
        if !user_space::user_page_present(&IdentityPageMemory, root, page) {
            // Low-window pages are mapped eagerly at exec; only high VMAs
            // materialize lazily.
            if !high || !fault_page_locked(root, index, page, write) {
                return false;
            }
            mapped = true;
        } else if write && !cow::page_writable(root, page) && cow::break_cow_page_locked(root, page)
        {
            mapped = true;
        }
        let Some(next) = page.checked_add(PAGE) else {
            return false;
        };
        page = next;
    }
    if mapped {
        flush_fault_tlb(start, end);
    }
    true
}

/// Fault in every lazy high page of a syscall buffer while the caller is not
/// holding `PROCESSES`; returns false when the range cannot be made present.
#[cfg(not(test))]
pub(crate) fn fault_in_user_range(root: Frame, ptr: u64, len: usize, write: bool) -> bool {
    let _mem = MEM_LOCK.lock();
    fault_in_locked(root, ptr, len, write)
}

/// Like [`fault_in_user_range`] but never blocks on `MEM_LOCK`, for completion
/// paths that already hold `PROCESSES`. Already-present ranges succeed even
/// if another address-space mutation owns the lock.
pub(crate) fn fault_in_user_range_try(root: Frame, ptr: u64, len: usize, write: bool) -> bool {
    let Some(_mem) = MEM_LOCK.try_lock() else {
        if len == 0 {
            return true;
        }
        let Ok(len) = u64::try_from(len) else {
            return false;
        };
        return range_pages_present(root, ptr, len);
    };
    fault_in_locked(root, ptr, len, write)
}

#[cfg(test)]
pub(crate) fn fault_in_for_test(index: usize, root: Frame, address: u64, write: bool) -> bool {
    let _mem = MEM_LOCK.lock();
    let page = address & !(PAGE - 1);
    fault_page_locked(root, index, page, write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vma_binary_search_handles_sorted_entries_and_gaps() {
        let slice = [
            Some(Vma::anon(0x1000, 0x2000, 1)),
            Some(Vma::anon(0x4000, 0x8000, 1)),
            Some(Vma::anon(0x9000, 0x9000 + PAGE, 1)),
        ];
        assert_eq!(
            vma_in_slice(&slice, 0x1000).map(|vma| vma.start),
            Some(0x1000)
        );
        assert_eq!(
            vma_in_slice(&slice, 0x1fff).map(|vma| vma.start),
            Some(0x1000)
        );
        assert!(vma_in_slice(&slice, 0x2000).is_none());
        assert_eq!(
            vma_in_slice(&slice, 0x7fff).map(|vma| vma.start),
            Some(0x4000)
        );
        assert_eq!(
            vma_in_slice(&slice, 0x9000).map(|vma| vma.start),
            Some(0x9000)
        );
        assert!(vma_in_slice(&slice, 0x1_0000).is_none());
        assert!(vma_in_slice(&[], 0x1000).is_none());
    }
}
