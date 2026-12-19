//! `madvise(MADV_DONTNEED/FREE)` for private high mappings.
//!
//! Dropping a private range releases the present frames while keeping the VMA
//! untouched; the next fault maps a zeroed anonymous page or reloads the
//! private file page from the page cache. Shared, pinned and device mappings
//! are left alone.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::Frame;
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};

use crate::user::USER_STACK_BOTTOM;

use super::super::table::INIT_OK;
use super::super::vma::{Vma, VmaKind};
use super::{MEM_LOCK, PAGE, flush_user_tlb, mapping_target, with_table};

fn vma_at(vmas: &super::super::vma::VmaTable, addr: u64) -> Option<Vma> {
    let slice = vmas.as_slice();
    let mut low = 0usize;
    let mut high = slice.len();
    while low < high {
        let middle = low + (high - low) / 2;
        let Some(vma) = slice.get(middle).and_then(|entry| *entry) else {
            high = middle;
            continue;
        };
        if addr < vma.start {
            high = middle;
        } else if addr >= vma.end {
            low = middle + 1;
        } else {
            return Some(vma);
        }
    }
    None
}

fn validate(address: u64, length: u64) -> KernelResult<Option<u64>> {
    if length == 0 {
        return Ok(None);
    }
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let end = address
        .checked_add(length)
        .and_then(crate::user::page_align_up)
        .ok_or(KernelError::Abi(Errno::EINVAL))?;
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if high {
        Ok(Some(end))
    } else if low {
        Ok(None)
    } else {
        Err(KernelError::Abi(Errno::EINVAL))
    }
}

fn drop_private_range(root: Frame, index: usize, start: u64, end: u64) -> KernelResult<()> {
    // Split at VMA boundaries without modifying the table.
    let segments = with_table(index, |vmas| -> KernelResult<Vec<(Vma, u64, u64)>> {
        let mut segments = Vec::new();
        let mut cursor = start;
        while cursor < end {
            let vma = vma_at(vmas, cursor).ok_or(KernelError::NotFound)?;
            let segment_end = vma.end.min(end);
            segments.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
            segments.push((vma, cursor, segment_end));
            cursor = segment_end;
        }
        Ok(segments)
    })
    .ok_or(KernelError::WouldBlock)??;

    for (vma, segment_start, segment_end) in segments {
        let droppable = vma.kind == VmaKind::Anon || (vma.kind == VmaKind::File && !vma.pinned);
        if !droppable {
            continue;
        }
        crate::init::with_frames(|frames| {
            let mut frames = &mut *frames;
            user_space::unmap_user_range(
                &mut IdentityPageMemory,
                &mut frames,
                root,
                segment_start,
                segment_end,
            )
        })?;
        flush_user_tlb(segment_start, segment_end);
    }
    Ok(())
}

/// `madvise(MADV_DONTNEED|MADV_FREE)` entry point for the running process.
pub(crate) fn madvise_drop(address: u64, length: u64) -> KernelResult<()> {
    let Some(end) = validate(address, length)? else {
        return Ok(());
    };
    if !INIT_OK.load(core::sync::atomic::Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let _mem = MEM_LOCK.lock();
    let (root, index) = mapping_target()?;
    drop_private_range(root, index, address, end)
}

/// Test-only entry point for an explicit slot/root.
#[cfg(test)]
pub(crate) fn madvise_for_test(
    index: usize,
    root: Frame,
    address: u64,
    length: u64,
) -> KernelResult<()> {
    let Some(end) = validate(address, length)? else {
        return Ok(());
    };
    let _mem = MEM_LOCK.lock();
    drop_private_range(root, index, address, end)
}
