//! Program break, anonymous high mappings and VMA bookkeeping.
//!
//! The low window keeps the byte-granular `brk`. Anonymous `mmap` lives in the
//! high user region, is tracked by the per-process [`VmaTable`] and grows down
//! from the reserve below the future dynamic stack. `munmap` and `mprotect`
//! update both the page tables and the VMA table for high mappings; ranges in
//! the low window keep their previous successful no-op behavior.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{PAGE_SIZE, PageFlags};
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};

use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP, USER_STACK_BOTTOM, page_align_up};

use super::table::{INIT_OK, PROCESSES};
use super::vma::{Vma, VmaKind, VmaTable, with_table};

const PAGE: u64 = PAGE_SIZE as u64;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 1 << 1;
const PROT_EXEC: u64 = 1 << 2;
const PROT_BITS: u64 = PROT_READ | PROT_WRITE | PROT_EXEC;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;

/// Highest break that still leaves one guard page below the mmap region.
pub(super) fn brk_limit(mmap_base: u64) -> u64 {
    mmap_base.saturating_sub(PAGE_SIZE as u64)
}

/// Address for a new anonymous mapping, or `None` when it does not fit.
///
/// The low region grows downward from `mmap_base` and must keep one guard page
/// above the current break and stay at or above [`USER_BASE`].
#[cfg(test)]
pub(super) fn mmap_placement(brk: u64, mmap_base: u64, len: u64) -> Option<u64> {
    let len = page_align_up(len).filter(|len| *len != 0)?;
    let address = mmap_base.checked_sub(len)?;
    let floor = brk.checked_add(PAGE_SIZE as u64)?;
    (address >= USER_BASE && address >= floor).then_some(address)
}

/// Adjust the program break of the running process.
///
/// `0` reports the current break. Growing maps zeroed anonymous pages up to
/// the new value; a request at or beyond the guard page below the mmap region
/// fails by returning the current break, Linux-style. Shrinking only lowers
/// the pointer: mappings and frames are released by `munmap`, not by `brk`.
pub fn brk(new: u64) -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return if new == 0 {
            Ok(USER_BASE)
        } else {
            Err(KernelError::WouldBlock)
        };
    }

    let mut table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    let current = process.brk;
    if new == 0 {
        return Ok(current);
    }
    if new > brk_limit(process.mmap_base) {
        return Ok(current);
    }
    if new > current {
        let start = page_align_up(current).ok_or(KernelError::InvalidArgument)?;
        let end = page_align_up(new).ok_or(KernelError::InvalidArgument)?;
        if start < end && crate::user::map_anon(process.root, start, end).is_none() {
            return Ok(current);
        }
    }
    process.brk = new;
    Ok(new)
}

/// `mmap(address, length, protection, flags, fd, offset)`.
///
/// F2 Bloque 1 supports private anonymous mappings in the high user region.
/// The address is a hint unless `MAP_FIXED` is set; high mappings grow down
/// from [`USER_HIGH_MMAP_TOP`] and never cross the low window or the future
/// dynamic stack. `PROT_NONE` creates the VMA without frames; a later
/// `mprotect` materializes the pages. Writability plus execution is `EINVAL`.
pub fn mmap(
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if protection & !PROT_BITS != 0
        || protection & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC)
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if flags & MAP_SHARED != 0
        || flags & (MAP_PRIVATE | MAP_ANONYMOUS) != (MAP_PRIVATE | MAP_ANONYMOUS)
        || offset != 0
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    // Anonymous mappings ignore the descriptor; Linux accepts any value.
    let _ = fd;
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let fixed = flags & MAP_FIXED != 0;
    if fixed {
        let end = address
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        if !address.is_multiple_of(PAGE) || address < USER_HIGH_BASE || end > USER_HIGH_LIMIT {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }

    let table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let root = process.root;
    let start = if fixed {
        let end = address
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        // MAP_FIXED replaces whatever was mapped in the high range.
        crate::init::with_frames(|frames| {
            let mut frames = &mut *frames;
            user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, address, end)
        })?;
        with_table(index, |vmas| vmas.remove_range(address, end))
            .ok_or(KernelError::WouldBlock)??;
        // The old leaves may still be cached even with no new mapping.
        user_space::flush_tlb_range(address, end);
        address
    } else {
        with_table(index, |vmas| {
            vmas.place_top_down(USER_HIGH_MMAP_TOP, USER_HIGH_MMAP_FLOOR, length, PAGE)
        })
        .ok_or(KernelError::WouldBlock)?
        .ok_or(KernelError::NoMemory)?
    };
    let end = start
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    let vma = Vma {
        start,
        end,
        prot: protection as u8,
        kind: VmaKind::Anon,
    };
    with_table(index, |vmas| vmas.insert(vma)).ok_or(KernelError::WouldBlock)??;

    if protection != 0 {
        if crate::user::map_anon(root, start, end).is_none() {
            let _ = crate::init::with_frames(|frames| {
                let mut frames = &mut *frames;
                user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, start, end)
            });
            with_table(index, |vmas| vmas.remove_range(start, end));
            return Err(KernelError::NoMemory);
        }
        if let Err(error) = user_space::protect_user_range(
            &mut IdentityPageMemory,
            root,
            start,
            end,
            page_flags(protection),
        ) {
            let _ = crate::init::with_frames(|frames| {
                let mut frames = &mut *frames;
                user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, start, end)
            });
            with_table(index, |vmas| vmas.remove_range(start, end));
            return Err(error);
        }
        user_space::flush_tlb_range(start, end);
    }
    Ok(start)
}

/// `munmap(address, length)`.
///
/// High-region mappings are unmapped page by page, their frames are released
/// and the VMAs are trimmed. A range in the low window keeps the previous
/// successful no-op behavior; an unaligned or out-of-range request is
/// `EINVAL`.
pub fn munmap(address: u64, length: u64) -> KernelResult<()> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if !high {
        return if low {
            Ok(())
        } else {
            Err(KernelError::Abi(Errno::EINVAL))
        };
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }

    let table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let root = process.root;
    drop(table);
    with_table(index, |vmas| vmas.remove_range(address, end)).ok_or(KernelError::WouldBlock)??;
    crate::init::with_frames(|frames| {
        let mut frames = &mut *frames;
        user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, address, end)
    })?;
    user_space::flush_tlb_range(address, end);
    Ok(())
}

/// `mprotect(address, length, protection)`.
///
/// High mappings must be fully covered by VMAs; the PTEs and the VMA table are
/// updated together. A `PROT_NONE` VMA is materialized on the first request
/// that grants permissions. Writable plus executable is `EINVAL`. Low-window
/// ranges keep the previous successful no-op behavior.
pub fn mprotect(address: u64, length: u64, protection: u64) -> KernelResult<()> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if protection & !PROT_BITS != 0
        || protection & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC)
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if !high {
        return if low {
            Ok(())
        } else {
            Err(KernelError::Abi(Errno::EINVAL))
        };
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }

    let table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let root = process.root;
    let unbacked = with_table(index, |vmas| range_is_prot_none(vmas, address, end))
        .ok_or(KernelError::WouldBlock)?
        .ok_or(KernelError::NoMemory)?;
    if unbacked && protection != 0 && crate::user::map_anon(root, address, end).is_none() {
        let _ = crate::init::with_frames(|frames| {
            let mut frames = &mut *frames;
            user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, address, end)
        });
        return Err(KernelError::NoMemory);
    }
    with_table(index, |vmas| {
        vmas.protect_range(address, end, protection as u8)
    })
    .ok_or(KernelError::WouldBlock)??;
    if unbacked && protection == 0 {
        // The range never had frames; the VMA is already PROT_NONE.
        return Ok(());
    }
    user_space::protect_user_range(
        &mut IdentityPageMemory,
        root,
        address,
        end,
        page_flags(protection),
    )?;
    user_space::flush_tlb_range(address, end);
    Ok(())
}

fn page_flags(protection: u64) -> PageFlags {
    let mut flags = PageFlags::USER;
    if protection & PROT_READ != 0 {
        flags = flags.union(PageFlags::READ);
    }
    if protection & PROT_WRITE != 0 {
        flags = flags.union(PageFlags::WRITE);
    }
    if protection & PROT_EXEC != 0 {
        flags = flags.union(PageFlags::EXEC);
    }
    flags
}

/// Whether the whole range is covered by VMAs and every one is `PROT_NONE`.
///
/// Returns `None` when the range is not fully covered.
fn range_is_prot_none(vmas: &VmaTable, start: u64, end: u64) -> Option<bool> {
    let mut cursor = start;
    let mut none = true;
    for vma in vmas.as_slice().iter().flatten() {
        if vma.end <= cursor {
            continue;
        }
        if vma.start > cursor {
            return None;
        }
        if vma.prot != 0 {
            none = false;
        }
        cursor = vma.end;
        if cursor >= end {
            return Some(none);
        }
    }
    None
}
