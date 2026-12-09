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
use kernel_fs::vfs::FileType;

use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP, USER_STACK_BOTTOM, page_align_up};

use super::table::{INIT_OK, PROCESSES, resource_index};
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
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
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
    let anonymous = flags & MAP_ANONYMOUS != 0;
    if anonymous {
        if flags & MAP_PRIVATE == 0 || flags & MAP_SHARED != 0 || offset != 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
    } else {
        let sharing = flags & (MAP_PRIVATE | MAP_SHARED);
        if sharing == 0 || sharing == (MAP_PRIVATE | MAP_SHARED) {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if flags & MAP_SHARED != 0 && protection & PROT_WRITE != 0 {
            // MAP_SHARED writable needs writeback and page-cache coherence.
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if !offset.is_multiple_of(PAGE) {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if fd < 0 {
            return Err(KernelError::Abi(Errno::EBADF));
        }
    }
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
    let slot = crate::process::current_resource_slot().ok_or(KernelError::WouldBlock)?;

    // Resolve the file before taking the process lock where possible. The
    // returned inode stays alive through the mapping operation.
    let file = if anonymous {
        None
    } else {
        let inode = crate::vfs::fd_inode(slot, fd as u64)?;
        if inode.file_type() != FileType::File {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let id = inode.cache_id().ok_or(KernelError::Abi(Errno::EINVAL))?;
        if offset >= inode.size() {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        offset
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        Some((inode, id))
    };

    let table = PROCESSES.lock();
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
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
    let vma = match &file {
        Some((_, id)) => Vma::file(start, end, protection as u8, *id, offset),
        None => Vma::anon(start, end, protection as u8),
    };
    with_table(index, |vmas| vmas.insert(vma)).ok_or(KernelError::WouldBlock)??;

    if let Some((inode, id)) = &file {
        // Register even for PROT_NONE: a later mprotect needs the inode to
        // materialize file pages.
        crate::page_cache::register_inode(*id, inode);
    }

    if protection != 0 {
        let result = match &file {
            Some((inode, id)) => materialize_file(root, start, end, offset, *id, inode, protection),
            None => crate::user::map_anon(root, start, end)
                .ok_or(KernelError::NoMemory)
                .and_then(|()| {
                    user_space::protect_user_range(
                        &mut IdentityPageMemory,
                        root,
                        start,
                        end,
                        page_flags(protection),
                    )
                }),
        };
        if let Err(error) = result {
            rollback_mapping(index, root, start, end);
            return Err(error);
        }
        user_space::flush_tlb_range(start, end);
    }
    Ok(start)
}

/// Copy `[start, end)` from the page cache into private user frames.
fn materialize_file(
    root: kernel_core::mem::Frame,
    start: u64,
    end: u64,
    file_offset: u64,
    id: (u64, u64),
    inode: &kernel_fs::vfs::InodeRef,
    protection: u64,
) -> KernelResult<()> {
    let flags = page_flags(protection);
    let mut page = start;
    let mut offset = file_offset;
    while page < end {
        let file_page = offset / PAGE;
        let data = crate::page_cache::read_page(id, inode, file_page)?;
        if crate::user::map_page_bytes(root, page, &data, flags).is_none() {
            return Err(KernelError::NoMemory);
        }
        page += PAGE;
        offset = offset
            .checked_add(PAGE)
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(())
}

/// Release a partially materialized mapping after a failure.
fn rollback_mapping(index: usize, root: kernel_core::mem::Frame, start: u64, end: u64) {
    let _ = crate::init::with_frames(|frames| {
        let mut frames = &mut *frames;
        user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames, root, start, end)
    });
    let _ = with_table(index, |vmas| vmas.remove_range(start, end));
    user_space::flush_tlb_range(start, end);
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
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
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
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let root = process.root;

    // A VMA that was created with PROT_NONE has no frames. Materialize each
    // page with the new permissions before updating the VMA and the existing
    // PTEs; a file VMA reads its contents through the page cache, an anon VMA
    // gets a zero page.
    if protection != 0 {
        let flags = page_flags(protection);
        let mut page = address;
        while page < end {
            let vma = with_table(index, |vmas| vma_at(vmas, page))
                .ok_or(KernelError::WouldBlock)?
                .ok_or(KernelError::NoMemory)?;
            if vma.prot == 0 {
                match (vma.kind, vma.file) {
                    (VmaKind::File, Some(id)) => {
                        let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
                        let file_page = vma
                            .file_offset
                            .checked_add(page - vma.start)
                            .ok_or(KernelError::InvalidArgument)?
                            / PAGE;
                        let data = crate::page_cache::read_page(id, &inode, file_page)?;
                        crate::user::map_page_bytes(root, page, &data, flags)
                            .ok_or(KernelError::NoMemory)?;
                    }
                    _ => {
                        crate::user::map_zero_page(root, page, flags)
                            .ok_or(KernelError::NoMemory)?;
                    }
                }
            }
            page += PAGE;
        }
    }
    with_table(index, |vmas| {
        vmas.protect_range(address, end, protection as u8)
    })
    .ok_or(KernelError::WouldBlock)??;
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

/// Return the VMA covering `addr`, if any.
fn vma_at(vmas: &VmaTable, addr: u64) -> Option<Vma> {
    vmas.as_slice()
        .iter()
        .flatten()
        .find(|vma| vma.start <= addr && addr < vma.end)
        .copied()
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
