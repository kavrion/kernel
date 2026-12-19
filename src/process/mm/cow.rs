//! Copy-on-write address-space cloning, fault handling and teardown.
//!
//! A `fork` shares every private user page between parent and child by
//! clearing `WRITABLE` in both PTEs and setting two software bits:
//! [`COW_PAGE`] marks the leaf as copy-on-write and [`COW_WRITE`] remembers that
//! the mapping had write permission. A small per-frame reference table tracks
//! how many processes map each shared frame. The first write fault (or a
//! kernel copy into the range) allocates a private copy for the faulting
//! process; if it is the last owner the leaf is simply made writable again.
//! Unmap, `mprotect`, `mremap`, exit and wait all go through the helpers here
//! so the reference counts stay balanced.
//!
//! Page-cache and device leaves carry `SOFTWARE_SHARED` and keep their
//! existing pin/token accounting; they are cloned verbatim and never get a COW
//! reference. The low supervisor identity leaves are shared with the kernel
//! and are also copied verbatim.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::frame::{BitmapFrameAllocator, MAX_FRAMES};
use kernel_core::mem::Frame;
use kernel_core::paging::{FrameMemory, IdentityPageMemory, PageTableEntry, PageTableMemory};
use kernel_core::sync::SpinLock;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};

use super::super::MAX_PROCESSES;
use super::MEM_LOCK;
use super::PAGE;

/// Software PTE bit marking a private page shared between processes.
///
/// x86_64 leaves bits 9..11 available to software; bit 9 is
/// `PageTableEntry::SOFTWARE_SHARED` (page cache/device pages), so bit 10 is
/// used for COW pages.
pub(super) const COW_PAGE: u64 = 1 << 10;
/// Software PTE bit remembering that a COW page was writable.
pub(super) const COW_WRITE: u64 = 1 << 11;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

const PML4_SLOT: usize = 0;
const LOW_PDPT_SLOT: usize = ((USER_BASE >> 30) & 0x1ff) as usize;
const LOW_FIRST_PD: usize = ((USER_BASE >> 21) & 0x1ff) as usize;
const LOW_LAST_PD: usize = (((USER_LIMIT - 1) >> 21) & 0x1ff) as usize;
const HIGH_FIRST_PDPT: usize = ((USER_HIGH_BASE >> 30) & 0x1ff) as usize;
const HIGH_LAST_PDPT: usize = (((USER_HIGH_LIMIT - 1) >> 30) & 0x1ff) as usize;
const HIGH_FIRST_PD: usize = ((USER_HIGH_BASE >> 21) & 0x1ff) as usize;
const HIGH_LAST_PD: usize = (((USER_HIGH_LIMIT - 1) >> 21) & 0x1ff) as usize;

/// Reference count per physical frame when the frame carries a COW leaf.
///
/// `0` means the frame is not COW-tracked (normal single-owner leaf, page
/// cache page or device page). Values `1..` count how many live user PTEs map
/// the shared frame. A frame with two owners starts at `2`; releasing one drops
/// it to `1`, and the last owner frees it at `0`.
static COW_REFS: [AtomicU16; MAX_FRAMES] = [const { AtomicU16::new(0) }; MAX_FRAMES];

/// Roots that may contain COW-marked leaves.
///
/// Only these roots are walked when `execve` replaces the current address
/// space, which keeps host tests with synthetic root frame numbers from
/// dereferencing fake page tables.
static COW_ROOTS: SpinLock<[u64; MAX_PROCESSES]> = SpinLock::new([0; MAX_PROCESSES]);

fn cow_refs(frame: Frame) -> u16 {
    let number = frame.number();
    if number >= MAX_FRAMES as u64 {
        return 0;
    }
    COW_REFS[number as usize].load(Ordering::Acquire)
}

fn set_cow_refs(frame: Frame, value: u16) {
    let number = frame.number();
    if number >= MAX_FRAMES as u64 {
        return;
    }
    COW_REFS[number as usize].store(value, Ordering::Release);
}

fn increment_share(frame: Frame) {
    let number = frame.number();
    if number >= MAX_FRAMES as u64 {
        return;
    }
    let slot = &COW_REFS[number as usize];
    let mut current = slot.load(Ordering::Acquire);
    loop {
        let next = if current == 0 {
            2
        } else {
            current.saturating_add(1)
        };
        match slot.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

fn register_cow_root(root: Frame) {
    let value = root.start().get();
    if value == 0 {
        return;
    }
    let mut roots = COW_ROOTS.lock();
    if roots.contains(&value) {
        return;
    }
    if let Some(entry) = roots.iter_mut().find(|entry| **entry == 0) {
        *entry = value;
    }
}

fn unregister_cow_root(root: Frame) {
    let value = root.start().get();
    if value == 0 {
        return;
    }
    let mut roots = COW_ROOTS.lock();
    for entry in roots.iter_mut() {
        if *entry == value {
            *entry = 0;
        }
    }
}

fn root_is_registered(root: Frame) -> bool {
    let value = root.start().get();
    value != 0 && COW_ROOTS.lock().contains(&value)
}

fn alloc_owned(frames: &mut BitmapFrameAllocator, owned: &mut Vec<Frame>) -> KernelResult<Frame> {
    owned.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
    let frame = frames.alloc_frame().ok_or(KernelError::NoMemory)?;
    owned.push(frame);
    Ok(frame)
}

fn copy_table(memory: &mut IdentityPageMemory, source: Frame, destination: Frame) {
    let mut index = 0usize;
    while index < 512 {
        memory.table_mut(destination).entries[index] = memory.table(source).entries[index];
        index += 1;
    }
}

fn repoint(entry: PageTableEntry, frame: Frame) -> PageTableEntry {
    PageTableEntry::from_bits((entry.bits() & !ADDRESS_MASK) | frame.start().get())
}

fn clone_pd_window(
    memory: &mut IdentityPageMemory,
    frames: &mut BitmapFrameAllocator,
    owned: &mut Vec<Frame>,
    parent_pd: Frame,
    new_pd: Frame,
    first: usize,
    last: usize,
) -> KernelResult<()> {
    for index in first..=last {
        let entry = memory.table(parent_pd).entries[index];
        if !entry.is_present() {
            continue;
        }
        if entry.is_huge() {
            return Err(KernelError::NotSupported);
        }
        let parent_pt = Frame(entry.address());
        let new_pt = alloc_owned(&mut *frames, owned)?;
        copy_table(memory, parent_pt, new_pt);
        memory.table_mut(new_pd).entries[index] = repoint(entry, new_pt);
    }
    Ok(())
}

fn mark_cow_entry(entry: PageTableEntry) -> PageTableEntry {
    let frame = Frame(entry.address());
    increment_share(frame);
    let writable = entry.is_writable() || entry.bits() & COW_WRITE != 0;
    let mut bits = entry.bits() & !PageTableEntry::WRITABLE;
    bits |= COW_PAGE;
    if writable {
        bits |= COW_WRITE;
    } else {
        bits &= !COW_WRITE;
    }
    PageTableEntry::from_bits(bits)
}

fn apply_cow_pd_window(
    memory: &mut IdentityPageMemory,
    parent_pd: Frame,
    new_pd: Frame,
    first: usize,
    last: usize,
    high: bool,
) {
    for index in first..=last {
        let parent_entry = memory.table(parent_pd).entries[index];
        if !parent_entry.is_present() || parent_entry.is_huge() {
            continue;
        }
        let new_entry = memory.table(new_pd).entries[index];
        if !new_entry.is_present() || new_entry.is_huge() {
            continue;
        }
        let parent_pt = Frame(parent_entry.address());
        let new_pt = Frame(new_entry.address());
        let mut slot = 0usize;
        while slot < 512 {
            let leaf = memory.table(parent_pt).entries[slot];
            if leaf.is_present() && !leaf.is_huge() && !leaf.is_shared() && (high || leaf.is_user())
            {
                let marked = mark_cow_entry(leaf);
                memory.table_mut(parent_pt).entries[slot] = marked;
                memory.table_mut(new_pt).entries[slot] = marked;
            }
            slot += 1;
        }
    }
}

/// Clone `parent_root` sharing private user pages copy-on-write with the
/// child.
///
/// Page-table structure is duplicated first (so an allocation failure rolls
/// back cleanly without touching the parent); once the structure exists the
/// private leaves of both trees are marked COW and the frame reference counts
/// are incremented.
pub(crate) fn clone_address_space_cow(parent_root: Frame) -> KernelResult<Frame> {
    if parent_root.start().get() == 0 {
        return Err(KernelError::InvalidArgument);
    }
    crate::init::with_frames(|allocator| {
        let frames = allocator;
        let mut memory = IdentityPageMemory;
        let mut owned: Vec<Frame> = Vec::new();
        let result = (|| -> KernelResult<Frame> {
            let parent_pml4 = memory.table(parent_root).entries[PML4_SLOT];
            if !parent_pml4.is_present() {
                return Err(KernelError::NotFound);
            }
            if parent_pml4.is_huge() {
                return Err(KernelError::NotSupported);
            }
            let parent_pdpt = Frame(parent_pml4.address());
            let new_root = alloc_owned(&mut *frames, &mut owned)?;
            copy_table(&mut memory, parent_root, new_root);
            let new_pdpt = alloc_owned(&mut *frames, &mut owned)?;
            copy_table(&mut memory, parent_pdpt, new_pdpt);

            let parent_low = memory.table(parent_pdpt).entries[LOW_PDPT_SLOT];
            if !parent_low.is_present() {
                return Err(KernelError::NotFound);
            }
            if parent_low.is_huge() {
                return Err(KernelError::NotSupported);
            }
            let parent_low_pd = Frame(parent_low.address());
            let new_low_pd = alloc_owned(&mut *frames, &mut owned)?;
            copy_table(&mut memory, parent_low_pd, new_low_pd);
            clone_pd_window(
                &mut memory,
                &mut *frames,
                &mut owned,
                parent_low_pd,
                new_low_pd,
                LOW_FIRST_PD,
                LOW_LAST_PD,
            )?;
            memory.table_mut(new_pdpt).entries[LOW_PDPT_SLOT] = repoint(parent_low, new_low_pd);

            for slot in HIGH_FIRST_PDPT..=HIGH_LAST_PDPT {
                let parent_high = memory.table(parent_pdpt).entries[slot];
                if !parent_high.is_present() {
                    continue;
                }
                if parent_high.is_huge() {
                    return Err(KernelError::NotSupported);
                }
                let parent_high_pd = Frame(parent_high.address());
                let new_high_pd = alloc_owned(&mut *frames, &mut owned)?;
                copy_table(&mut memory, parent_high_pd, new_high_pd);
                clone_pd_window(
                    &mut memory,
                    &mut *frames,
                    &mut owned,
                    parent_high_pd,
                    new_high_pd,
                    HIGH_FIRST_PD,
                    HIGH_LAST_PD,
                )?;
                memory.table_mut(new_pdpt).entries[slot] = repoint(parent_high, new_high_pd);
            }
            memory.table_mut(new_root).entries[PML4_SLOT] = repoint(parent_pml4, new_pdpt);

            apply_cow_pd_window(
                &mut memory,
                parent_low_pd,
                new_low_pd,
                LOW_FIRST_PD,
                LOW_LAST_PD,
                false,
            );
            for slot in HIGH_FIRST_PDPT..=HIGH_LAST_PDPT {
                let parent_high = memory.table(parent_pdpt).entries[slot];
                if !parent_high.is_present() || parent_high.is_huge() {
                    continue;
                }
                let new_high = memory.table(new_pdpt).entries[slot];
                if !new_high.is_present() || new_high.is_huge() {
                    continue;
                }
                apply_cow_pd_window(
                    &mut memory,
                    Frame(parent_high.address()),
                    Frame(new_high.address()),
                    HIGH_FIRST_PD,
                    HIGH_LAST_PD,
                    true,
                );
            }
            Ok(new_root)
        })();
        match result {
            Ok(root) => {
                register_cow_root(parent_root);
                register_cow_root(root);
                Ok(root)
            }
            Err(error) => {
                for frame in owned.iter().rev() {
                    frames.free_frame(*frame);
                }
                Err(error)
            }
        }
    })
}

fn release_cow_frame(frames: &mut BitmapFrameAllocator, frame: Frame) {
    let refs = cow_refs(frame);
    if refs == 0 {
        return;
    }
    if refs <= 1 {
        set_cow_refs(frame, 0);
        frames.free_frame(frame);
    } else {
        set_cow_refs(frame, refs - 1);
    }
}

fn release_pd_window(
    memory: &mut IdentityPageMemory,
    frames: &mut BitmapFrameAllocator,
    pd: Frame,
    first: usize,
    last: usize,
) {
    for index in first..=last {
        let pd_entry = memory.table(pd).entries[index];
        if !pd_entry.is_present() || pd_entry.is_huge() {
            continue;
        }
        let pt = Frame(pd_entry.address());
        let mut slot = 0usize;
        while slot < 512 {
            let leaf = memory.table(pt).entries[slot];
            if leaf.is_present() && leaf.bits() & COW_PAGE != 0 {
                memory.table_mut(pt).entries[slot] = PageTableEntry::new();
                release_cow_frame(&mut *frames, Frame(leaf.address()));
            }
            slot += 1;
        }
    }
}

/// Release every COW reference held by `root` without destroying its page
/// tables. Used by `execve` before it hands the old root to the generic
/// destructor, and by [`destroy_address_space_cow`].
fn release_root_cow_refs_locked(root: Frame) {
    if root.start().get() == 0 {
        return;
    }
    crate::init::with_frames(|frames| {
        let mut memory = IdentityPageMemory;
        let pml4 = memory.table(root).entries[PML4_SLOT];
        if !pml4.is_present() || pml4.is_huge() {
            return;
        }
        let pdpt = Frame(pml4.address());
        let low = memory.table(pdpt).entries[LOW_PDPT_SLOT];
        if low.is_present() && !low.is_huge() {
            release_pd_window(
                &mut memory,
                &mut *frames,
                Frame(low.address()),
                LOW_FIRST_PD,
                LOW_LAST_PD,
            );
        }
        for slot in HIGH_FIRST_PDPT..=HIGH_LAST_PDPT {
            let high = memory.table(pdpt).entries[slot];
            if high.is_present() && !high.is_huge() {
                release_pd_window(
                    &mut memory,
                    &mut *frames,
                    Frame(high.address()),
                    HIGH_FIRST_PD,
                    HIGH_LAST_PD,
                );
            }
        }
    });
}

/// Release COW references before `execve` destroys the old address space.
///
/// The caller holds `MEM_LOCK` (the exec path keeps it across the root swap).
/// Unregistered roots are synthetic test roots and are left untouched.
pub(crate) fn release_root_for_exec(root: Frame) {
    if root.start().get() == 0 || !root_is_registered(root) {
        return;
    }
    release_root_cow_refs_locked(root);
    unregister_cow_root(root);
}

/// Destroy an address space that may contain COW-shared leaves.
///
/// COW leaves release their frame reference (freeing the frame on the last
/// owner) before the generic destructor releases the remaining private leaves
/// and page tables. The caller must not be running on `root`.
pub(crate) fn destroy_address_space_cow(root: Frame) {
    if root.start().get() == 0 {
        return;
    }
    {
        let _mem = MEM_LOCK.lock();
        let registered = root_is_registered(root);
        if registered {
            release_root_cow_refs_locked(root);
            unregister_cow_root(root);
        } else {
            // A root can have COW leaves even if the registry filled up; walk
            // anyway once it is a real page table. Synthetic test roots never
            // reach the destroy path with a non-zero frame.
            release_root_cow_refs_locked(root);
        }
    }
    crate::init::destroy_address_space(root);
}

/// Unmap `[start, end)` releasing COW references before the generic unmap frees
/// the remaining private frames.
///
/// Callers hold `MEM_LOCK`. Page ranges are page aligned and inside one user
/// region, as required by [`kernel_core::user_space::unmap_user_range`].
pub(crate) fn unmap_user_range_cow(root: Frame, start: u64, end: u64) -> KernelResult<()> {
    if start >= end {
        return Ok(());
    }
    if root.start().get() == 0 {
        return Err(KernelError::InvalidArgument);
    }
    crate::init::with_frames(|frames| {
        let mut memory = IdentityPageMemory;
        let mut page = start;
        while page < end {
            if let Some((pt, index, entry)) = leaf_slot(&memory, root, page)?
                && entry.bits() & COW_PAGE != 0
            {
                memory.table_mut(pt).entries[index] = PageTableEntry::new();
                release_cow_frame(&mut *frames, Frame(entry.address()));
            }
            page = page.checked_add(PAGE).ok_or(KernelError::InvalidArgument)?;
        }
        let mut frames_ref = &mut *frames;
        user_space::unmap_user_range(&mut IdentityPageMemory, &mut frames_ref, root, start, end)
    })
}

/// Break a COW write fault on `page`, allocating a private copy when the frame
/// is still shared. The caller holds `MEM_LOCK`; the caller flushes the TLB.
pub(super) fn break_cow_page_locked(root: Frame, page: u64) -> bool {
    if root.start().get() == 0 {
        return false;
    }
    crate::init::with_frames(|frames| {
        let mut memory = IdentityPageMemory;
        let Ok(Some((pt, index, entry))) = leaf_slot(&memory, root, page) else {
            return false;
        };
        if entry.bits() & COW_PAGE == 0 || entry.bits() & COW_WRITE == 0 {
            return false;
        }
        let frame = Frame(entry.address());
        let refs = cow_refs(frame);
        if refs == 0 {
            return false;
        }
        let writable_bits = (entry.bits() & !(COW_PAGE | COW_WRITE)) | PageTableEntry::WRITABLE;
        if refs == 1 {
            memory.table_mut(pt).entries[index] = PageTableEntry::from_bits(writable_bits);
            set_cow_refs(frame, 0);
            return true;
        }
        let Some(copy) = frames.alloc_frame() else {
            return false;
        };
        memory.copy_frame(frame, copy);
        let replacement = (writable_bits & !ADDRESS_MASK) | copy.start().get();
        memory.table_mut(pt).entries[index] = PageTableEntry::from_bits(replacement);
        set_cow_refs(frame, refs - 1);
        true
    })
}

/// Whether `page` already has a writable present leaf.
pub(super) fn page_writable(root: Frame, page: u64) -> bool {
    if root.start().get() == 0 {
        return false;
    }
    let memory = IdentityPageMemory;
    matches!(
        leaf_slot(&memory, root, page),
        Ok(Some((_, _, entry))) if entry.is_present() && entry.is_writable()
    )
}

/// Keep COW-protected leaves read-only after `mprotect` while recording the
/// new write intent in [`COW_WRITE`].
///
/// The caller holds `MEM_LOCK` and already applied `protect_user_range`.
pub(super) fn adjust_cow_protection(root: Frame, start: u64, end: u64, protection: u64) {
    if root.start().get() == 0 {
        return;
    }
    let mut memory = IdentityPageMemory;
    let writable = protection & (1 << 1) != 0;
    let mut page = start;
    while page < end {
        if let Ok(Some((pt, index, entry))) = leaf_slot(&memory, root, page)
            && entry.bits() & COW_PAGE != 0
        {
            let mut bits = entry.bits() & !PageTableEntry::WRITABLE;
            if writable {
                bits |= COW_WRITE;
            } else {
                bits &= !COW_WRITE;
            }
            memory.table_mut(pt).entries[index] = PageTableEntry::from_bits(bits);
        }
        match page.checked_add(PAGE) {
            Some(next) => page = next,
            None => break,
        }
    }
}

fn leaf_slot(
    memory: &IdentityPageMemory,
    root: Frame,
    address: u64,
) -> KernelResult<Option<(Frame, usize, PageTableEntry)>> {
    let pml4 = memory
        .table(root)
        .entries
        .get(((address >> 39) & 0x1ff) as usize)
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    if !pml4.is_present() {
        return Ok(None);
    }
    if pml4.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pdpt = memory
        .table(Frame(pml4.address()))
        .entries
        .get(((address >> 30) & 0x1ff) as usize)
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    if !pdpt.is_present() {
        return Ok(None);
    }
    if pdpt.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pd = memory
        .table(Frame(pdpt.address()))
        .entries
        .get(((address >> 21) & 0x1ff) as usize)
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    if !pd.is_present() {
        return Ok(None);
    }
    if pd.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pt = Frame(pd.address());
    let index = ((address >> 12) & 0x1ff) as usize;
    let entry = memory
        .table(pt)
        .entries
        .get(index)
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    if !entry.is_present() {
        return Ok(None);
    }
    Ok(Some((pt, index, entry)))
}

/// Absolute-level helper kept for tests: check whether a PTE software COW bit
/// is present.
#[cfg(test)]
pub(super) fn has_cow_bit(entry: PageTableEntry) -> bool {
    entry.bits() & COW_PAGE != 0
}

#[cfg(test)]
#[path = "cow_tests.rs"]
mod tests;
