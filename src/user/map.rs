//! Page-table mapping helpers for the low and high user windows.
//!
//! The low-level mappers live outside `user.rs` to keep the ELF loader and
//! stack builder focused and within the file-size limit. Every failure is
//! reported as `None`/`ElfError::NoMemory`: frame exhaustion never panics.

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags, PhysAddr};
use kernel_core::paging::{
    FrameSource, IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory,
};
use kernel_core::user_space::{self, USER_HIGH_BASE};
use kernel_libs::elf::ElfError;

use super::{USER_HIGH_STACK_BOTTOM, USER_RW, USER_STACK_BOTTOM};

/// Map a zero-filled anonymous region into an existing user address space.
///
/// `start` and `end` must be 4 KiB-aligned, `start < end`, and the range must
/// fit inside the low window (`USER_BASE..USER_STACK_BOTTOM`) or inside the
/// high mapping area (`USER_HIGH_BASE..USER_HIGH_STACK_BOTTOM`). The broad high
/// acceptance keeps the loader free to materialize the main image and the
/// interpreter there; the `mmap` syscall itself only allocates anonymous
/// mappings from `USER_HIGH_MMAP_FLOOR..USER_HIGH_MMAP_TOP` because the VMA
/// placement picks the address. Every page gets a fresh zeroed frame mapped
/// RW|USER and NX. Returns `None` for an invalid range or when memory is
/// exhausted; pages already mapped by this call are released before returning.
pub fn map_anon(root: Frame, start: u64, end: u64) -> Option<()> {
    let page = PAGE_SIZE as u64;
    let low = start >= USER_BASE && end <= USER_STACK_BOTTOM;
    let high = start >= USER_HIGH_BASE && end <= USER_HIGH_STACK_BOTTOM;
    if !start.is_multiple_of(page) || !end.is_multiple_of(page) || start >= end || !(low || high) {
        return None;
    }

    crate::init::with_frames(|frames| {
        let mut address = start;
        let mut failed = false;
        {
            let mut builder =
                PageTableBuilder::with_root(IdentityPageMemory, &mut *frames, root).ok()?;
            while address < end {
                let Some(frame) = builder.frames_mut().alloc_frame() else {
                    failed = true;
                    break;
                };
                // SAFETY: the frame was just allocated from the identity-mapped
                // frame allocator and is dedicated to this mapping; no other
                // reference to it exists yet.
                unsafe {
                    core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
                }
                if map_page(&mut builder, address, frame.start(), USER_RW).is_err() {
                    builder.frames_mut().free_frame(frame);
                    failed = true;
                    break;
                }
                address += page;
            }
        }
        if failed {
            let mut frames = &mut *frames;
            let _ = user_space::unmap_user_range(
                &mut IdentityPageMemory,
                &mut frames,
                root,
                start,
                address,
            );
            return None;
        }
        Some(())
    })
}

/// Map one 4 KiB page with caller-provided contents and permissions.
///
/// Used by file-backed mappings: the page cache supplies exactly one page and
/// the kernel materializes a private copy in a fresh frame. Returns `None` for
/// an invalid page, a short buffer, a non-user mapping or memory exhaustion.
/// The caller's VMA policy restricts user W+X to anonymous private mappings.
pub fn map_page_bytes(root: Frame, page: u64, bytes: &[u8], flags: PageFlags) -> Option<()> {
    (map_pages_bytes(root, page, &[bytes], flags) == Some(1)).then_some(())
}

/// Map a contiguous run of 4 KiB pages with caller-provided contents.
///
/// Used by demand paging read-ahead: one frame-allocator lock and one
/// `PageTableBuilder` serve the whole run. Returns the number of pages mapped;
/// a run is stopped at the first allocation or mapping failure. `None` means
/// the arguments were invalid before any page was mapped.
pub fn map_pages_bytes(
    root: Frame,
    start_page: u64,
    pages: &[&[u8]],
    flags: PageFlags,
) -> Option<usize> {
    if !start_page.is_multiple_of(PAGE_SIZE as u64)
        || !flags.contains(PageFlags::USER)
        || pages.iter().any(|bytes| bytes.len() != PAGE_SIZE)
    {
        return None;
    }
    if pages.is_empty() {
        return Some(0);
    }
    // Validate the whole range before touching page tables.
    let last = (pages.len() as u64)
        .checked_sub(1)?
        .checked_mul(PAGE_SIZE as u64)?;
    start_page.checked_add(last)?;
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root).ok()?;
        let mut mapped = 0usize;
        for (index, bytes) in pages.iter().enumerate() {
            let page = start_page.checked_add((index as u64).checked_mul(PAGE_SIZE as u64)?)?;
            let Some(frame) = builder.frames_mut().alloc_frame() else {
                break;
            };
            // SAFETY: the frame was just allocated from the identity-mapped
            // frame allocator and is dedicated to this mapping. `bytes` is a
            // valid 4 KiB kernel buffer and the two ranges are distinct. The
            // previous helper had the same invariant; spreading the copy over
            // a run only amortizes the page-table setup, it adds no aliasing.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    frame.start().get() as *mut u8,
                    PAGE_SIZE,
                );
            }
            if map_page(&mut builder, page, frame.start(), flags).is_err() {
                builder.frames_mut().free_frame(frame);
                break;
            }
            mapped += 1;
        }
        Some(mapped)
    })
}

/// Map one existing physical page at `page` with explicit permissions.
///
/// Used by shared file mappings: the page cache owns the physical page and
/// keeps it alive through a pin. The caller must have pinned the page and must
/// include [`PageFlags::SHARED`] in `flags` so unmap paths know not to free it.
/// Shared pages keep the W^X restriction.
pub fn map_page_phys(root: Frame, page: u64, physical: u64, flags: PageFlags) -> Option<()> {
    if !page.is_multiple_of(PAGE_SIZE as u64)
        || !physical.is_multiple_of(PAGE_SIZE as u64)
        || flags.is_wx()
        || !flags.contains(PageFlags::USER)
        || !flags.contains(PageFlags::SHARED)
    {
        return None;
    }
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root).ok()?;
        map_page(&mut builder, page, PhysAddr::new(physical), flags).ok()?;
        Some(())
    })
}

/// Map one zero-filled 4 KiB page with explicit permissions.
///
/// Used when a `PROT_NONE` anonymous VMA is materialized by `mprotect`.
pub fn map_zero_page(root: Frame, page: u64, flags: PageFlags) -> Option<()> {
    if !page.is_multiple_of(PAGE_SIZE as u64) || !flags.contains(PageFlags::USER) {
        return None;
    }
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root).ok()?;
        let frame = builder.frames_mut().alloc_frame()?;
        // SAFETY: the frame was just allocated from the identity-mapped frame
        // allocator and is dedicated to this mapping.
        unsafe {
            core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
        }
        map_page(&mut builder, page, frame.start(), flags).ok()?;
        Some(())
    })
}

/// Out-of-line page mapping for the user windows.
///
/// This is a stack-light equivalent of `PageTableBuilder::map`: it walks the
/// same tables through [`PageTableMemory`] and [`FrameSource`], but zeroes a
/// fresh table entry by entry instead of materializing `PageTable::new()`.
/// The loader runs on the 16 KiB child kernel stack, and several inlined 4 KiB
/// aligned temporaries would overflow it. The dynamic loader in
/// [`crate::dynamic`] reuses it for both user regions.
#[inline(never)]
pub(crate) fn map_page<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    page: u64,
    phys: PhysAddr,
    flags: PageFlags,
) -> Result<(), ElfError> {
    if (flags.is_wx() && !flags.contains(PageFlags::USER))
        || !page.is_multiple_of(PAGE_SIZE as u64)
        || !phys.get().is_multiple_of(PAGE_SIZE as u64)
    {
        return Err(ElfError::InvalidSegment { index: 0 });
    }

    let pml4 = ((page >> 39) & 0x1ff) as usize;
    let pdpt = ((page >> 30) & 0x1ff) as usize;
    let pd = ((page >> 21) & 0x1ff) as usize;
    let pt = ((page >> 12) & 0x1ff) as usize;

    let root = builder.root();
    let pdpt_frame = next_table(builder, root, pml4, flags)?;
    let pd_frame = next_table(builder, pdpt_frame, pdpt, flags)?;
    let pt_frame = next_table(builder, pd_frame, pd, flags)?;

    let entry = PageTableEntry::from_bits(phys.get() | leaf_bits(flags));
    let slot = builder
        .memory_mut()
        .table_mut(pt_frame)
        .entries
        .get_mut(pt)
        .ok_or(ElfError::Overflow)?;
    if slot.is_present() && slot.is_huge() {
        return Err(ElfError::InvalidSegment { index: 0 });
    }
    *slot = entry;
    Ok(())
}

/// Return the next-level table, allocating and zeroing it when absent.
#[inline(never)]
fn next_table<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    parent: Frame,
    index: usize,
    flags: PageFlags,
) -> Result<Frame, ElfError> {
    let entry = builder
        .memory()
        .table(parent)
        .entries
        .get(index)
        .copied()
        .ok_or(ElfError::Overflow)?;
    if entry.is_present() {
        if entry.is_huge() {
            return Err(ElfError::InvalidSegment { index: 0 });
        }
        let mut bits = entry.bits() | PageTableEntry::PRESENT | PageTableEntry::WRITABLE;
        if flags.contains(PageFlags::USER) {
            bits |= PageTableEntry::USER;
        }
        builder.memory_mut().table_mut(parent).entries[index] = PageTableEntry::from_bits(bits);
        return Ok(Frame(entry.address()));
    }

    let frame = builder
        .frames_mut()
        .alloc_frame()
        .ok_or(ElfError::NoMemory)?;
    // Zero entry by entry: `PageTable::new()` is a 4 KiB value that debug
    // builds may materialize on the stack.
    for slot in builder.memory_mut().table_mut(frame).entries.iter_mut() {
        *slot = PageTableEntry::new();
    }
    let mut bits = frame.start().get() | PageTableEntry::PRESENT | PageTableEntry::WRITABLE;
    if flags.contains(PageFlags::USER) {
        bits |= PageTableEntry::USER;
    }
    builder.memory_mut().table_mut(parent).entries[index] = PageTableEntry::from_bits(bits);
    Ok(frame)
}

fn leaf_bits(flags: PageFlags) -> u64 {
    let mut bits = PageTableEntry::PRESENT;
    if flags.contains(PageFlags::WRITE) {
        bits |= PageTableEntry::WRITABLE;
    }
    if flags.contains(PageFlags::USER) {
        bits |= PageTableEntry::USER;
    }
    if flags.contains(PageFlags::GLOBAL) {
        bits |= PageTableEntry::GLOBAL;
    }
    if flags.contains(PageFlags::SHARED) {
        bits |= PageTableEntry::SOFTWARE_SHARED;
    }
    if flags.contains(PageFlags::CACHE_DISABLE) {
        bits |= PageTableEntry::CACHE_DISABLE;
    }
    if flags.contains(PageFlags::WRITE_COMBINE) {
        bits |= PageTableEntry::WRITE_THROUGH;
    }
    if !flags.contains(PageFlags::EXEC) {
        bits |= PageTableEntry::NO_EXECUTE;
    }
    bits
}
