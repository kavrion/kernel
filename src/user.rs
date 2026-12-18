//! L0 userland loading: cpio initramfs + ELF64 + user page mapping.
//!
//! The initramfs contains the static ELF programs (`init` and `bin/echo`).
//! Images are mapped at their linked addresses inside the fixed user window
//! `0x0040_0000..0x0080_0000`, a four-page initial stack is placed at the top
//! of the window, and execution enters ring 3 through the native `syscall`
//! instruction.
//!
//! The loader also builds the SysV x86_64 initial stack (argc/argv/envp/auxv
//! plus the strings) so `execve` can hand a normal userland ABI to the new
//! image.
//!
//! High-region layout (all windows 4 KiB aligned):
//!
//! ```text
//! USER_HIGH_BASE          interpreter window start (ld.so)
//! USER_HIGH_INTERP_LIMIT  interpreter window end (8 MiB)
//! USER_HIGH_MAIN_BASE     large ET_DYN main start (+16 MiB)
//! USER_HIGH_MAIN_LIMIT    large ET_DYN main end (+80 MiB)
//! USER_HIGH_MMAP_FLOOR    anonymous mmap floor (= main limit)
//! USER_HIGH_MMAP_TOP      anonymous mmap ceiling (guard page below stack)
//! USER_HIGH_STACK_BOTTOM  8 MiB dynamic stack reserve start
//! USER_HIGH_STACK_TOP     stack top (= USER_HIGH_LIMIT)
//! ```

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags, PhysAddr};
use kernel_core::paging::{
    FrameSource, IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory,
};
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_libs::cpio;
use kernel_libs::elf::{Elf64Header, ElfError, SegmentSink};

/// Address one past the top of the user stack window.
pub const USER_STACK_TOP: u64 = USER_LIMIT;
/// Number of 4 KiB pages mapped for the initial user stack.
pub const USER_STACK_PAGES: u64 = 4;
/// Size in bytes of the initial user stack (16 KiB).
pub const USER_STACK_SIZE: u64 = USER_STACK_PAGES * PAGE_SIZE as u64;
/// Lowest address of the initial user stack.
pub const USER_STACK_BOTTOM: u64 = USER_LIMIT - USER_STACK_SIZE;
/// Size of the dynamic stack reserved at the top of the high region.
pub const USER_HIGH_STACK_SIZE: u64 = 8 * 1024 * 1024;
/// One past the top of the high stack reserve.
pub const USER_HIGH_STACK_TOP: u64 = USER_HIGH_LIMIT;
/// Lowest address of the high stack reserve.
pub const USER_HIGH_STACK_BOTTOM: u64 = USER_HIGH_LIMIT - USER_HIGH_STACK_SIZE;
/// One past the top of the interpreter window.
///
/// The dynamic interpreter (`ld.so`) is biased to [`USER_HIGH_BASE`] and must
/// stay below this limit, which is also the maximum interpreter file size.
pub const USER_HIGH_INTERP_LIMIT: u64 = USER_HIGH_BASE + 8 * 1024 * 1024;
/// Base of the high main-image window.
///
/// A large `ET_DYN` image that does not fit in the 4 MiB low window is biased
/// here so its lowest `PT_LOAD` starts at this page. The low brk (and therefore
/// `malloc`) stays at [`USER_BASE`].
pub const USER_HIGH_MAIN_BASE: u64 = USER_HIGH_BASE + 16 * 1024 * 1024;
/// One past the top of the high main-image window.
///
/// Large PIE binaries need room for their LOAD segments: Hyprland's main image
/// is ~16.5 MiB and Mesa-based tools keep growing. The 64 MiB window stays
/// disjoint from the interpreter below and from anonymous `mmap` above.
pub const USER_HIGH_MAIN_LIMIT: u64 = USER_HIGH_BASE + 80 * 1024 * 1024;
/// Highest address the anonymous high mmap region may use.
///
/// One guard page is kept between the mmap ceiling and the dynamic stack so a
/// downward-growing mapping or stack overflow cannot silently meet.
pub const USER_HIGH_MMAP_TOP: u64 = USER_HIGH_STACK_BOTTOM - PAGE_SIZE as u64;
/// Lowest address the anonymous high mmap region may use.
///
/// The mmap allocator grows down from [`USER_HIGH_MMAP_TOP`] and never places a
/// mapping below this floor, which starts right above the large main window.
pub const USER_HIGH_MMAP_FLOOR: u64 = USER_HIGH_MAIN_LIMIT;

pub(crate) const USER_RW: PageFlags = PageFlags::READ
    .union(PageFlags::WRITE)
    .union(PageFlags::USER);

/// Entry point, initial stack pointer and initial break for a loaded image.
#[derive(Clone, Copy, Debug)]
pub struct LoadedUser {
    pub entry: u64,
    /// Value for `rsp` at program entry (`argc` is stored there).
    pub stack_top: u64,
    /// Initial program break: the page-aligned end of the highest LOAD
    /// segment, or [`USER_BASE`] when the image has none.
    pub brk: u64,
}

/// Load `init` from the initramfs into the supplied page-table builder.
pub fn load<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    initramfs: &[u8],
) -> Option<LoadedUser> {
    let archive = cpio::CpioArchive::parse(initramfs).ok()?;
    let init = archive.find("init")?;
    if !init.is_file() {
        return None;
    }
    let argv = [String::from("init")];
    load_elf(builder, init.data, &argv, &[])
}

/// Load a static ELF64 image and its initial SysV stack.
///
/// Segments are mapped with W^X permissions and the four-page stack is mapped
/// RW|USER at `USER_LIMIT - 16 KiB..USER_LIMIT`. The stack layout is:
///
/// ```text
/// rsp + 0                  argc (u64)
/// rsp + 8                  argv[0] ... argv[argc - 1], NULL
///                          envp[0] ... envp[n - 1], NULL
///                          auxv: AT_NULL (0), 0
///                          padding
///                          argv/env strings (NUL-terminated)
/// ```
///
/// `rsp` is 16-byte aligned. Returns `None` for an invalid image, an image
/// that overlaps the stack, or an initial stack that does not fit.
///
/// The loader runs on the 16 KiB child kernel stack, so page-table updates go
/// through the out-of-line [`map_page`] shim: it keeps the 4 KiB
/// `PageTable::new()` temporaries in one shallow frame instead of inlining
/// several of them into this function's frame.
#[inline(never)]
pub fn load_elf<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    argv: &[String],
    envp: &[String],
) -> Option<LoadedUser> {
    let header = Elf64Header::parse(elf).ok()?;
    header.validate_image(elf).ok()?;

    // The kernel owns the stack window and writes it after the image. Reject
    // any segment that would alias it instead of silently overwriting it. The
    // highest segment end also seeds the initial program break.
    let mut image_end = USER_BASE;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        let end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        if phase.p_vaddr < USER_LIMIT && end > USER_STACK_BOTTOM {
            return None;
        }
        image_end = image_end.max(end);
    }
    let brk = page_align_up(image_end)?;
    if brk > USER_STACK_BOTTOM {
        return None;
    }

    let stack = build_initial_stack(argv, envp)?;

    let mut sink = UserSink {
        builder,
        pages: BTreeMap::new(),
    };
    let entry = header.load_segments(elf, &mut sink).ok()?;

    // Apply final segment permissions (initially mapped RW|USER for loading).
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.is_writable() && phase.is_executable() {
            return None;
        }
        let mut flags = PageFlags::READ.union(PageFlags::USER);
        if phase.is_writable() {
            flags = flags.union(PageFlags::WRITE);
        }
        if phase.is_executable() {
            flags = flags.union(PageFlags::EXEC);
        }
        let mut page = page_of(phase.p_vaddr);
        let end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        while page < end {
            if let Some(frame) = sink.pages.get(&page).copied() {
                map_page(sink.builder, page, frame.start(), flags).ok()?;
            }
            page += PAGE_SIZE as u64;
        }
    }

    // Map all four stack pages even when the initial frame only covers the
    // top one, then copy the frame through the same identity-mapped sink.
    let mut page = USER_STACK_BOTTOM;
    while page < USER_LIMIT {
        sink.page_for(page, USER_RW).ok()?;
        page += PAGE_SIZE as u64;
    }
    sink.write_bytes(stack.start, &stack.bytes, false).ok()?;

    Some(LoadedUser {
        entry,
        stack_top: stack.start,
        brk,
    })
}

/// Size of the initial stack frame for `argv` and `envp`.
///
/// Returns `None` when the size overflows `usize`. Callers use this to report
/// `E2BIG` before cloning an address space; it does not check the 16 KiB
/// limit, so compare the result with [`USER_STACK_SIZE`].
pub(crate) fn initial_stack_size(argv: &[String], envp: &[String]) -> Option<u64> {
    u64::try_from(stack_layout(argv, envp)?.total).ok()
}

/// Round `address` up to the next 4 KiB boundary, or `None` on overflow.
pub(crate) fn page_align_up(address: u64) -> Option<u64> {
    address
        .checked_add(PAGE_SIZE as u64 - 1)
        .map(|value| value & !(PAGE_SIZE as u64 - 1))
}

/// Round `address` down to the previous 4 KiB boundary.
pub(crate) fn page_align_down(address: u64) -> u64 {
    address & !(PAGE_SIZE as u64 - 1)
}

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
/// exhausted.
pub fn map_anon(root: Frame, start: u64, end: u64) -> Option<()> {
    let page = PAGE_SIZE as u64;
    let low = start >= USER_BASE && end <= USER_STACK_BOTTOM;
    let high = start >= USER_HIGH_BASE && end <= USER_HIGH_STACK_BOTTOM;
    if !start.is_multiple_of(page) || !end.is_multiple_of(page) || start >= end || !(low || high) {
        return None;
    }

    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root).ok()?;
        let mut address = start;
        while address < end {
            let frame = builder.frames_mut().alloc_frame()?;
            // SAFETY: the frame was just allocated from the identity-mapped
            // frame allocator and is dedicated to this mapping; no other
            // reference to it exists yet.
            unsafe {
                core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
            }
            map_page(&mut builder, address, frame.start(), USER_RW).ok()?;
            address += page;
        }
        Some(())
    })
}

/// Map one 4 KiB page with caller-provided contents and permissions.
///
/// Used by file-backed mappings: the page cache supplies exactly one page and
/// the kernel materializes a private copy in a fresh frame. Returns `None` for
/// an invalid page, a short buffer, W^X or memory exhaustion.
pub fn map_page_bytes(root: Frame, page: u64, bytes: &[u8], flags: PageFlags) -> Option<()> {
    if bytes.len() != PAGE_SIZE
        || !page.is_multiple_of(PAGE_SIZE as u64)
        || flags.is_wx()
        || !flags.contains(PageFlags::USER)
    {
        return None;
    }
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root).ok()?;
        let frame = builder.frames_mut().alloc_frame()?;
        // SAFETY: the frame was just allocated from the identity-mapped frame
        // allocator and is dedicated to this mapping. `bytes` is a valid 4 KiB
        // kernel buffer and the two ranges are distinct.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                frame.start().get() as *mut u8,
                PAGE_SIZE,
            );
        }
        map_page(&mut builder, page, frame.start(), flags).ok()?;
        Some(())
    })
}

/// Map one existing physical page at `page` with explicit permissions.
///
/// Used by shared file mappings: the page cache owns the physical page and
/// keeps it alive through a pin. The caller must have pinned the page and must
/// include [`PageFlags::SHARED`] in `flags` so unmap paths know not to free it.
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
    if !page.is_multiple_of(PAGE_SIZE as u64) || flags.is_wx() || !flags.contains(PageFlags::USER) {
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
    if flags.is_wx()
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

fn page_of(address: u64) -> u64 {
    address & !(PAGE_SIZE as u64 - 1)
}

struct InitialStack {
    bytes: Vec<u8>,
    /// Address of `argc`, also the initial `rsp`.
    start: u64,
}

struct StackLayout {
    table_len: usize,
    total: usize,
    start: u64,
}

fn stack_layout(argv: &[String], envp: &[String]) -> Option<StackLayout> {
    // argc, argv pointers, argv NULL, envp pointers, envp NULL, auxv AT_NULL.
    let table_len = argv
        .len()
        .checked_add(envp.len())?
        .checked_add(5)?
        .checked_mul(8)?;
    let mut strings_len = 0usize;
    for text in argv.iter().chain(envp.iter()) {
        strings_len = strings_len.checked_add(text.len())?.checked_add(1)?;
    }
    let used = table_len.checked_add(strings_len)?;
    // Keep `rsp` (the frame start) 16-byte aligned by padding above the
    // strings, never between the table and the strings.
    let total = used.checked_add(15)? & !15;
    let total_u64 = u64::try_from(total).ok()?;
    if total_u64 > USER_STACK_SIZE {
        return None;
    }
    let start = USER_LIMIT.checked_sub(total_u64)?;
    if start < USER_STACK_BOTTOM {
        return None;
    }
    Some(StackLayout {
        table_len,
        total,
        start,
    })
}

fn build_initial_stack(argv: &[String], envp: &[String]) -> Option<InitialStack> {
    let layout = stack_layout(argv, envp)?;
    let mut bytes = alloc::vec![0u8; layout.total];

    put_u64(&mut bytes, 0, u64::try_from(argv.len()).ok()?)?;
    let mut table_cursor = 8;
    let mut string_cursor = layout.table_len;

    for text in argv {
        let pointer = layout
            .start
            .checked_add(u64::try_from(string_cursor).ok()?)?;
        put_u64(&mut bytes, table_cursor, pointer)?;
        table_cursor = table_cursor.checked_add(8)?;
        copy_string(&mut bytes, string_cursor, text)?;
        string_cursor = string_cursor.checked_add(text.len())?.checked_add(1)?;
    }
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8)?;

    for text in envp {
        let pointer = layout
            .start
            .checked_add(u64::try_from(string_cursor).ok()?)?;
        put_u64(&mut bytes, table_cursor, pointer)?;
        table_cursor = table_cursor.checked_add(8)?;
        copy_string(&mut bytes, string_cursor, text)?;
        string_cursor = string_cursor.checked_add(text.len())?.checked_add(1)?;
    }
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8)?;

    // Minimal auxv: AT_NULL, 0.
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8)?;
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8)?;

    if table_cursor != layout.table_len || string_cursor > layout.total {
        return None;
    }
    if !layout.start.is_multiple_of(16) {
        return None;
    }

    Some(InitialStack {
        bytes,
        start: layout.start,
    })
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Option<()> {
    let end = offset.checked_add(8)?;
    bytes
        .get_mut(offset..end)?
        .copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn copy_string(bytes: &mut [u8], offset: usize, text: &str) -> Option<()> {
    let end = offset.checked_add(text.len())?;
    // The layout reserves one NUL byte after every string.
    if end >= bytes.len() {
        return None;
    }
    bytes.get_mut(offset..end)?.copy_from_slice(text.as_bytes());
    Some(())
}

struct UserSink<'a, M: PageTableMemory, F: FrameSource> {
    builder: &'a mut PageTableBuilder<M, F>,
    pages: BTreeMap<u64, Frame>,
}

impl<M: PageTableMemory, F: FrameSource> UserSink<'_, M, F> {
    #[inline(never)]
    fn page_for(&mut self, page: u64, flags: PageFlags) -> Result<Frame, ElfError> {
        if !(USER_BASE..USER_LIMIT).contains(&page) {
            return Err(ElfError::SegmentOutOfBounds { index: 0 });
        }
        if let Some(frame) = self.pages.get(&page) {
            return Ok(*frame);
        }

        let frame = self
            .builder
            .frames_mut()
            .alloc_frame()
            .ok_or(ElfError::NoMemory)?;
        // SAFETY: the frame is identity-mapped and owned by the builder.
        unsafe {
            core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
        }
        map_page(self.builder, page, frame.start(), flags)?;
        self.pages.insert(page, frame);
        Ok(frame)
    }

    #[inline(never)]
    fn write_bytes(&mut self, address: u64, data: &[u8], zero: bool) -> Result<(), ElfError> {
        let mut offset = 0;
        while offset < data.len() {
            let current = address
                .checked_add(offset as u64)
                .ok_or(ElfError::Overflow)?;
            let page = page_of(current);
            let in_page = (current - page) as usize;
            let chunk = core::cmp::min(PAGE_SIZE - in_page, data.len() - offset);
            let frame = self.page_for(page, USER_RW)?;
            // SAFETY: the frame is identity-mapped and owned by the loader.
            unsafe {
                let dst =
                    core::slice::from_raw_parts_mut(frame.start().get() as *mut u8, PAGE_SIZE);
                if zero {
                    dst[in_page..in_page + chunk].fill(0);
                } else {
                    dst[in_page..in_page + chunk].copy_from_slice(&data[offset..offset + chunk]);
                }
            }
            offset += chunk;
        }
        Ok(())
    }
}

impl<M: PageTableMemory, F: FrameSource> SegmentSink for UserSink<'_, M, F> {
    fn write(&mut self, vaddr: u64, data: &[u8]) -> Result<(), ElfError> {
        self.write_bytes(vaddr, data, false)
    }

    fn zero(&mut self, vaddr: u64, len: u64) -> Result<(), ElfError> {
        let bytes = usize::try_from(len).map_err(|_| ElfError::Overflow)?;
        let zeros = alloc::vec![0u8; bytes];
        self.write_bytes(vaddr, &zeros, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| String::from(*value)).collect()
    }

    fn read_u64(bytes: &[u8], offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(raw)
    }

    #[test]
    fn stack_layout_is_aligned_and_inside_the_window() {
        let argv = strings(&["echo", "hello", "from", "exec"]);
        let envp = strings(&["A=B"]);
        let stack = build_initial_stack(&argv, &envp).expect("stack");
        assert!(stack.start.is_multiple_of(16));
        assert!(stack.start >= USER_STACK_BOTTOM);
        assert_eq!(stack.start + stack.bytes.len() as u64, USER_STACK_TOP);
        assert!(stack.bytes.len() <= USER_STACK_SIZE as usize);
    }

    #[test]
    fn stack_contains_argc_argv_envp_auxv_and_strings() {
        let argv = strings(&["echo", "hello", "from", "exec"]);
        let envp = strings(&["A=B", "C=D"]);
        let stack = build_initial_stack(&argv, &envp).expect("stack");
        let bytes = &stack.bytes;

        assert_eq!(read_u64(bytes, 0), 4);
        let mut cursor = 8;
        for expected in &argv {
            let pointer = read_u64(bytes, cursor);
            assert!((USER_STACK_BOTTOM..USER_STACK_TOP).contains(&pointer));
            let offset = (pointer - stack.start) as usize;
            let nul = offset
                + bytes[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("NUL");
            assert_eq!(&bytes[offset..nul], expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;

        for expected in &envp {
            let pointer = read_u64(bytes, cursor);
            let offset = (pointer - stack.start) as usize;
            let nul = offset
                + bytes[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("NUL");
            assert_eq!(&bytes[offset..nul], expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;

        // AT_NULL, 0.
        assert_eq!(read_u64(bytes, cursor), 0);
        assert_eq!(read_u64(bytes, cursor + 8), 0);
    }

    #[test]
    fn empty_argv_still_has_a_valid_frame() {
        let stack = build_initial_stack(&[], &[]).expect("stack");
        assert_eq!(read_u64(&stack.bytes, 0), 0);
        assert_eq!(read_u64(&stack.bytes, 8), 0);
        assert_eq!(read_u64(&stack.bytes, 16), 0);
        assert_eq!(read_u64(&stack.bytes, 24), 0);
        assert_eq!(read_u64(&stack.bytes, 32), 0);
        assert!(stack.start.is_multiple_of(16));
    }

    #[test]
    fn oversized_stacks_are_rejected() {
        let big = String::from("x").repeat(USER_STACK_SIZE as usize);
        assert_eq!(initial_stack_size(core::slice::from_ref(&big), &[]), None);
        assert!(build_initial_stack(core::slice::from_ref(&big), &[]).is_none());
    }

    #[test]
    fn high_mmap_ceiling_keeps_a_guard_page_below_the_dynamic_stack() {
        assert_eq!(
            USER_HIGH_MMAP_TOP + PAGE_SIZE as u64,
            USER_HIGH_STACK_BOTTOM
        );
    }

    #[test]
    fn high_layout_keeps_interp_main_mmap_and_stack_disjoint() {
        use kernel_core::user_space::USER_HIGH_BASE;

        assert_eq!(USER_HIGH_INTERP_LIMIT, USER_HIGH_BASE + 8 * 1024 * 1024);
        assert_eq!(USER_HIGH_MAIN_BASE, USER_HIGH_BASE + 16 * 1024 * 1024);
        assert_eq!(USER_HIGH_MAIN_LIMIT, USER_HIGH_BASE + 80 * 1024 * 1024);
        assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);

        assert_eq!(USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE, 8 * 1024 * 1024);
        assert_eq!(
            USER_HIGH_MAIN_BASE - USER_HIGH_INTERP_LIMIT,
            8 * 1024 * 1024
        );
        assert_eq!(USER_HIGH_MAIN_LIMIT - USER_HIGH_MAIN_BASE, 64 * 1024 * 1024);
        assert_eq!(USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE, 64 * 1024 * 1024);
        assert_eq!(
            USER_HIGH_STACK_BOTTOM - USER_HIGH_MMAP_TOP,
            PAGE_SIZE as u64
        );
        assert_eq!(
            USER_HIGH_STACK_TOP - USER_HIGH_STACK_BOTTOM,
            USER_HIGH_STACK_SIZE
        );
    }

    #[test]
    fn stack_size_matches_the_layout() {
        let argv = strings(&["a", "bb"]);
        let envp = strings(&["CC=DD"]);
        let stack = build_initial_stack(&argv, &envp).expect("stack");
        assert_eq!(
            initial_stack_size(&argv, &envp),
            Some(stack.bytes.len() as u64)
        );
    }
}
