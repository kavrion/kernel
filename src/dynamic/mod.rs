//! Bias-aware ELF loading: `PT_INTERP`, static PIE, high interpreter and stack.
//!
//! `execve` uses this module for dynamic mains (with `PT_INTERP`) and for
//! static PIE images (`ET_DYN` without `PT_INTERP`). The pure helpers compute
//! the load biases, the `AT_PHDR` address and the SysV stack (including the
//! full auxv); [`load`] materializes the main image, the optional interpreter
//! and the 8 MiB high stack through the caller's [`PageTableBuilder`].
//!
//! The loader must run inside the caller's `with_frames` scope: it only uses
//! the builder and never re-enters the global frame allocator.
//!
//! Layout summary:
//!
//! ```text
//! low window:   small main image (ET_EXEC at its link address, ET_DYN biased
//!               to USER_BASE) plus the low brk
//! high region:  interpreter at USER_HIGH_BASE..USER_HIGH_INTERP_LIMIT
//!               large ET_DYN main at USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT
//!               mmap floor (= main limit)..USER_HIGH_MMAP_TOP
//!               guard page
//!               dynamic stack (8 MiB) up to USER_HIGH_STACK_TOP
//! ```
//!
//! A large `ET_DYN` main keeps its break at `USER_BASE`: the image lives in the
//! high window but `malloc`/`brk` still grow in the low window. A static PIE
//! uses the same placement policy with `interpreter = None`, `AT_BASE = 0`
//! and its own entry point (`bias + e_entry`).

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::{FrameSource, PageTableBuilder, PageTableMemory};
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_fs::path::MAX_PATH_LEN;
use kernel_libs::elf::{
    ET_DYN, ET_EXEC, Elf64Header, ElfError, PHDR_SIZE, PT_GNU_STACK, PT_INTERP, ProgramHeader,
};

use crate::user::{
    self, LoadedUser, USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT,
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP, USER_LOW_DYN_LIMIT, USER_RW, USER_STACK_BOTTOM,
};

mod stack;
pub(crate) use stack::{AuxvValues, HighStack, build_stack, stack_size};

const PAGE: u64 = PAGE_SIZE as u64;

/// Maximum interpreter file size, equal to the 8 MiB interpreter window.
pub(crate) const MAX_INTERP_BYTES: u64 = USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE;

/// Program-header address, entry and break for the main image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MainPlan {
    /// ELF load bias: zero for `ET_EXEC`, `USER_BASE - min_vaddr` or
    /// `USER_HIGH_MAIN_BASE - min_vaddr` for `ET_DYN` (dynamic PIE or static
    /// PIE).
    pub bias: u64,
    /// Final entry point (`bias + e_entry`).
    pub entry: u64,
    /// Page-aligned end of the highest `PT_LOAD` when the image lives in the
    /// low window, or `USER_BASE` for a high main image so `brk` keeps growing
    /// in the low window.
    pub brk: u64,
    /// `AT_PHDR`: final address of the program-header table.
    pub phdr: u64,
    /// `e_phnum`.
    pub phnum: u64,
    /// Whether the image was placed in the high main window.
    pub high: bool,
}

/// Placement of the dynamic interpreter in the high region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InterpPlan {
    /// ELF load bias; also reported as `AT_BASE`.
    pub bias: u64,
    /// Final entry point (`bias + e_entry`).
    pub entry: u64,
}

/// Parse the first `PT_INTERP` path of `elf`.
///
/// Returns `Some(None)` when the image has no interpreter (an `ET_EXEC` static
/// binary or an `ET_DYN` static PIE), `Some(Some(path))` for a valid absolute
/// NUL-terminated path, and `None` for a malformed or duplicated header. The
/// path must fit in `PATH_MAX` (including the NUL), contain no interior NUL
/// and be valid UTF-8 for the VFS.
pub(crate) fn interpreter_path(header: &Elf64Header, elf: &[u8]) -> Option<Option<String>> {
    let mut path = None;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if phase.p_type != PT_INTERP {
            continue;
        }
        if path.is_some() {
            return None;
        }
        let offset = usize::try_from(phase.p_offset).ok()?;
        let len = usize::try_from(phase.p_filesz).ok()?;
        if len == 0 || len > MAX_PATH_LEN + 1 {
            return None;
        }
        let bytes = elf.get(offset..offset.checked_add(len)?)?;
        if bytes.last() != Some(&0) {
            return None;
        }
        let name = &bytes[..bytes.len() - 1];
        if name.is_empty() || name[0] != b'/' || name.contains(&0) {
            return None;
        }
        path = Some(String::from(core::str::from_utf8(name).ok()?));
    }
    Some(path)
}

/// Validate the main image and compute its load bias, entry, break and
/// `AT_PHDR`.
///
/// Used for dynamic mains and static PIE images. `ET_EXEC` images keep bias
/// zero and must lie inside `USER_BASE..USER_STACK_BOTTOM`. `ET_DYN` images
/// first try the low bias so the lowest page-aligned `PT_LOAD` starts at
/// `USER_BASE`; if the image does not fit below the low stack it is biased to
/// `USER_HIGH_MAIN_BASE` and must stay inside
/// `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT` with `high = true`. A high main
/// keeps `brk = USER_BASE` so `malloc`/`brk` still grow in the low window.
/// Every `PT_LOAD` must be W^X and an executable `PT_GNU_STACK` is rejected.
pub(crate) fn plan_main(header: &Elf64Header, elf: &[u8]) -> Option<MainPlan> {
    let (min_page, max_end) = load_window(header, elf)?;
    let (bias, brk, high, end) = match header.e_type {
        ET_EXEC => {
            if min_page < USER_BASE || max_end > USER_STACK_BOTTOM {
                return None;
            }
            let brk = user::page_align_up(max_end)?;
            if brk > USER_STACK_BOTTOM {
                return None;
            }
            (0, brk, false, max_end)
        }
        ET_DYN => {
            let low = USER_BASE.checked_sub(min_page).and_then(|bias| {
                let end = bias.checked_add(max_end)?;
                (end <= USER_LOW_DYN_LIMIT).then_some((bias, end))
            });
            match low {
                Some((bias, end)) => {
                    let brk = user::page_align_up(end)?;
                    if brk > USER_LOW_DYN_LIMIT {
                        return None;
                    }
                    (bias, brk, false, end)
                }
                None => {
                    if min_page > USER_HIGH_MAIN_BASE {
                        return None;
                    }
                    let bias = USER_HIGH_MAIN_BASE.checked_sub(min_page)?;
                    let end = bias.checked_add(max_end)?;
                    if end > USER_HIGH_MAIN_LIMIT {
                        return None;
                    }
                    (bias, USER_BASE, true, end)
                }
            }
        }
        _ => return None,
    };

    let entry = bias.checked_add(header.e_entry)?;
    let low_entry_limit = if header.e_type == ET_EXEC {
        USER_STACK_BOTTOM
    } else {
        USER_LOW_DYN_LIMIT
    };
    if high {
        if !(USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT).contains(&entry) || entry >= end {
            return None;
        }
    } else if !(USER_BASE..low_entry_limit).contains(&entry) || entry >= end {
        return None;
    }
    let phdr = program_header_address(header, elf, bias)?;

    Some(MainPlan {
        bias,
        entry,
        brk,
        phdr,
        phnum: u64::from(header.e_phnum),
        high,
    })
}

/// Validate the interpreter and place it in the high region.
///
/// The image must be `ET_DYN`, have at least one `PT_LOAD`, carry no nested
/// `PT_INTERP` and fit between `USER_HIGH_BASE` and
/// `USER_HIGH_INTERP_LIMIT` (8 MiB).
pub(crate) fn plan_interp(header: &Elf64Header, elf: &[u8]) -> Option<InterpPlan> {
    if header.e_type != ET_DYN {
        return None;
    }
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if phase.p_type == PT_INTERP {
            return None;
        }
    }

    let (min_page, max_end) = load_window(header, elf)?;
    if min_page > USER_HIGH_BASE {
        return None;
    }
    let bias = USER_HIGH_BASE.checked_sub(min_page)?;
    let end = bias.checked_add(max_end)?;
    if end > USER_HIGH_INTERP_LIMIT {
        return None;
    }
    let entry = bias.checked_add(header.e_entry)?;
    if entry < USER_HIGH_BASE || entry >= end {
        return None;
    }

    Some(InterpPlan { bias, entry })
}

/// Validate the segment table shared by main, static-PIE and interpreter images.
///
/// Returns the page-aligned `[min_vaddr, max_end)` window of all non-empty
/// `PT_LOAD` segments. Rejects W+X segments and an executable `PT_GNU_STACK`.
fn load_window(header: &Elf64Header, elf: &[u8]) -> Option<(u64, u64)> {
    header.validate_image(elf).ok()?;

    let mut min_page = u64::MAX;
    let mut max_end = 0u64;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if phase.p_type == PT_GNU_STACK && phase.is_executable() {
            return None;
        }
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.is_writable() && phase.is_executable() {
            return None;
        }
        let start = user::page_align_down(phase.p_vaddr);
        let end = user::page_align_up(phase.p_vaddr.checked_add(phase.p_memsz)?)?;
        min_page = min_page.min(start);
        max_end = max_end.max(end);
    }
    if min_page == u64::MAX || max_end <= min_page {
        return None;
    }
    Some((min_page, max_end))
}

/// Final address of the program-header table.
///
/// The whole table must lie in the file and memory range of one readable
/// `PT_LOAD`; `p_vaddr + (e_phoff - p_offset)` maps the file offset to its
/// virtual address under the image bias.
fn program_header_address(header: &Elf64Header, elf: &[u8], bias: u64) -> Option<u64> {
    let table_len = u64::from(header.e_phnum).checked_mul(PHDR_SIZE as u64)?;
    let table_end = header.e_phoff.checked_add(table_len)?;

    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || !phase.is_readable() || phase.p_memsz == 0 {
            continue;
        }
        let file_end = phase.p_offset.checked_add(phase.p_filesz)?;
        if phase.p_offset > header.e_phoff || table_end > file_end {
            continue;
        }
        let delta = header.e_phoff.checked_sub(phase.p_offset)?;
        let vaddr = phase.p_vaddr.checked_add(delta)?;
        let memory_end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        if vaddr.checked_add(table_len)? > memory_end {
            return None;
        }
        return bias.checked_add(vaddr);
    }
    None
}

/// Materialize the main image, the optional interpreter and the high stack.
///
/// Runs inside the caller's `with_frames` scope. A low main image lands in the
/// low window; a large `ET_DYN` main lands in
/// `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT`. The interpreter stays in its
/// 8 MiB window below the main window and the stack occupies the full 8 MiB
/// reserve at the top. A static PIE passes `interpreter = None`, so the loader
/// enters `main.entry` after mapping only the main image and the stack.
pub(crate) fn load<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    main_elf: &[u8],
    main: &MainPlan,
    interpreter: Option<(&[u8], &InterpPlan)>,
    stack: &HighStack,
) -> Result<LoadedUser, ElfError> {
    let mut pages = PageMap::new();
    let main_bounds = if main.high {
        (USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT)
    } else {
        (USER_BASE, USER_STACK_BOTTOM)
    };
    load_image(builder, main_elf, main.bias, main_bounds, &mut pages)?;

    let entry = match interpreter {
        Some((elf, plan)) => {
            load_image(
                builder,
                elf,
                plan.bias,
                (USER_HIGH_BASE, USER_HIGH_INTERP_LIMIT),
                &mut pages,
            )?;
            plan.entry
        }
        None => main.entry,
    };

    map_stack(builder, stack)?;

    Ok(LoadedUser {
        entry,
        stack_top: stack.start,
        brk: main.brk,
    })
}

/// One materialized image page and its final permissions.
struct ImagePage {
    frame: Frame,
    flags: PageFlags,
}

/// Sorted page map with fallible growth.
///
/// A `BTreeMap` node allocation panics on allocator OOM, so large user
/// images use a sorted vector whose one-slot reservation goes through
/// `try_reserve` and maps failure to [`ElfError::NoMemory`].
struct PageMap {
    entries: Vec<(u64, ImagePage)>,
}

impl PageMap {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn entry_mut(&mut self, index: usize) -> &mut ImagePage {
        &mut self.entries[index].1
    }
}

/// Copy every `PT_LOAD` of one image into fresh frames and map them.
///
/// File bytes are written first and `.bss` is zeroed in the same frames, then
/// each page is mapped once with the union of the permissions of every segment
/// covering it. A page that ends up writable and executable is rejected.
fn load_image<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    bias: u64,
    bounds: (u64, u64),
    pages: &mut PageMap,
) -> Result<(), ElfError> {
    let header = Elf64Header::parse(elf)?;
    header.validate_image(elf)?;
    let file_len = u64::try_from(elf.len()).map_err(|_| ElfError::Overflow)?;

    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index)?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.p_filesz > phase.p_memsz {
            return Err(ElfError::InvalidSegment { index });
        }
        let flags = segment_flags(&phase).ok_or(ElfError::InvalidSegment { index })?;
        let vaddr = bias.checked_add(phase.p_vaddr).ok_or(ElfError::Overflow)?;
        let memory_end = vaddr.checked_add(phase.p_memsz).ok_or(ElfError::Overflow)?;
        let file_end = vaddr
            .checked_add(phase.p_filesz)
            .ok_or(ElfError::Overflow)?;
        let file_offset_end = phase
            .p_offset
            .checked_add(phase.p_filesz)
            .ok_or(ElfError::Overflow)?;
        if file_offset_end > file_len {
            return Err(ElfError::SegmentOutOfBounds { index });
        }
        let end = user::page_align_up(memory_end).ok_or(ElfError::Overflow)?;
        if vaddr < bounds.0 || end > bounds.1 {
            return Err(ElfError::SegmentOutOfBounds { index });
        }

        let mut page = user::page_align_down(vaddr);
        while page < end {
            let page_end = page.checked_add(PAGE).ok_or(ElfError::Overflow)?;
            let position = pages
                .entries
                .binary_search_by_key(&page, |(candidate, _)| *candidate);
            let slot_index = match position {
                Ok(index) => index,
                Err(index) => {
                    // Reserve the vector slot before allocating the frame so
                    // an exhausted heap never leaks a page.
                    pages
                        .entries
                        .try_reserve(1)
                        .map_err(|_| ElfError::NoMemory)?;
                    let frame = builder
                        .frames_mut()
                        .alloc_frame()
                        .ok_or(ElfError::NoMemory)?;
                    zero_frame(frame);
                    pages
                        .entries
                        .insert(index, (page, ImagePage { frame, flags }));
                    index
                }
            };
            let slot = pages.entry_mut(slot_index);
            let merged = slot.flags.union(flags);
            if merged.is_wx() {
                return Err(ElfError::InvalidSegment { index });
            }
            slot.flags = merged;
            let frame = slot.frame;

            let copy_start = core::cmp::max(page, vaddr);
            let copy_end = core::cmp::min(page_end, file_end);
            if copy_start < copy_end {
                let source = usize::try_from(
                    phase
                        .p_offset
                        .checked_add(copy_start.checked_sub(vaddr).ok_or(ElfError::Overflow)?)
                        .ok_or(ElfError::Overflow)?,
                )
                .map_err(|_| ElfError::Overflow)?;
                let len =
                    usize::try_from(copy_end.checked_sub(copy_start).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let destination =
                    usize::try_from(copy_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let source_end = source.checked_add(len).ok_or(ElfError::Overflow)?;
                let data = elf
                    .get(source..source_end)
                    .ok_or(ElfError::SegmentOutOfBounds { index })?;
                copy_into_frame(frame, destination, data)
                    .ok_or(ElfError::InvalidSegment { index })?;
            }

            let bss_start = core::cmp::max(page, file_end);
            let bss_end = core::cmp::min(page_end, memory_end);
            if bss_start < bss_end {
                let destination =
                    usize::try_from(bss_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let len =
                    usize::try_from(bss_end.checked_sub(bss_start).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                zero_frame_range(frame, destination, len)
                    .ok_or(ElfError::InvalidSegment { index })?;
            }
            page = page_end;
        }
    }

    for (page, entry) in pages.entries.iter() {
        if *page < bounds.0 || *page >= bounds.1 {
            continue;
        }
        if entry.flags.is_wx() {
            return Err(ElfError::InvalidSegment { index: 0 });
        }
        user::map_page(builder, *page, entry.frame.start(), entry.flags)?;
    }
    Ok(())
}

/// Final page permissions for one `PT_LOAD` segment.
fn segment_flags(phase: &ProgramHeader) -> Option<PageFlags> {
    if !phase.is_load() || (phase.is_writable() && phase.is_executable()) {
        return None;
    }
    let mut flags = PageFlags::READ.union(PageFlags::USER);
    if phase.is_writable() {
        flags = flags.union(PageFlags::WRITE);
    }
    if phase.is_executable() {
        flags = flags.union(PageFlags::EXEC);
    }
    if flags.is_wx() {
        return None;
    }
    Some(flags)
}

/// Register high-region VMAs for a high main image, the interpreter and stack.
///
/// The loader maps the pages directly, but ld.so or the static-PIE glibc
/// startup later calls `mprotect` on `PT_GNU_RELRO` ranges, and the generic
/// high-region path requires a covering VMA. A high main registers every
/// `PT_LOAD`; a low main keeps `mprotect` as a no-op like every other low
/// image. The optional interpreter and the dynamic stack are registered for
/// the same reason. Segments that share a page or a full table are tolerated:
/// the first covering entry is enough for a later `mprotect`.
pub(crate) fn register_vmas(
    slot: usize,
    main_elf: &[u8],
    main: &MainPlan,
    interpreter: Option<(&[u8], &InterpPlan)>,
) {
    let _ = crate::process::with_table(slot, |vmas| {
        if main.high {
            register_image_vmas(vmas, main_elf, main.bias);
        }
        if let Some((elf, plan)) = interpreter {
            register_image_vmas(vmas, elf, plan.bias);
        }
        let _ = vmas.insert(crate::process::Vma::anon(
            USER_HIGH_STACK_BOTTOM,
            USER_HIGH_STACK_TOP,
            3,
        ));
    });
}

/// Register one anonymous VMA per `PT_LOAD` of an image loaded at `bias`.
fn register_image_vmas(vmas: &mut crate::process::VmaTable, elf: &[u8], bias: u64) {
    let Ok(header) = Elf64Header::parse(elf) else {
        return;
    };
    for index in 0..usize::from(header.e_phnum) {
        let Ok(phase) = header.program_header(elf, index) else {
            return;
        };
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        let Some(start) = phase.p_vaddr.checked_add(bias).map(user::page_align_down) else {
            continue;
        };
        let Some(end) = phase
            .p_vaddr
            .checked_add(phase.p_memsz)
            .and_then(|value| value.checked_add(bias))
            .and_then(user::page_align_up)
        else {
            continue;
        };
        let mut prot = 0u8;
        if phase.is_readable() {
            prot |= 1;
        }
        if phase.is_writable() {
            prot |= 2;
        }
        if phase.is_executable() {
            prot |= 4;
        }
        if prot != 0 {
            let _ = vmas.insert(crate::process::Vma::anon(start, end, prot));
        }
    }
}

/// Map the complete high stack and copy the SysV frame into its top.
fn map_stack<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    stack: &HighStack,
) -> Result<(), ElfError> {
    let stack_end = stack
        .start
        .checked_add(u64::try_from(stack.bytes.len()).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    if stack.start < USER_HIGH_STACK_BOTTOM || stack_end > USER_HIGH_STACK_TOP {
        return Err(ElfError::SegmentOutOfBounds { index: 0 });
    }

    let mut page = USER_HIGH_STACK_BOTTOM;
    while page < USER_HIGH_STACK_TOP {
        let frame = builder
            .frames_mut()
            .alloc_frame()
            .ok_or(ElfError::NoMemory)?;
        zero_frame(frame);

        let page_end = page.checked_add(PAGE).ok_or(ElfError::Overflow)?;
        let copy_start = core::cmp::max(page, stack.start);
        let copy_end = core::cmp::min(page_end, stack_end);
        if copy_start < copy_end {
            let source = usize::try_from(
                copy_start
                    .checked_sub(stack.start)
                    .ok_or(ElfError::Overflow)?,
            )
            .map_err(|_| ElfError::Overflow)?;
            let len = usize::try_from(copy_end.checked_sub(copy_start).ok_or(ElfError::Overflow)?)
                .map_err(|_| ElfError::Overflow)?;
            let destination =
                usize::try_from(copy_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                    .map_err(|_| ElfError::Overflow)?;
            let source_end = source.checked_add(len).ok_or(ElfError::Overflow)?;
            let data = stack
                .bytes
                .get(source..source_end)
                .ok_or(ElfError::Overflow)?;
            copy_into_frame(frame, destination, data)
                .ok_or(ElfError::InvalidSegment { index: 0 })?;
        }
        user::map_page(builder, page, frame.start(), USER_RW)?;
        page = page_end;
    }
    Ok(())
}

/// Zero a freshly allocated identity-mapped frame.
fn zero_frame(frame: Frame) {
    // SAFETY: the frame was just allocated from the identity-mapped frame
    // allocator and is dedicated to this loader; no other reference exists.
    unsafe {
        core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
    }
}

/// Zero `len` bytes at `offset` inside an identity-mapped frame.
fn zero_frame_range(frame: Frame, offset: usize, len: usize) -> Option<()> {
    if offset.checked_add(len)? > PAGE_SIZE {
        return None;
    }
    // SAFETY: the frame is identity-mapped, owned by this loader and the
    // caller checked that the range stays inside the 4 KiB page.
    unsafe {
        core::ptr::write_bytes((frame.start().get() as *mut u8).add(offset), 0, len);
    }
    Some(())
}

/// Copy `data` into an identity-mapped frame at `offset`.
fn copy_into_frame(frame: Frame, offset: usize, data: &[u8]) -> Option<()> {
    if offset.checked_add(data.len())? > PAGE_SIZE {
        return None;
    }
    // SAFETY: the frame is identity-mapped and owned by this loader, the
    // destination range stays inside the page, and `data` is a kernel buffer
    // disjoint from the freshly allocated frame. `copy` tolerates overlap.
    unsafe {
        core::ptr::copy(
            data.as_ptr(),
            (frame.start().get() as *mut u8).add(offset),
            data.len(),
        );
    }
    Some(())
}

/// Fill 16 bytes from virtio-rng, falling back to an xorshift seeded with the
/// timestamp counter and the current PID.
pub(crate) fn random_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    if crate::virtio_rng::fill_random(&mut bytes).is_ok() {
        return bytes;
    }

    let mut state = kernel_core::cpu::rdtsc()
        ^ crate::process::current_pid().rotate_left(32)
        ^ 0x9e37_79b9_7f4a_7c15;
    for byte in &mut bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    bytes
}
