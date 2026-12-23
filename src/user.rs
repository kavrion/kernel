//! L0 userland loading: cpio initramfs + ELF64 + user page mapping.
//!
//! The initramfs contains the static ELF programs (`init` and `bin/echo`).
//! Images are mapped at their linked addresses inside the low user window
//! `0x0040_0000..USER_LIMIT` (1 GiB, enough for fixed-address `ET_EXEC`
//! binaries such as GCC's `cc1` and the large `malloc`/`brk` arenas of rustc
//! and C++ compilers), a 64 KiB initial stack is placed at the top of the
//! window, and execution enters ring 3 through the native `syscall`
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
//! USER_HIGH_MAIN_LIMIT    large ET_DYN main end (+272 MiB)
//! USER_HIGH_MMAP_FLOOR    anonymous mmap floor (= main limit)
//! USER_HIGH_MMAP_TOP      anonymous mmap ceiling (guard page below stack)
//! USER_HIGH_STACK_BOTTOM  8 MiB dynamic stack reserve start
//! USER_HIGH_STACK_TOP     stack top (= USER_HIGH_LIMIT)
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::{FrameSource, PageTableBuilder, PageTableMemory};
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_libs::cpio;
use kernel_libs::elf::{Elf64Header, ElfError, SegmentSink};

/// Address one past the top of the user stack window.
pub const USER_STACK_TOP: u64 = USER_LIMIT;
/// Number of 4 KiB pages mapped for the initial user stack.
pub const USER_STACK_PAGES: u64 = 16;
/// Size in bytes of the initial user stack (64 KiB).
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
/// End of the small PIE window used to place `ET_DYN` images low.
///
/// Retaining this threshold keeps large PIE images (for example Hyprland,
/// `xpm` and `xwww`) in the high main window while fixed-address `ET_EXEC`
/// images and `brk` may use the full 1 GiB low window.
pub const USER_LOW_DYN_LIMIT: u64 = 0x0080_0000 - USER_STACK_SIZE;

/// Base of the high main-image window.
///
/// A large `ET_DYN` image that does not fit in the ~8 MiB PIE low window is
/// biased here so its lowest `PT_LOAD` starts at this page. The low brk (and
/// therefore `malloc`) stays at [`USER_BASE`].
pub const USER_HIGH_MAIN_BASE: u64 = USER_HIGH_BASE + 16 * 1024 * 1024;
/// One past the top of the high main-image window.
///
/// Large PIE binaries need room for their LOAD segments plus `.bss`: Hyprland's
/// main image is ~16.5 MiB, Mesa-based tools keep growing and test/toolchain
/// binaries may reserve 64 MiB of `.bss`. The 256 MiB window stays disjoint
/// from the interpreter below and from anonymous `mmap` above.
pub const USER_HIGH_MAIN_LIMIT: u64 = USER_HIGH_BASE + 272 * 1024 * 1024;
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
    load_elf(builder, init.data, &argv, &[]).ok()
}

/// Load a static ELF64 image and its initial SysV stack.
///
/// Segments are mapped with W^X permissions and the four-page stack is mapped
/// RW|USER at `USER_LIMIT - 64 KiB..USER_LIMIT`. The stack layout is:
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
/// `rsp` is 16-byte aligned. Returns [`ElfError::NoMemory`] when the heap or
/// frame pool is exhausted, and another [`ElfError`] for an invalid image, an
/// image that overlaps the stack, or an initial stack that does not fit.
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
) -> Result<LoadedUser, ElfError> {
    let header = Elf64Header::parse(elf)?;
    header.validate_image(elf)?;

    // The kernel owns the stack window and writes it after the image. Reject
    // any segment that would alias it instead of silently overwriting it. The
    // highest segment end also seeds the initial program break.
    let mut image_end = USER_BASE;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index)?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        let end = phase
            .p_vaddr
            .checked_add(phase.p_memsz)
            .ok_or(ElfError::Overflow)?;
        if phase.p_vaddr < USER_LIMIT && end > USER_STACK_BOTTOM {
            return Err(ElfError::SegmentOutOfBounds { index });
        }
        image_end = image_end.max(end);
    }
    let brk = page_align_up(image_end).ok_or(ElfError::Overflow)?;
    if brk > USER_STACK_BOTTOM {
        return Err(ElfError::SegmentOutOfBounds { index: 0 });
    }

    let stack = build_initial_stack(argv, envp)?;

    let mut sink = UserSink {
        builder,
        pages: Vec::new(),
    };
    let entry = header.load_segments(elf, &mut sink)?;

    // Apply final segment permissions (initially mapped RW|USER for loading).
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index)?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.is_writable() && phase.is_executable() {
            return Err(ElfError::InvalidSegment { index });
        }
        let mut flags = PageFlags::READ.union(PageFlags::USER);
        if phase.is_writable() {
            flags = flags.union(PageFlags::WRITE);
        }
        if phase.is_executable() {
            flags = flags.union(PageFlags::EXEC);
        }
        let mut page = page_of(phase.p_vaddr);
        let end = phase
            .p_vaddr
            .checked_add(phase.p_memsz)
            .ok_or(ElfError::Overflow)?;
        while page < end {
            if let Some(frame) = sink.frame_for(page) {
                map_page(sink.builder, page, frame.start(), flags)?;
            }
            page = page
                .checked_add(PAGE_SIZE as u64)
                .ok_or(ElfError::Overflow)?;
        }
    }

    // Map all four stack pages even when the initial frame only covers the
    // top one, then copy the frame through the same identity-mapped sink.
    let mut page = USER_STACK_BOTTOM;
    while page < USER_LIMIT {
        sink.page_for(page, USER_RW)?;
        page += PAGE_SIZE as u64;
    }
    sink.write_bytes(stack.start, &stack.bytes)?;

    Ok(LoadedUser {
        entry,
        stack_top: stack.start,
        brk,
    })
}

/// Size of the initial stack frame for `argv` and `envp`.
///
/// Returns `None` when the size overflows `usize`. Callers use this to report
/// `E2BIG` before cloning an address space; it does not check the 64 KiB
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

mod map;

pub(crate) use map::map_page;
pub use map::{map_anon, map_page_bytes, map_page_phys, map_pages_bytes, map_zero_page};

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

fn build_initial_stack(argv: &[String], envp: &[String]) -> Result<InitialStack, ElfError> {
    let layout = stack_layout(argv, envp).ok_or(ElfError::Overflow)?;
    let mut bytes: Vec<u8> = Vec::new();
    bytes
        .try_reserve_exact(layout.total)
        .map_err(|_| ElfError::NoMemory)?;
    bytes.resize(layout.total, 0);

    put_u64(
        &mut bytes,
        0,
        u64::try_from(argv.len()).map_err(|_| ElfError::Overflow)?,
    )?;
    let mut table_cursor = 8;
    let mut string_cursor = layout.table_len;

    for text in argv {
        let pointer = layout
            .start
            .checked_add(u64::try_from(string_cursor).map_err(|_| ElfError::Overflow)?)
            .ok_or(ElfError::Overflow)?;
        put_u64(&mut bytes, table_cursor, pointer)?;
        table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;
        copy_string(&mut bytes, string_cursor, text)?;
        string_cursor = string_cursor
            .checked_add(text.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(ElfError::Overflow)?;
    }
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;

    for text in envp {
        let pointer = layout
            .start
            .checked_add(u64::try_from(string_cursor).map_err(|_| ElfError::Overflow)?)
            .ok_or(ElfError::Overflow)?;
        put_u64(&mut bytes, table_cursor, pointer)?;
        table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;
        copy_string(&mut bytes, string_cursor, text)?;
        string_cursor = string_cursor
            .checked_add(text.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(ElfError::Overflow)?;
    }
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;

    // Minimal auxv: AT_NULL, 0.
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;
    put_u64(&mut bytes, table_cursor, 0)?;
    table_cursor = table_cursor.checked_add(8).ok_or(ElfError::Overflow)?;

    if table_cursor != layout.table_len || string_cursor > layout.total {
        return Err(ElfError::Overflow);
    }
    if !layout.start.is_multiple_of(16) {
        return Err(ElfError::Overflow);
    }

    Ok(InitialStack {
        bytes,
        start: layout.start,
    })
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<(), ElfError> {
    let end = offset.checked_add(8).ok_or(ElfError::Overflow)?;
    bytes
        .get_mut(offset..end)
        .ok_or(ElfError::Overflow)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn copy_string(bytes: &mut [u8], offset: usize, text: &str) -> Result<(), ElfError> {
    let end = offset.checked_add(text.len()).ok_or(ElfError::Overflow)?;
    // The layout reserves one NUL byte after every string.
    if end >= bytes.len() {
        return Err(ElfError::Overflow);
    }
    bytes
        .get_mut(offset..end)
        .ok_or(ElfError::Overflow)?
        .copy_from_slice(text.as_bytes());
    Ok(())
}

struct UserSink<'a, M: PageTableMemory, F: FrameSource> {
    builder: &'a mut PageTableBuilder<M, F>,
    /// Sorted page -> frame map. A sorted vector is used instead of a
    /// `BTreeMap` because every growth step must be fallible: a large `.bss`
    /// or image must return `ENOMEM` instead of aborting on allocator OOM.
    pages: Vec<(u64, Frame)>,
}

impl<M: PageTableMemory, F: FrameSource> UserSink<'_, M, F> {
    fn frame_for(&self, page: u64) -> Option<Frame> {
        self.pages
            .binary_search_by_key(&page, |(candidate, _)| *candidate)
            .ok()
            .map(|index| self.pages[index].1)
    }

    #[inline(never)]
    fn page_for(&mut self, page: u64, flags: PageFlags) -> Result<Frame, ElfError> {
        if !(USER_BASE..USER_LIMIT).contains(&page) {
            return Err(ElfError::SegmentOutOfBounds { index: 0 });
        }
        if let Some(frame) = self.frame_for(page) {
            return Ok(frame);
        }

        // Reserve the vector slot before allocating the frame so an exhausted
        // heap cannot leak a freshly mapped page.
        self.pages.try_reserve(1).map_err(|_| ElfError::NoMemory)?;
        let frame = self
            .builder
            .frames_mut()
            .alloc_frame()
            .ok_or(ElfError::NoMemory)?;
        // SAFETY: the frame is identity-mapped and owned by the builder.
        unsafe {
            core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
        }
        if let Err(error) = map_page(self.builder, page, frame.start(), flags) {
            self.builder.frames_mut().free_frame(frame);
            return Err(error);
        }
        let position = self
            .pages
            .binary_search_by_key(&page, |(candidate, _)| *candidate)
            .unwrap_or_else(|index| index);
        self.pages.insert(position, (page, frame));
        Ok(frame)
    }

    #[inline(never)]
    fn write_bytes(&mut self, address: u64, data: &[u8]) -> Result<(), ElfError> {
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
                dst[in_page..in_page + chunk].copy_from_slice(&data[offset..offset + chunk]);
            }
            offset += chunk;
        }
        Ok(())
    }

    /// Zero `[address, address + len)` page by page without a staging buffer.
    ///
    /// Large `.bss` segments (tens of MiB) used to require a matching heap
    /// vector; the frames themselves are already zeroed when allocated and
    /// this only clears the requested tail inside each mapped page.
    #[inline(never)]
    fn write_zeros(&mut self, address: u64, len: u64) -> Result<(), ElfError> {
        let mut offset = 0u64;
        while offset < len {
            let current = address.checked_add(offset).ok_or(ElfError::Overflow)?;
            let page = page_of(current);
            let in_page = (current - page) as usize;
            let remaining = usize::try_from(len - offset).map_err(|_| ElfError::Overflow)?;
            let chunk = core::cmp::min(PAGE_SIZE - in_page, remaining);
            let frame = self.page_for(page, USER_RW)?;
            // SAFETY: the frame is identity-mapped and owned by the loader;
            // `in_page + chunk` is bounded by `PAGE_SIZE`.
            unsafe {
                let dst =
                    core::slice::from_raw_parts_mut(frame.start().get() as *mut u8, PAGE_SIZE);
                dst[in_page..in_page + chunk].fill(0);
            }
            offset = offset.checked_add(chunk as u64).ok_or(ElfError::Overflow)?;
        }
        Ok(())
    }
}

impl<M: PageTableMemory, F: FrameSource> SegmentSink for UserSink<'_, M, F> {
    fn write(&mut self, vaddr: u64, data: &[u8]) -> Result<(), ElfError> {
        self.write_bytes(vaddr, data)
    }

    fn zero(&mut self, vaddr: u64, len: u64) -> Result<(), ElfError> {
        self.write_zeros(vaddr, len)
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
        assert!(build_initial_stack(core::slice::from_ref(&big), &[]).is_err());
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
        assert_eq!(USER_HIGH_MAIN_LIMIT, USER_HIGH_BASE + 272 * 1024 * 1024);
        assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);

        assert_eq!(USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE, 8 * 1024 * 1024);
        assert_eq!(
            USER_HIGH_MAIN_BASE - USER_HIGH_INTERP_LIMIT,
            8 * 1024 * 1024
        );
        assert_eq!(
            USER_HIGH_MAIN_LIMIT - USER_HIGH_MAIN_BASE,
            256 * 1024 * 1024
        );
        assert_eq!(
            USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE,
            256 * 1024 * 1024
        );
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
