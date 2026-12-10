//! Dynamic ELF loading: `PT_INTERP`, ET_DYN bias, high interpreter and stack.
//!
//! `execve` uses this module when the main image requests an interpreter. The
//! pure helpers compute the load biases, the `AT_PHDR` address and the SysV
//! stack (including the full auxv); [`load`] materializes the main image, the
//! interpreter and the 8 MiB high stack through the caller's
//! [`PageTableBuilder`].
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
//! high window but `malloc`/`brk` still grow in the low window.

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::{FrameSource, PageTableBuilder, PageTableMemory};
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_fs::path::MAX_PATH_LEN;
use kernel_libs::elf::{
    ET_DYN, ET_EXEC, Elf64Header, PHDR_SIZE, PT_GNU_STACK, PT_INTERP, ProgramHeader,
};

use crate::user::{
    self, LoadedUser, USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT,
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP, USER_RW, USER_STACK_BOTTOM,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// Maximum interpreter file size, equal to the 8 MiB interpreter window.
pub(crate) const MAX_INTERP_BYTES: u64 = USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE;

/// `AT_*` auxiliary vector tags used by the initial stack.
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;

/// Conservative x86_64 feature bits: FPU, TSC, CMOV, FXSR, SSE and SSE2.
const HWCAP_BASE: u64 = 0x0700_8011;
/// `sysconf(_SC_CLK_TCK)` for the kernel tick.
const CLKTCK: u64 = 100;
/// Number of auxv pairs written, including the trailing `AT_NULL`.
const AUX_PAIRS: u64 = 18;

/// Program-header address, entry and break for the main image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MainPlan {
    /// ELF load bias: zero for `ET_EXEC`, `USER_BASE - min_vaddr` or
    /// `USER_HIGH_MAIN_BASE - min_vaddr` for `ET_DYN`.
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

/// Values the kernel supplies to glibc through the auxiliary vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuxvValues {
    pub phdr: u64,
    pub phnum: u64,
    pub base: u64,
    pub entry: u64,
}

/// A SysV initial stack built for the 8 MiB high stack.
pub(crate) struct HighStack {
    /// Frame contents; `start` is the address of `argc` and the initial `rsp`.
    pub bytes: Vec<u8>,
    pub start: u64,
}

/// Parse the first `PT_INTERP` path of `elf`.
///
/// Returns `Some(None)` when the image has no interpreter, `Some(Some(path))`
/// for a valid absolute NUL-terminated path, and `None` for a malformed or
/// duplicated header. The path must fit in `PATH_MAX` (including the NUL),
/// contain no interior NUL and be valid UTF-8 for the VFS.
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
/// `ET_EXEC` images keep bias zero and must lie inside
/// `USER_BASE..USER_STACK_BOTTOM`. `ET_DYN` images first try the low bias so
/// the lowest page-aligned `PT_LOAD` starts at `USER_BASE`; if the image does
/// not fit below the low stack it is biased to `USER_HIGH_MAIN_BASE` and must
/// stay inside `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT` with `high = true`.
/// A high main keeps `brk = USER_BASE` so `malloc`/`brk` still grow in the low
/// window. Every `PT_LOAD` must be W^X and an executable `PT_GNU_STACK` is
/// rejected.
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
                (end <= USER_STACK_BOTTOM).then_some((bias, end))
            });
            match low {
                Some((bias, end)) => {
                    let brk = user::page_align_up(end)?;
                    if brk > USER_STACK_BOTTOM {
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
    if high {
        if !(USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT).contains(&entry) || entry >= end {
            return None;
        }
    } else if !(USER_BASE..USER_STACK_BOTTOM).contains(&entry) || entry >= end {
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

/// Validate the segment table shared by main and interpreter images.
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

/// Build the SysV initial stack for a dynamic image.
///
/// Layout, from `rsp` upwards: `argc`, argv pointers and NULL, envp pointers
/// and NULL, the auxv pairs (ending in `AT_NULL`), `execfn`, argv/env strings,
/// 16 random bytes and padding. `start` is 16-byte aligned, the total never
/// exceeds [`crate::user::USER_HIGH_STACK_SIZE`], and `AT_RANDOM`/`AT_EXECFN`
/// point inside the same frame.
pub(crate) fn build_stack(
    argv: &[String],
    envp: &[String],
    execfn: &str,
    auxv: &AuxvValues,
    random: &[u8; 16],
) -> Option<HighStack> {
    let layout = stack_layout(argv, envp, execfn)?;
    let mut bytes = alloc::vec![0u8; layout.total];

    put_u64(&mut bytes, 0, u64::try_from(argv.len()).ok()?)?;
    let mut table = 8usize;
    let mut strings = layout.table_len;

    let execfn_offset = strings;
    copy_string(&mut bytes, strings, execfn)?;
    strings = strings.checked_add(execfn.len())?.checked_add(1)?;

    for argument in argv {
        let pointer = layout.start.checked_add(u64::try_from(strings).ok()?)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table.checked_add(8)?;
        copy_string(&mut bytes, strings, argument)?;
        strings = strings.checked_add(argument.len())?.checked_add(1)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table.checked_add(8)?;

    for variable in envp {
        let pointer = layout.start.checked_add(u64::try_from(strings).ok()?)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table.checked_add(8)?;
        copy_string(&mut bytes, strings, variable)?;
        strings = strings.checked_add(variable.len())?.checked_add(1)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table.checked_add(8)?;

    if strings != layout.random_offset {
        return None;
    }
    let random_start = layout.random_offset;
    bytes
        .get_mut(random_start..random_start.checked_add(16)?)?
        .copy_from_slice(random);
    let random_pointer = layout
        .start
        .checked_add(u64::try_from(random_start).ok()?)?;
    let execfn_pointer = layout
        .start
        .checked_add(u64::try_from(execfn_offset).ok()?)?;

    let pairs = [
        (AT_PHDR, auxv.phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, auxv.phnum),
        (AT_PAGESZ, PAGE),
        (AT_BASE, auxv.base),
        (AT_FLAGS, 0),
        (AT_ENTRY, auxv.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, HWCAP_BASE),
        (AT_HWCAP2, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, random_pointer),
        (AT_EXECFN, execfn_pointer),
        (AT_CLKTCK, CLKTCK),
        (AT_NULL, 0),
    ];
    for (key, value) in pairs {
        put_u64(&mut bytes, table, key)?;
        table = table.checked_add(8)?;
        put_u64(&mut bytes, table, value)?;
        table = table.checked_add(8)?;
    }

    if table != layout.table_len || !layout.start.is_multiple_of(16) {
        return None;
    }

    Some(HighStack {
        bytes,
        start: layout.start,
    })
}

/// Size in bytes of the dynamic initial stack for `argv`, `envp` and `execfn`.
///
/// Returns `None` when the frame does not fit in the 8 MiB high stack.
pub(crate) fn stack_size(argv: &[String], envp: &[String], execfn: &str) -> Option<u64> {
    u64::try_from(stack_layout(argv, envp, execfn)?.total).ok()
}

/// Materialize the main image, the optional interpreter and the high stack.
///
/// Runs inside the caller's `with_frames` scope. A low main image lands in the
/// low window; a large `ET_DYN` main lands in
/// `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT`. The interpreter stays in its
/// 8 MiB window below the main window and the stack occupies the full 8 MiB
/// reserve at the top. Returns the interpreter entry point when present.
pub(crate) fn load<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    main_elf: &[u8],
    main: &MainPlan,
    interpreter: Option<(&[u8], &InterpPlan)>,
    stack: &HighStack,
) -> Option<LoadedUser> {
    let mut pages = BTreeMap::new();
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

    Some(LoadedUser {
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
    pages: &mut BTreeMap<u64, ImagePage>,
) -> Option<()> {
    let header = Elf64Header::parse(elf).ok()?;
    header.validate_image(elf).ok()?;
    let file_len = u64::try_from(elf.len()).ok()?;

    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        if phase.p_filesz > phase.p_memsz {
            return None;
        }
        let flags = segment_flags(&phase)?;
        let vaddr = bias.checked_add(phase.p_vaddr)?;
        let memory_end = vaddr.checked_add(phase.p_memsz)?;
        let file_end = vaddr.checked_add(phase.p_filesz)?;
        let file_offset_end = phase.p_offset.checked_add(phase.p_filesz)?;
        if file_offset_end > file_len {
            return None;
        }
        let end = user::page_align_up(memory_end)?;
        if vaddr < bounds.0 || end > bounds.1 {
            return None;
        }

        let mut page = user::page_align_down(vaddr);
        while page < end {
            let page_end = page.checked_add(PAGE)?;
            let slot = match pages.entry(page) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let frame = builder.frames_mut().alloc_frame()?;
                    zero_frame(frame);
                    entry.insert(ImagePage { frame, flags })
                }
            };
            let merged = slot.flags.union(flags);
            if merged.is_wx() {
                return None;
            }
            slot.flags = merged;

            let copy_start = core::cmp::max(page, vaddr);
            let copy_end = core::cmp::min(page_end, file_end);
            if copy_start < copy_end {
                let source =
                    usize::try_from(phase.p_offset.checked_add(copy_start.checked_sub(vaddr)?)?)
                        .ok()?;
                let len = usize::try_from(copy_end.checked_sub(copy_start)?).ok()?;
                let destination = usize::try_from(copy_start.checked_sub(page)?).ok()?;
                let data = elf.get(source..source.checked_add(len)?)?;
                copy_into_frame(slot.frame, destination, data)?;
            }

            let bss_start = core::cmp::max(page, file_end);
            let bss_end = core::cmp::min(page_end, memory_end);
            if bss_start < bss_end {
                let destination = usize::try_from(bss_start.checked_sub(page)?).ok()?;
                let len = usize::try_from(bss_end.checked_sub(bss_start)?).ok()?;
                zero_frame_range(slot.frame, destination, len)?;
            }
            page = page_end;
        }
    }

    for (page, entry) in pages.iter() {
        if *page < bounds.0 || *page >= bounds.1 {
            continue;
        }
        if entry.flags.is_wx() {
            return None;
        }
        user::map_page(builder, *page, entry.frame.start(), entry.flags).ok()?;
    }
    Some(())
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

/// Register high-region VMAs for the main image, interpreter and stack.
///
/// The loader maps the pages directly, but ld.so later calls `mprotect` on its
/// own and the main image's `PT_GNU_RELRO` ranges, and the generic high-region
/// path requires a covering VMA. A high main registers every `PT_LOAD`; the
/// interpreter and the dynamic stack are registered for the same reason.
/// Segments that share a page or a full table are tolerated: the first
/// covering entry is enough for a later `mprotect`.
pub(crate) fn register_vmas(
    slot: usize,
    main_elf: &[u8],
    main: &MainPlan,
    interp_elf: &[u8],
    interp: &InterpPlan,
) {
    let _ = crate::process::with_table(slot, |vmas| {
        if main.high {
            register_image_vmas(vmas, main_elf, main.bias);
        }
        register_image_vmas(vmas, interp_elf, interp.bias);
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
) -> Option<()> {
    let stack_end = stack
        .start
        .checked_add(u64::try_from(stack.bytes.len()).ok()?)?;
    if stack.start < USER_HIGH_STACK_BOTTOM || stack_end > USER_HIGH_STACK_TOP {
        return None;
    }

    let mut page = USER_HIGH_STACK_BOTTOM;
    while page < USER_HIGH_STACK_TOP {
        let frame = builder.frames_mut().alloc_frame()?;
        zero_frame(frame);

        let page_end = page.checked_add(PAGE)?;
        let copy_start = core::cmp::max(page, stack.start);
        let copy_end = core::cmp::min(page_end, stack_end);
        if copy_start < copy_end {
            let source = usize::try_from(copy_start.checked_sub(stack.start)?).ok()?;
            let len = usize::try_from(copy_end.checked_sub(copy_start)?).ok()?;
            let destination = usize::try_from(copy_start.checked_sub(page)?).ok()?;
            let data = stack.bytes.get(source..source.checked_add(len)?)?;
            copy_into_frame(frame, destination, data)?;
        }
        user::map_page(builder, page, frame.start(), USER_RW).ok()?;
        page = page_end;
    }
    Some(())
}

/// Dynamic stack metadata computed from `argv`, `envp` and `execfn`.
struct StackLayout {
    table_len: usize,
    random_offset: usize,
    total: usize,
    start: u64,
}

/// Compute the 8 MiB stack frame layout, or `None` when it does not fit.
fn stack_layout(argv: &[String], envp: &[String], execfn: &str) -> Option<StackLayout> {
    // argc + argv pointers + NULL + envp pointers + NULL + auxv pairs.
    let table_len = argv
        .len()
        .checked_add(envp.len())?
        .checked_add(2 * AUX_PAIRS as usize)?
        .checked_add(3)?
        .checked_mul(8)?;

    let mut strings = table_len;
    strings = strings.checked_add(execfn.len())?.checked_add(1)?;
    for text in argv.iter().chain(envp.iter()) {
        strings = strings.checked_add(text.len())?.checked_add(1)?;
    }
    let random_offset = strings;
    strings = strings.checked_add(16)?;
    let total = strings.checked_add(15)? & !15;

    let total_u64 = u64::try_from(total).ok()?;
    if total_u64 > USER_HIGH_STACK_TOP - USER_HIGH_STACK_BOTTOM {
        return None;
    }
    let start = USER_HIGH_STACK_TOP.checked_sub(total_u64)?;
    if start < USER_HIGH_STACK_BOTTOM || !start.is_multiple_of(16) {
        return None;
    }
    Some(StackLayout {
        table_len,
        random_offset,
        total,
        start,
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
