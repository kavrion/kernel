//! Memory-management syscalls.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::KernelResult;
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::user_page_present;
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};

use crate::process::Vma;
use crate::user::USER_STACK_BOTTOM;

/// `brk(addr)`: report or move the current program break.
///
/// A failed growth returns the previous break instead of an error, matching
/// the Linux contract. `0` reports the current break.
pub(super) fn sys_brk(address: u64) -> i64 {
    match crate::process::brk(address) {
        Ok(brk) => brk as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mmap(addr, length, prot, flags, fd, offset)`.
///
/// Anonymous mappings are placed in the high user region. File mappings also
/// accept `MAP_SHARED` writable when the inode opts into shared writable
/// mappings; other writable shared file mappings return `EINVAL`. `addr` is a
/// hint unless `MAP_FIXED` is present. Zero length, unknown protection bits,
/// writable plus executable on a non-anonymous mapping, a non-anonymous
/// mapping without sharing or an unaligned file offset return `EINVAL`;
/// exhausted memory returns `ENOMEM`. Anonymous private mappings accept
/// `PROT_WRITE | PROT_EXEC` for Linux ABI compatibility (libffi/ctypes/JITs).
pub(super) fn sys_mmap(
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> i64 {
    match crate::process::mmap(address, length, protection, flags, fd as i64, offset) {
        Ok(address) => address as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mremap(old_address, old_size, new_size, flags, new_address)`.
///
/// Resizes or relocates a high-region mapping. In-place shrinking and growth
/// into a free adjacent gap do not need `MREMAP_MAYMOVE`; moving to a free gap
/// requires it and `MREMAP_FIXED` places the result at `new_address` while
/// replacing the destination range. Validation errors map to `EINVAL`,
/// `EFAULT` or `ENOMEM` as in Linux.
pub(super) fn sys_mremap(
    old_address: u64,
    old_size: u64,
    new_size: u64,
    flags: u64,
    new_address: u64,
) -> i64 {
    match crate::process::VmaTable::mremap(old_address, old_size, new_size, flags, new_address) {
        Ok(address) => match i64::try_from(address) {
            Ok(address) => address,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `munmap(addr, length)`: release high mappings, frames and page-cache pins.
///
/// Shared writable file mappings write their modified pages back to the inode
/// before the pins are released.
pub(super) fn sys_munmap(address: u64, length: u64) -> i64 {
    match crate::process::munmap(address, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Known `MADV_*` advice values (Linux x86_64).
const MADV_NORMAL: u64 = 0;
const MADV_RANDOM: u64 = 1;
const MADV_SEQUENTIAL: u64 = 2;
const MADV_WILLNEED: u64 = 3;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_REMOVE: u64 = 9;
const MADV_DONTFORK: u64 = 10;
const MADV_DOFORK: u64 = 11;
const MADV_MERGEABLE: u64 = 12;
const MADV_UNMERGEABLE: u64 = 13;
const MADV_HUGEPAGE: u64 = 14;
const MADV_NOHUGEPAGE: u64 = 15;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MADV_WIPEONFORK: u64 = 18;
const MADV_KEEPONFORK: u64 = 19;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const MADV_HWPOISON: u64 = 100;
const MADV_SOFT_OFFLINE: u64 = 101;
const MADV_GUARD_INSTALL: u64 = 102;
const MADV_GUARD_REMOVE: u64 = 103;

/// `madvise(addr, length, advice)`: reclaim private pages for DONTNEED/FREE.
///
/// `MADV_DONTNEED` and `MADV_FREE` drop present private high pages while
/// keeping their VMAs, so the next access faults in zeroed anonymous pages or
/// reloads private file pages from the page cache. Low-window advice keeps the
/// previous no-op behavior; every other known advice is still accepted as a
/// no-op and unknown advice is `EINVAL`.
pub(super) fn sys_madvise(address: u64, length: u64, advice: u64) -> i64 {
    match advice {
        MADV_DONTNEED | MADV_FREE => match crate::process::madvise_drop(address, length) {
            Ok(()) => 0,
            Err(KernelError::NotFound) => Errno::ENOMEM.as_i64(),
            Err(error) => error.as_errno().as_i64(),
        },
        MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_REMOVE
        | MADV_DONTFORK | MADV_DOFORK | MADV_MERGEABLE | MADV_UNMERGEABLE | MADV_HUGEPAGE
        | MADV_NOHUGEPAGE | MADV_DONTDUMP | MADV_DODUMP | MADV_WIPEONFORK | MADV_KEEPONFORK
        | MADV_COLD | MADV_PAGEOUT | MADV_POPULATE_READ | MADV_POPULATE_WRITE | MADV_HWPOISON
        | MADV_SOFT_OFFLINE | MADV_GUARD_INSTALL | MADV_GUARD_REMOVE => 0,
        _ => Errno::EINVAL.as_i64(),
    }
}

/// `mincore(addr, length, vec)`: report whether each page is resident.
///
/// The vector receives one byte per page (`1` when a present leaf exists in
/// the current address space, `0` otherwise). `addr` must be page-aligned and
/// `length` nonzero; the vector must be writable user memory.
pub(super) fn sys_mincore(address: u64, length: u64, vec: u64) -> i64 {
    if !address.is_multiple_of(PAGE_SIZE as u64) || length == 0 {
        return Errno::EINVAL.as_i64();
    }
    let Some(end) = address
        .checked_add(length)
        .and_then(crate::user::page_align_up)
    else {
        return Errno::EINVAL.as_i64();
    };
    let Some(pages) = usize::try_from((end - address) / PAGE_SIZE as u64).ok() else {
        return Errno::ENOMEM.as_i64();
    };
    let Some(root) = crate::process::current_root() else {
        return Errno::EFAULT.as_i64();
    };
    let Some(buffer) = super::user::user_slice_mut(vec, pages) else {
        return Errno::EFAULT.as_i64();
    };
    let mapping_slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let ranges: Vec<(u64, u64)> = crate::process::with_table(mapping_slot, |vmas| {
        vmas.as_slice()
            .iter()
            .flatten()
            .map(|vma| (vma.start, vma.end))
            .collect()
    })
    .unwrap_or_default();
    let mut page = address;
    for slot in buffer.iter_mut() {
        let present = user_page_present(&IdentityPageMemory, root, page);
        let mapped = present
            || ranges
                .iter()
                .any(|(start, range_end)| *start <= page && page < *range_end);
        if !mapped {
            // Linux reports ENOMEM when the range contains an unmapped page;
            // gnulib/grep binary-searches mappings with mincore and relies on
            // this to stop at gaps.
            return Errno::ENOMEM.as_i64();
        }
        *slot = u8::from(present);
        page = page.saturating_add(PAGE_SIZE as u64);
    }
    0
}

/// `mprotect(addr, length, prot)`: update high mapping permissions.
///
/// Shared writable mappings keep their page-cache pins when write permission
/// is enabled; other shared file mappings reject the transition with `EINVAL`.
/// Writable plus executable is accepted only over anonymous private VMAs;
/// file and device VMAs reject it with `EINVAL`. An uncovered range is
/// reported as `ENOMEM`, matching Linux.
pub(super) fn sys_mprotect(address: u64, length: u64, protection: u64) -> i64 {
    match crate::process::mprotect(address, length, protection) {
        Ok(()) => 0,
        Err(KernelError::NotFound) => Errno::ENOMEM.as_i64(),
        Err(error) => error.as_errno().as_i64(),
    }
}

const MS_ASYNC: u64 = 0x01;
const MS_INVALIDATE: u64 = 0x02;
const MS_SYNC: u64 = 0x04;
const MS_FLAGS: u64 = MS_ASYNC | MS_INVALIDATE | MS_SYNC;
const PAGE: u64 = PAGE_SIZE as u64;

/// `msync(addr, length, flags)`: flush shared file mappings in the range.
///
/// Exactly one of `MS_ASYNC`/`MS_SYNC` is required and unknown flag bits are
/// rejected; `MS_INVALIDATE` is accepted as a no-op because pages pinned by
/// live VMAs cannot be invalidated. Both sync modes perform synchronous
/// writeback of dirty shared mappings. The low user window keeps the no-op
/// behavior of `munmap`/`mprotect`; an uncovered high range is `ENOMEM`.
pub(super) fn sys_msync(address: u64, length: u64, flags: u64) -> i64 {
    match msync(address, length, flags) {
        Ok(()) => 0,
        Err(KernelError::NotFound) => Errno::ENOMEM.as_i64(),
        Err(error) => error.as_errno().as_i64(),
    }
}

fn msync(address: u64, length: u64, flags: u64) -> KernelResult<()> {
    if flags & !MS_FLAGS != 0
        || flags & MS_ASYNC != 0 && flags & MS_SYNC != 0
        || flags & (MS_ASYNC | MS_SYNC) == 0
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if length == 0 {
        return Ok(());
    }
    let end = address
        .checked_add(length)
        .and_then(crate::user::page_align_up)
        .ok_or(KernelError::Abi(Errno::EINVAL))?;
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if !high {
        return if low {
            Ok(())
        } else {
            Err(KernelError::Abi(Errno::EINVAL))
        };
    }
    let slot = crate::process::current_resource_slot().ok_or(KernelError::WouldBlock)?;
    let segments = crate::process::with_table(slot, |vmas| -> KernelResult<Vec<(Vma, u64, u64)>> {
        let mut segments = Vec::new();
        let mut cursor = address;
        while cursor < end {
            let vma = vmas
                .as_slice()
                .iter()
                .flatten()
                .find(|vma| vma.start <= cursor && cursor < vma.end)
                .copied()
                .ok_or(KernelError::NotFound)?;
            let segment_end = vma.end.min(end);
            segments.push((vma, cursor, segment_end));
            cursor = segment_end;
        }
        Ok(segments)
    })
    .ok_or(KernelError::WouldBlock)??;
    for (vma, segment_start, segment_end) in segments {
        vma.writeback_shared_range(segment_start, segment_end)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::syscall::nr;

    #[test]
    fn msync_validates_flags_alignment_and_range() {
        assert_eq!(sys_msync(USER_HIGH_BASE, 0, MS_SYNC), 0);
        assert_eq!(
            sys_msync(USER_HIGH_BASE + 1, PAGE, MS_SYNC),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(sys_msync(USER_BASE, PAGE, 0), Errno::EINVAL.as_i64());
        assert_eq!(
            sys_msync(USER_BASE, PAGE, MS_SYNC | MS_ASYNC),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(sys_msync(USER_BASE, PAGE, 0x08), Errno::EINVAL.as_i64());
        assert_eq!(
            sys_msync(USER_BASE, u64::MAX, MS_SYNC),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(sys_msync(USER_BASE, PAGE, MS_ASYNC | MS_INVALIDATE), 0);
        assert_eq!(
            crate::syscall::dispatch(nr::MSYNC, USER_HIGH_BASE, PAGE, MS_SYNC, 0, 0, 0),
            Errno::EAGAIN.as_i64()
        );
    }

    #[test]
    fn large_synthetic_pie_elf_beyond_64_mib_plans_in_the_high_window() {
        use kernel_libs::elf::{
            EHDR_SIZE, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ET_DYN, EV_CURRENT, PF_R, PF_X,
            PHDR_SIZE, PT_LOAD,
        };

        let segment_bytes: u64 = 96 * 1024 * 1024;
        let mut image = alloc::vec![0u8; PAGE as usize];
        image[..4].copy_from_slice(&ELF_MAGIC);
        image[4] = ELFCLASS64;
        image[5] = ELFDATA2LSB;
        image[6] = EV_CURRENT as u8;
        image[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[20..24].copy_from_slice(&EV_CURRENT.to_le_bytes());
        image[24..32].copy_from_slice(&(PAGE).to_le_bytes());
        image[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
        image[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
        image[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = EHDR_SIZE;
        image[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&0u64.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&0u64.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&(PAGE).to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&segment_bytes.to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&(PAGE).to_le_bytes());

        let header = kernel_libs::elf::Elf64Header::parse(&image).expect("ELF header");
        let plan = crate::dynamic::plan_main(&header, &image).expect("high PIE plan");
        assert!(plan.high);
        assert_eq!(plan.bias, crate::user::USER_HIGH_MAIN_BASE);
        assert!(plan.entry >= crate::user::USER_HIGH_MAIN_BASE);
        assert!(plan.bias + segment_bytes <= crate::user::USER_HIGH_MAIN_LIMIT);
    }
}
