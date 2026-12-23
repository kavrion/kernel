//! Program break, anonymous high mappings and VMA bookkeeping.
//!
//! The low window keeps the byte-granular `brk`. Anonymous `mmap` lives in the
//! high user region, is tracked by the per-process [`VmaTable`] and grows down
//! from the reserve below the future dynamic stack. `munmap` and `mprotect`
//! update both the page tables and the VMA table for high mappings; ranges in
//! the low window keep their previous successful no-op behavior.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use kernel_core::sync::SpinLock;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;
use kernel_fs::vfs::FileType;

use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP, USER_STACK_BOTTOM, page_align_up};

use super::mm_device::{DeviceMapGuard, materialize_device};
use super::table::{INIT_OK, PROCESSES, RLIMIT_AS, RLIMIT_DATA, mapping_target, resource_index};
pub(super) use super::vma::page_flags;
use super::vma::{
    Vma, VmaKind, VmaTable, allows_write_execute, file_sharing_policy, materialize_file,
    release_vma, with_table,
};

mod cow;
mod fault;
mod fork_pins;
mod madvise;
mod mremap;

pub(super) use cow::unmap_user_range_cow;
pub(crate) use cow::{clone_address_space_cow, destroy_address_space_cow, release_root_for_exec};

#[cfg(test)]
pub(super) use fault::fault_in_for_test;
#[cfg(not(test))]
pub(crate) use fault::fault_in_user_range;
pub(crate) use fault::{fault_in_user_range_try, handle_page_fault};
pub(crate) use madvise::madvise_drop;
#[cfg(test)]
pub(super) use madvise::madvise_for_test;

pub(super) use fork_pins::{pin_forked_file_pages, unpin_forked_file_pages};

pub(super) const PAGE: u64 = PAGE_SIZE as u64;
/// Serializes address-space mutations that update both page tables and the
/// VMA table. Threads of one process can call mmap/munmap/mprotect
/// concurrently; keeping the whole operation atomic prevents a placement from
/// materializing frames for a range that another thread just removed.
pub(crate) static MEM_LOCK: SpinLock<()> = SpinLock::new(());

#[cfg(not(test))]
static MMAP_DIAG_LOGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(not(test))]
#[allow(clippy::too_many_arguments)]
fn mmap_diag_failure(
    stage: &str,
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    vmas: usize,
    mapped: Option<u64>,
    limit: u64,
) {
    use kernel_core::console::Console;

    if MMAP_DIAG_LOGS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 16 {
        return;
    }
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: mmap fail stage=");
    console.write_str(stage);
    console.write_str(" pid=");
    console.write_u64(crate::process::current_pid());
    console.write_str(" addr=");
    console.write_hex(address);
    console.write_str(" len=");
    console.write_hex(length);
    console.write_str(" prot=");
    console.write_hex(protection);
    console.write_str(" flags=");
    console.write_hex(flags);
    console.write_str(" vmas=");
    console.write_u64(vmas as u64);
    if let Some(mapped) = mapped {
        console.write_str(" mapped=");
        console.write_hex(mapped);
    }
    console.write_str(" limit=");
    console.write_hex(limit);
    console.write_str("\n");
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn mmap_diag_failure(
    _stage: &str,
    _address: u64,
    _length: u64,
    _protection: u64,
    _flags: u64,
    _vmas: usize,
    _mapped: Option<u64>,
    _limit: u64,
) {
}

/// Drop cached user translations; host tests have no installed user CR3.
fn flush_user_tlb(start: u64, end: u64) {
    #[cfg(not(test))]
    user_space::flush_tlb_range(start, end);
    #[cfg(test)]
    let _ = (start, end);
}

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

/// Page range released when the break shrinks from `current` to `new`.
///
/// Only pages fully above the new break are unmapped; a partial page that still
/// holds bytes below the break stays mapped.
fn brk_shrink_range(current: u64, new: u64) -> Option<(u64, u64)> {
    if new >= current {
        return None;
    }
    let start = page_align_up(new)?;
    let end = page_align_up(current)?;
    (start < end).then_some((start, end))
}

#[cfg(test)]
pub(super) fn brk_shrink_range_for_test(current: u64, new: u64) -> Option<(u64, u64)> {
    brk_shrink_range(current, new)
}

/// Adjust the program break of the running process.
///
/// `0` reports the current break. Growing maps zeroed anonymous pages up to
/// the new value; a request at or beyond the guard page below the mmap region
/// fails by returning the current break, Linux-style. Shrinking unmaps and
/// releases the pages completely above the new break, preserving the partial
/// page that still holds bytes below it.
pub fn brk(new: u64) -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return if new == 0 {
            Ok(USER_BASE)
        } else {
            Err(KernelError::WouldBlock)
        };
    }

    let external_data =
        crate::syscall::limit_of_pid_for_enforcement(crate::process::current_pid(), RLIMIT_DATA)
            .map_or(u64::MAX, |limit| limit.rlim_cur);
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
        let data_limit = process.limits[RLIMIT_DATA as usize]
            .rlim_cur
            .min(external_data);
        if data_limit != u64::MAX {
            let used = new.saturating_sub(USER_BASE);
            if used > data_limit {
                return Ok(current);
            }
        }
        let start = page_align_up(current).ok_or(KernelError::InvalidArgument)?;
        let end = page_align_up(new).ok_or(KernelError::InvalidArgument)?;
        if start < end && crate::user::map_anon(process.root, start, end).is_none() {
            return Ok(current);
        }
    } else if let Some((start, end)) = brk_shrink_range(current, new) {
        let root = process.root;
        unmap_user_range_cow(root, start, end)?;
        flush_user_tlb(start, end);
    }
    process.brk = new;
    Ok(new)
}

fn validate_mmap(
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> KernelResult<(u64, bool)> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if protection & !PROT_BITS != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let anonymous = flags & MAP_ANONYMOUS != 0;
    // Linux allows writable+executable anonymous private mappings for libffi,
    // ctypes and JITs. File-backed and device mappings stay W^X-enforced.
    if protection & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC) && !anonymous {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if anonymous {
        if flags & MAP_PRIVATE == 0 || flags & MAP_SHARED != 0 || offset != 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
    } else {
        let sharing = flags & (MAP_PRIVATE | MAP_SHARED);
        if sharing == 0 || sharing == (MAP_PRIVATE | MAP_SHARED) {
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
    Ok((length, fixed))
}

/// `mmap(address, length, protection, flags, fd, offset)`.
///
/// Anonymous, file and device mappings live in the high user region. The
/// address is a hint unless `MAP_FIXED` is set; high mappings grow down from
/// [`USER_HIGH_MMAP_TOP`] and never cross the low window or the future dynamic
/// stack. `PROT_NONE` creates the VMA without frames; a later `mprotect`
/// materializes the pages. Read-only mappings of immutable files and
/// `MAP_SHARED` mappings of `shared_writable` inodes share the page cache
/// through pinned PTEs; private writable mappings keep private copies.
/// `MAP_SHARED` writable file mappings are `EINVAL` unless the inode reports
/// `kernel_fs::vfs::Inode::shared_writable`. Writability plus execution is
/// accepted for anonymous private mappings (Linux ABI compatibility for
/// libffi/ctypes/JITs) and rejected with `EINVAL` for file and device
/// mappings.
///
/// A character-device descriptor that implements `mmap` accepts only
/// `MAP_SHARED` and never `PROT_EXEC`; the driver supplies the physical pages
/// and the VMA is marked as a device mapping so teardown releases the token.
pub fn mmap(
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    let _mem = MEM_LOCK.lock();
    let (length, fixed) = validate_mmap(address, length, protection, flags, fd, offset)?;
    let slot = crate::process::current_resource_slot().ok_or(KernelError::WouldBlock)?;
    let (root, index) = mapping_target()?;
    mmap_request(
        slot, root, index, address, length, protection, flags, fd, offset, fixed,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn mmap_for_test(
    slot: usize,
    root: Frame,
    index: usize,
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    let _mem = MEM_LOCK.lock();
    let (length, fixed) = validate_mmap(address, length, protection, flags, fd, offset)?;
    mmap_request(
        slot, root, index, address, length, protection, flags, fd, offset, fixed,
    )
}

fn mapped_bytes_excluding(vmas: &VmaTable, skip: Option<(u64, u64)>) -> Option<u64> {
    let mut total = 0u64;
    for vma in vmas.as_slice().iter().flatten() {
        let mut bytes = vma.end.checked_sub(vma.start)?;
        if let Some((start, end)) = skip {
            let overlap_start = vma.start.max(start);
            let overlap_end = vma.end.min(end);
            if overlap_start < overlap_end {
                bytes = bytes.checked_sub(overlap_end.checked_sub(overlap_start)?)?;
            }
        }
        total = total.checked_add(bytes)?;
    }
    Some(total)
}

#[allow(clippy::too_many_arguments)]
fn mmap_request(
    slot: usize,
    root: Frame,
    index: usize,
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: i64,
    offset: u64,
    fixed: bool,
) -> KernelResult<u64> {
    let anonymous = flags & MAP_ANONYMOUS != 0;
    let shared = flags & MAP_SHARED != 0;
    let address_limit = super::table::rlimit_cur_for_slot(index, RLIMIT_AS as usize);

    // A character device that supports mmap owns the physical pages. Ask it
    // before the generic file path; a non-character descriptor returns
    // `None`. Device mappings are shared-only in F4.1: there is no
    // MAP_PRIVATE snapshot of a dumb buffer.
    let mut device_mapping: Option<(u64, Arc<dyn DeviceMapping>)> = None;
    let mut device_guard: Option<DeviceMapGuard> = None;
    if !anonymous && let Some(mapping) = crate::fd::fd_char_mmap(slot, fd as u64, offset, length)? {
        let pages = length / PAGE;
        // The driver already referenced these pages for the failed request;
        // release them before returning so a rejected MAP_PRIVATE/EXEC or a
        // short mapping cannot leak the device mapping count.
        if !shared {
            mapping.release(0, pages);
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if protection & PROT_EXEC != 0 {
            mapping.release(0, pages);
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if mapping.len() < length {
            mapping.release(0, pages);
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let token = kernel_fs::char::register_device_mapping(&mapping, pages);
        device_guard = Some(DeviceMapGuard::new(token, pages));
        device_mapping = Some((token, mapping));
    }

    // Resolve the file before taking the process lock where possible. The
    // returned inode stays alive through the mapping operation.
    let file = if anonymous || device_mapping.is_some() {
        None
    } else {
        if protection & PROT_EXEC != 0
            && let Ok(Some(path)) = crate::fd::fd_recorded_path(slot, fd as u64)
        {
            let mounts = crate::vfs::mount_table();
            if kernel_fs::mount::covering_mount(&mounts, &path)
                .is_some_and(|mount| mount.flags().contains(kernel_fs::mount::MountFlags::NOEXEC))
            {
                return Err(KernelError::Abi(Errno::EACCES));
            }
        }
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
        let (share_pages, shared_dirty) = file_sharing_policy(&inode, shared, protection)?;
        Some((inode, id, share_pages, shared_dirty))
    };

    let make_vma = |start: u64, end: u64| match (&device_mapping, &file) {
        (Some((token, _)), _) => Vma::device(start, end, protection as u8, *token, 0),
        (None, Some((_, id, share_pages, shared_dirty))) => {
            Vma::file(start, end, protection as u8, *id, offset)
                .with_pinned(*share_pages)
                .with_shared(shared)
                .with_shared_dirty(*shared_dirty)
        }
        (None, None) => Vma::anon(start, end, protection as u8),
    };
    let (start, end) = if fixed {
        let end = address
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        if address_limit != u64::MAX {
            let remaining = with_table(index, |vmas| {
                mapped_bytes_excluding(vmas, Some((address, end)))
            })
            .ok_or(KernelError::WouldBlock)?
            .ok_or(KernelError::NoMemory)?;
            let total = remaining.checked_add(length).ok_or(KernelError::NoMemory)?;
            if total > address_limit {
                return Err(KernelError::NoMemory);
            }
        }
        // MAP_FIXED replaces whatever was mapped in the high range.
        unmap_user_range_cow(root, address, end)?;
        let removed = with_table(index, |vmas| vmas.remove_range_reporting(address, end))
            .ok_or(KernelError::WouldBlock)??;
        // The old leaves may still be cached even with no new mapping.
        flush_user_tlb(address, end);
        release_removed(&removed);
        with_table(index, |vmas| vmas.insert(make_vma(address, end)))
            .ok_or(KernelError::WouldBlock)??;
        (address, end)
    } else {
        // Placement and insertion must share one table lock: two concurrent
        // `mmap` calls would otherwise reserve the same gap and overlap.
        with_table(index, |vmas| -> KernelResult<(u64, u64)> {
            let mapped = mapped_bytes_excluding(vmas, None);
            if address_limit != u64::MAX {
                let total = mapped.ok_or(KernelError::NoMemory)?;
                let total = total.checked_add(length).ok_or(KernelError::NoMemory)?;
                if total > address_limit {
                    mmap_diag_failure(
                        "rlimit",
                        address,
                        length,
                        protection,
                        flags,
                        vmas.len(),
                        mapped,
                        address_limit,
                    );
                    return Err(KernelError::NoMemory);
                }
            }
            let start =
                match vmas.place_top_down(USER_HIGH_MMAP_TOP, USER_HIGH_MMAP_FLOOR, length, 0) {
                    Some(start) => start,
                    None => {
                        mmap_diag_failure(
                            "place",
                            address,
                            length,
                            protection,
                            flags,
                            vmas.len(),
                            mapped,
                            address_limit,
                        );
                        return Err(KernelError::NoMemory);
                    }
                };
            let end = start
                .checked_add(length)
                .ok_or(KernelError::InvalidArgument)?;
            if let Err(error) = vmas.insert(make_vma(start, end)) {
                if matches!(error, KernelError::NoMemory) {
                    mmap_diag_failure(
                        "insert",
                        address,
                        length,
                        protection,
                        flags,
                        vmas.len(),
                        mapped,
                        address_limit,
                    );
                }
                return Err(error);
            }
            Ok((start, end))
        })
        .ok_or(KernelError::WouldBlock)??
    };
    // The VMA table now owns the mapping token. A later failure is rolled
    // back by `rollback_mapping`, which removes the VMA and releases it.
    if let Some(guard) = device_guard.as_mut() {
        guard.disarm();
    }

    if let Some((inode, id, _, _)) = &file {
        // Register even for PROT_NONE: a later mprotect needs the inode to
        // materialize file pages.
        crate::page_cache::register_inode(*id, inode);
    }

    if protection != 0 {
        // Device mappings and page-cache-shared file mappings materialize
        // eagerly. Anonymous and private non-pinned file mappings stay lazy:
        // the VMA carries the protection and the fault handler allocates a
        // zero page or loads the private file page on first touch.
        let result = if let Some((_, mapping)) = &device_mapping {
            materialize_device(root, start, end, mapping, protection)
        } else {
            match &file {
                Some((inode, id, share_pages, _)) if *share_pages => {
                    materialize_file(root, start, end, offset, *id, inode, protection, true)
                }
                _ => Ok(()),
            }
        };
        if let Err(error) = result {
            rollback_mapping(index, root, start, end);
            return Err(error);
        }
        flush_user_tlb(start, end);
    }
    Ok(start)
}

/// Release a partially materialized mapping after a failure.
fn rollback_mapping(index: usize, root: kernel_core::mem::Frame, start: u64, end: u64) {
    let _ = unmap_user_range_cow(root, start, end);
    let _ = with_table(index, |vmas| vmas.remove_range(start, end));
    flush_user_tlb(start, end);
}

fn validate_munmap(address: u64, length: u64) -> KernelResult<Option<u64>> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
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

/// `munmap(address, length)`.
///
/// High-region mappings are unmapped page by page, their frames are released
/// and the VMAs are trimmed. Shared writable VMAs write their dirty pages back
/// before releasing the page-cache pins. A range in the low window keeps the
/// previous successful no-op behavior; an unaligned or out-of-range request is
/// `EINVAL`.
pub fn munmap(address: u64, length: u64) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_munmap(address, length)? else {
        return Ok(());
    };
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let (root, index) = mapping_target()?;
    munmap_request(index, root, address, end)
}

#[cfg(test)]
pub(super) fn munmap_for_test(
    index: usize,
    root: Frame,
    address: u64,
    length: u64,
) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_munmap(address, length)? else {
        return Ok(());
    };
    munmap_request(index, root, address, end)
}

fn munmap_request(index: usize, root: Frame, address: u64, end: u64) -> KernelResult<()> {
    unmap_user_range_cow(root, address, end)?;
    let removed = with_table(index, |vmas| vmas.remove_range_reporting(address, end))
        .ok_or(KernelError::WouldBlock)??;
    flush_user_tlb(address, end);
    release_removed(&removed);
    Ok(())
}

fn validate_mprotect(address: u64, length: u64, protection: u64) -> KernelResult<Option<u64>> {
    if length == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if protection & !PROT_BITS != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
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

/// `mprotect(address, length, protection)`.
///
/// High mappings must be fully covered by VMAs; the PTEs and the VMA table are
/// updated together. A `PROT_NONE` VMA is materialized on the first request
/// that grants permissions. Shared file mappings of `shared_writable` inodes
/// keep their pins and page sharing when write permission is enabled; other
/// shared file mappings reject `PROT_WRITE` with `EINVAL`. Writable plus
/// executable is accepted only when every covered VMA is anonymous private;
/// file and device VMAs reject it with `EINVAL`. Low-window ranges keep the
/// previous successful no-op behavior.
pub fn mprotect(address: u64, length: u64, protection: u64) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_mprotect(address, length, protection)? else {
        return Ok(());
    };
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let (root, index) = mapping_target()?;
    mprotect_request(index, root, address, end, protection)
}

#[cfg(test)]
pub(super) fn mprotect_for_test(
    index: usize,
    root: Frame,
    address: u64,
    length: u64,
    protection: u64,
) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_mprotect(address, length, protection)? else {
        return Ok(());
    };
    mprotect_request(index, root, address, end, protection)
}

fn mprotect_request(
    index: usize,
    root: Frame,
    address: u64,
    end: u64,
    protection: u64,
) -> KernelResult<()> {
    // Split the range at VMA boundaries. Each piece is updated on its own so a
    // pinned mapping can be converted to private without touching its
    // neighbours.
    let segments = with_table(index, |vmas| -> KernelResult<Vec<(Vma, u64, u64)>> {
        let mut segments = Vec::new();
        let mut cursor = address;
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

    // Device pages are mapped read/write and never executable.
    if protection & PROT_EXEC != 0
        && segments
            .iter()
            .any(|(vma, _, _)| vma.kind == VmaKind::Device)
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }

    // Writable plus executable is allowed only for anonymous private VMAs
    // (libffi/ctypes/JITs); file and device mappings stay W^X-enforced.
    if protection & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC)
        && segments
            .iter()
            .any(|(vma, _, _)| !allows_write_execute(vma))
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }

    // Preflight every file segment that will read or pin pages, and every
    // device segment that still needs its mapping token. Shared writable
    // file mappings require the inode opt-in; other shared file mappings
    // reject `PROT_WRITE` here before any PTE or VMA changes.
    for (vma, _, _) in &segments {
        match vma.kind {
            VmaKind::File => {
                if let Some(id) = vma.file {
                    let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
                    let _ = file_sharing_policy(&inode, vma.shared, protection)?;
                }
            }
            VmaKind::Device => {
                let token = vma
                    .file
                    .map(|(token, _)| token)
                    .ok_or(KernelError::NoMemory)?;
                let _ = kernel_fs::char::device_mapping(token).ok_or(KernelError::NoMemory)?;
            }
            VmaKind::Anon => {}
        }
    }

    // Preflight the VMA splits so a full table fails before any PTE changes.
    let mut preview = VmaTable::new();
    with_table(index, |vmas| preview.copy_from(vmas)).ok_or(KernelError::WouldBlock)??;
    for (_, segment_start, segment_end) in &segments {
        preview.protect_range_with_pinned(*segment_start, *segment_end, protection as u8, false)?;
    }

    for (vma, segment_start, segment_end) in segments {
        if vma.kind == VmaKind::Device {
            super::mm_device::mprotect_device(
                root,
                index,
                &vma,
                segment_start,
                segment_end,
                protection,
            )?;
            continue;
        }
        let inode = vma.file.and_then(crate::page_cache::inode);
        let shared_writable = vma.kind == VmaKind::File
            && vma.shared
            && inode.as_ref().is_some_and(|inode| inode.shared_writable());
        let (wants_share, grants_dirty) = match (vma.kind, &inode) {
            (VmaKind::File, Some(inode)) => file_sharing_policy(inode, vma.shared, protection)?,
            _ => (false, false),
        };
        let first_page_present =
            user_space::user_page_present(&IdentityPageMemory, root, segment_start);
        let convert = vma.pinned && protection & PROT_WRITE != 0 && !shared_writable;
        let materialize = protection != 0 && vma.prot == 0 && !first_page_present;
        let mut pinned_after = if shared_writable {
            vma.pinned
        } else {
            vma.pinned && protection & PROT_WRITE == 0
        };
        if materialize && wants_share {
            pinned_after = true;
        }
        let dirty_after = vma.shared_dirty || grants_dirty;

        if convert {
            let Some(id) = vma.file else {
                return Err(KernelError::NoMemory);
            };
            let first_page = vma.file_page_for(segment_start)?;
            let count = (segment_end - segment_start) / PAGE;
            unmap_user_range_cow(root, segment_start, segment_end)?;
            crate::page_cache::unpin_range(id, first_page, count);
        } else if materialize && wants_share {
            let flags = page_flags(protection);
            let mut pinned = 0u64;
            let first_page = if wants_share {
                vma.file_page_for(segment_start)?
            } else {
                0
            };
            let mut page = segment_start;
            while page < segment_end {
                let outcome = match (vma.kind, vma.file) {
                    (VmaKind::File, Some(id)) => {
                        let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
                        let file_page = vma.file_page_for(page)?;
                        if wants_share {
                            match crate::page_cache::pin_page(id, &inode, file_page) {
                                Ok(data) => {
                                    pinned += 1;
                                    crate::user::map_page_phys(
                                        root,
                                        page,
                                        data.physical_address(),
                                        flags.union(PageFlags::SHARED),
                                    )
                                    .ok_or(KernelError::NoMemory)
                                }
                                Err(error) => Err(error),
                            }
                        } else {
                            match crate::page_cache::read_page(id, &inode, file_page) {
                                Ok(data) => crate::user::map_page_bytes(root, page, &data, flags)
                                    .ok_or(KernelError::NoMemory),
                                Err(error) => Err(error),
                            }
                        }
                    }
                    _ => crate::user::map_zero_page(root, page, flags).ok_or(KernelError::NoMemory),
                };
                if let Err(error) = outcome {
                    let _ = unmap_user_range_cow(root, segment_start, page);
                    if pinned > 0
                        && let Some(id) = vma.file
                    {
                        crate::page_cache::unpin_range(id, first_page, pinned);
                    }
                    return Err(error);
                }
                page += PAGE;
            }
        }

        with_table(index, |vmas| {
            vmas.protect_range_with_state(
                segment_start,
                segment_end,
                protection as u8,
                pinned_after,
                dirty_after,
            )
        })
        .ok_or(KernelError::WouldBlock)??;
        user_space::protect_user_range(
            &mut IdentityPageMemory,
            root,
            segment_start,
            segment_end,
            page_flags(protection),
        )?;
        cow::adjust_cow_protection(root, segment_start, segment_end, protection);
    }
    flush_user_tlb(address, end);
    Ok(())
}

/// Release the page-cache pins and device mapping tokens of removed VMAs.
fn release_removed(removed: &[Vma]) {
    for vma in removed {
        release_vma(vma);
    }
}

/// Return the VMA covering `addr`, if any.
fn vma_at(vmas: &VmaTable, addr: u64) -> Option<Vma> {
    vmas.as_slice()
        .iter()
        .flatten()
        .find(|vma| vma.start <= addr && addr < vma.end)
        .copied()
}
