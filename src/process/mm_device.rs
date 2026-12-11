//! Device VMA materialization and protection.
//!
//! Device mappings keep their frames owned by the driver. The VMA only stores a
//! `kernel_fs::char` token, so every helper here works on a token lookup and
//! never assumes ownership of the physical pages. Leaves are always `SHARED`:
//! `munmap` clears the PTE without returning the frame to the allocator, and
//! the driver frees it when its own mapping count reaches zero.

use alloc::sync::Arc;

use kernel_core::mem::{Frame, PageFlags};
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;

use kernel_core::mem::PAGE_SIZE;

use super::mm::page_flags;
use super::vma::{Vma, with_table};

const PAGE: u64 = PAGE_SIZE as u64;

/// Roll back a device mapping registered before its VMA is published.
///
/// The guard is disarmed once the VMA insert succeeds; from then on the VMA
/// table owns the token and `remove_range_reporting` releases it. Dropping the
/// guard while a `VMA_TABLES` closure is still running would deadlock, so the
/// guard lives in the `mmap` frame and every closure returns before it drops.
pub(super) struct DeviceMapGuard {
    token: u64,
    pages: u64,
    armed: bool,
}

impl DeviceMapGuard {
    pub(super) fn new(token: u64, pages: u64) -> Self {
        Self {
            token,
            pages,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DeviceMapGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = kernel_fs::char::release_device_mapping(self.token, 0, self.pages);
        }
    }
}

/// Materialize a device VMA from the mapping's physical pages.
///
/// Every leaf is marked `SHARED` so unmapping clears the PTE without returning
/// the frame to the allocator; the device owns it until `DESTROY_DUMB` (or
/// until the last mapping of a closed file goes away).
pub(super) fn materialize_device(
    root: kernel_core::mem::Frame,
    start: u64,
    end: u64,
    mapping: &Arc<dyn DeviceMapping>,
    protection: u64,
) -> KernelResult<()> {
    let flags = page_flags(protection).union(PageFlags::SHARED);
    let mut page = start;
    let mut index = 0u64;
    while page < end {
        let physical = mapping.page_physical(index).ok_or(KernelError::NoMemory)?;
        if crate::user::map_page_phys(root, page, physical, flags).is_none() {
            return Err(KernelError::NoMemory);
        }
        page += PAGE;
        index += 1;
    }
    Ok(())
}

/// Change the protection of one device VMA segment.
///
/// The whole segment is prevalidated before any PTE changes; `PROT_NONE` keeps
/// the leaves present but clears `USER`, matching the generic anonymous path.
pub(super) fn mprotect_device(
    root: Frame,
    slot: usize,
    vma: &Vma,
    segment_start: u64,
    segment_end: u64,
    protection: u64,
) -> KernelResult<()> {
    let token = vma
        .file
        .map(|(token, _)| token)
        .ok_or(KernelError::NoMemory)?;
    let mapping = kernel_fs::char::device_mapping(token).ok_or(KernelError::NoMemory)?;
    if protection != 0 {
        let flags = page_flags(protection).union(PageFlags::SHARED);
        let mut page = segment_start;
        while page < segment_end {
            let index = (vma.file_offset + (page - vma.start)) / PAGE;
            mapping.page_physical(index).ok_or(KernelError::NoMemory)?;
            page += PAGE;
        }
        page = segment_start;
        while page < segment_end {
            let index = (vma.file_offset + (page - vma.start)) / PAGE;
            let physical = mapping.page_physical(index).ok_or(KernelError::NoMemory)?;
            if crate::user::map_page_phys(root, page, physical, flags).is_none() {
                return Err(KernelError::NoMemory);
            }
            page += PAGE;
        }
    }
    with_table(slot, |vmas| {
        vmas.protect_range_with_pinned(segment_start, segment_end, protection as u8, false)
    })
    .ok_or(KernelError::WouldBlock)??;
    user_space::protect_user_range(
        &mut IdentityPageMemory,
        root,
        segment_start,
        segment_end,
        page_flags(protection),
    )
}
