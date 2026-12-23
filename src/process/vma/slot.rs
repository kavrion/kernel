//! Per-slot VMA table lifecycle and teardown helpers.
//!
//! These functions own the pin ledger for a process slot: releasing a VMA's
//! page-cache/device references, resetting a slot on exec/exit, cloning the
//! table for fork and running a callback under the table lock. Teardown paths
//! avoid heap allocation so they cannot fail or panic under memory pressure.

use kernel_core::KernelResult;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;

use super::super::MAX_PROCESSES;
use super::{PAGE, VMA_TABLES, Vma, VmaKind, VmaTable};

/// Release the backing reference held by one VMA piece.
///
/// File VMAs release page-cache pins; device VMAs release the page range in
/// their mapping token. Anonymous VMAs have no reference. The caller must not
/// hold a page-table lock that the release path needs.
pub(crate) fn release_vma(vma: &Vma) {
    let pages = (vma.end - vma.start) / PAGE;
    if pages == 0 {
        return;
    }
    match vma.kind {
        VmaKind::File if vma.pinned => {
            if let Some(id) = vma.file {
                let shared_writable = vma.shared
                    && crate::page_cache::inode(id).is_some_and(|inode| inode.shared_writable());
                if shared_writable && vma.shared_dirty {
                    let _ = vma.writeback_shared_range(vma.start, vma.end);
                }
                crate::page_cache::unpin_range(id, vma.file_offset / PAGE, pages);
                if shared_writable {
                    // The inode may have changed while the page was pinned
                    // (invalidate skips pinned entries); drop any stale
                    // unpinned entries once this VMA no longer pins them.
                    crate::page_cache::invalidate(id);
                }
            }
        }
        VmaKind::Device => {
            if let Some((token, _)) = vma.file {
                // A token may already be gone when teardown races with the
                // last owner; every other error is ignored for the same
                // reason and must not abort exit or munmap.
                let _ =
                    kernel_fs::char::release_device_mapping(token, vma.file_offset / PAGE, pages);
            }
        }
        VmaKind::Anon | VmaKind::File => {}
    }
    if vma.kind == VmaKind::File
        && let Some(id) = vma.file
    {
        super::release_file_inode_if_unmapped(id);
    }
}

/// Clear the table of `slot`, releasing its page-cache pins and device
/// mappings.
///
/// Out-of-range slots are ignored. The VMA table is the pin ledger, so this is
/// the single place that guarantees an exec, exit or reap does not leak pins
/// or device-mapping references.
pub fn reset_slot(slot: usize) {
    let mut tables = VMA_TABLES.lock();
    let Some(table) = tables.get_mut(slot).and_then(|table| table.as_mut()) else {
        return;
    };
    // Move the existing allocation out instead of copying every entry into a
    // fresh vector: teardown must not allocate (it runs on exec/exit, where
    // the heap may be exhausted by a large user image).
    let released = core::mem::take(&mut table.slots);
    drop(tables);
    for vma in released.iter().flatten() {
        release_vma(vma);
    }
}

/// Copy the parent table into the child slot for `fork`.
///
/// Out-of-range slots are ignored. Device VMAs take one mapping reference in
/// the child, matching the shared PTEs copied by `clone_user_space`. The caller
/// holds `PROCESSES`, so the order is `PROCESSES -> VMA_TABLES`.
pub fn copy_slot(parent: usize, child: usize) -> KernelResult<()> {
    if parent == child || parent >= MAX_PROCESSES || child >= MAX_PROCESSES {
        return Ok(());
    }
    let mut tables = VMA_TABLES.lock();
    let (source, destination) = if parent < child {
        let (left, right) = tables.split_at_mut(child);
        (&left[parent], &mut right[0])
    } else {
        let (left, right) = tables.split_at_mut(parent);
        (&right[0], &mut left[child])
    };
    let Some(source) = source.as_ref() else {
        if let Some(destination) = destination.as_mut() {
            destination.reset();
        }
        return Ok(());
    };
    let destination = destination.get_or_insert_with(VmaTable::new);
    if let Err(error) = destination.copy_from(source) {
        destination.reset();
        return Err(error);
    }
    for vma in source.slots.iter().flatten() {
        if vma.kind == VmaKind::Device
            && let Some((token, _)) = vma.file
        {
            let _ = kernel_fs::char::retain_device_mapping(
                token,
                vma.file_offset / PAGE,
                (vma.end - vma.start) / PAGE,
            );
        }
    }
    Ok(())
}

/// Run `f` on the table of `slot`, returning `None` for an invalid slot.
///
/// The callback runs while `VMA_TABLES` is held. The caller holds `PROCESSES`
/// if both locks are needed, preserving `PROCESSES -> VMA_TABLES`.
pub fn with_table<R>(slot: usize, f: impl FnOnce(&mut VmaTable) -> R) -> Option<R> {
    let mut tables = VMA_TABLES.lock();
    let table = tables.get_mut(slot)?.get_or_insert_with(VmaTable::new);
    Some(f(table))
}

/// Address-space root currently owning each slot's VMA table.
///
/// Completion paths hold `PROCESSES` and only know the target root frame, so
/// this small registry recovers the VMA table slot without taking `PROCESSES`
/// again. Registrations clear any stale slot with the same root address.
static VMA_ROOTS: SpinLock<[u64; MAX_PROCESSES]> = SpinLock::new([0; MAX_PROCESSES]);

/// Record that `slot` owns the VMA table for `root`.
pub fn register_root(slot: usize, root: Frame) {
    if slot >= MAX_PROCESSES {
        return;
    }
    let value = root.start().get();
    let mut roots = VMA_ROOTS.lock();
    for entry in roots.iter_mut() {
        if *entry == value {
            *entry = 0;
        }
    }
    roots[slot] = value;
}

/// Slot whose VMA table belongs to `root`, if registered.
pub fn root_slot(root: Frame) -> Option<usize> {
    let value = root.start().get();
    if value == 0 {
        return None;
    }
    let roots = VMA_ROOTS.lock();
    roots.iter().position(|entry| *entry == value)
}
