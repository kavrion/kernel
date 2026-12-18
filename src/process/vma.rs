//! Minimal per-process VMA table for the high user region.
//!
//! The table is separate from `Process` so it stays out of the `Copy` scheduler
//! payload. It is a fixed array of sorted, non-overlapping entries; the live
//! count is recovered by scanning because removals can split one VMA into two.
//! Adjacent entries are never merged: `munmap`/`mprotect` need the original
//! boundaries until the page-table side is updated.
//!
//! The per-slot global table has its own spinlock. The lock order is
//! `PROCESSES -> VMA_TABLES`: these helpers never take `PROCESSES`, and a
//! caller that needs both must acquire `PROCESSES` first and must never take it
//! while holding `VMA_TABLES`.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::InodeRef;

use super::MAX_PROCESSES;

/// Maximum number of VMAs tracked per process.
///
/// Mesa llvmpipe maps `libLLVM`, `libgallium` and their dependency closure
/// through many small `mmap` calls with guard gaps (the previous 256-entry
/// table filled after ~251 mappings); Hyprland and Mesa llvmpipe exceed a
/// thousand mappings during startup, so keep generous headroom here.
pub const MAX_VMAS: usize = 8192;

const PAGE: u64 = PAGE_SIZE as u64;
const PROT_READ_BIT: u8 = 1 << 0;
const PROT_WRITE_BIT: u8 = 1 << 1;
const PROT_EXEC_BIT: u8 = 1 << 2;
const WX_BITS: u8 = PROT_WRITE_BIT | PROT_EXEC_BIT;

/// Backing kind of a VMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaKind {
    /// Anonymous private mapping.
    Anon,
    /// File-backed mapping.
    File,
    /// Device-memory mapping backed by a `kernel_fs::char::DeviceMapping`.
    Device,
}

/// One user mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vma {
    /// Inclusive start, 4 KiB aligned.
    pub start: u64,
    /// Exclusive end, 4 KiB aligned.
    pub end: u64,
    /// Permission bits: bit 0 read, bit 1 write, bit 2 execute.
    pub prot: u8,
    /// Backing kind.
    pub kind: VmaKind,
    /// Backing file identity `(fs_id, ino)`; only set for [`VmaKind::File`].
    pub file: Option<(u64, u64)>,
    /// Page-aligned offset of the first mapped page inside the backing file.
    ///
    /// Zero for anonymous mappings. The caller validates that the offset is
    /// 4 KiB aligned; [`VmaTable::insert`] rejects unaligned offsets.
    pub file_offset: u64,
    /// Every page of this file VMA has a page-cache pin and a shared PTE.
    ///
    /// Anonymous and device VMAs are never pinned. A file VMA is pinned while
    /// it shares page-cache pages: read-only mappings of `cache_sharable`
    /// inodes and `MAP_SHARED` mappings of `shared_writable` inodes.
    pub pinned: bool,
    /// The mapping was created with `MAP_SHARED`.
    ///
    /// Shared file mappings over inodes that do not opt into
    /// `shared_writable` remain read-only; `mprotect` rejects a write request
    /// for them instead of silently privatizing the pages.
    pub shared: bool,
    /// The shared mapping may have been written and must be written back.
    ///
    /// Set for `MAP_SHARED` writable mappings of `shared_writable` inodes and
    /// preserved when a later `mprotect` drops write permission. Teardown and
    /// `msync` write the pinned page-cache pages back to the inode only when
    /// this flag is set.
    pub shared_dirty: bool,
}

impl Vma {
    /// Anonymous mapping: no backing file and zero file offset.
    pub const fn anon(start: u64, end: u64, prot: u8) -> Self {
        Self {
            start,
            end,
            prot,
            kind: VmaKind::Anon,
            file: None,
            file_offset: 0,
            pinned: false,
            shared: false,
            shared_dirty: false,
        }
    }

    /// File-backed mapping anchored at `offset` inside `id = (fs_id, ino)`.
    ///
    /// `offset` must be 4 KiB aligned. The caller validates it;
    /// [`VmaTable::insert`] rejects unaligned offsets.
    pub const fn file(start: u64, end: u64, prot: u8, id: (u64, u64), offset: u64) -> Self {
        Self {
            start,
            end,
            prot,
            kind: VmaKind::File,
            file: Some(id),
            file_offset: offset,
            pinned: false,
            shared: false,
            shared_dirty: false,
        }
    }

    /// Device-memory mapping anchored at page `offset` inside `token`.
    ///
    /// `token` comes from `kernel_fs::char::register_device_mapping`; the
    /// `file` field stores it and `file_offset` stores the page-aligned start
    /// inside the mapping. Teardown calls the registry with the same range.
    pub const fn device(start: u64, end: u64, prot: u8, token: u64, offset: u64) -> Self {
        Self {
            start,
            end,
            prot,
            kind: VmaKind::Device,
            file: Some((token, 0)),
            file_offset: offset,
            pinned: false,
            shared: true,
            shared_dirty: false,
        }
    }

    /// Set the page-cache pin state for a new mapping.
    pub const fn with_pinned(mut self, pinned: bool) -> Self {
        self.pinned = pinned;
        self
    }

    /// Record that the mapping was created with `MAP_SHARED`.
    pub const fn with_shared(mut self, shared: bool) -> Self {
        self.shared = shared;
        self
    }

    /// Record that the shared mapping may have been written.
    pub const fn with_shared_dirty(mut self, shared_dirty: bool) -> Self {
        self.shared_dirty = shared_dirty;
        self
    }

    /// Page-cache page index covering `address` inside this VMA.
    pub(crate) fn file_page_for(&self, address: u64) -> KernelResult<u64> {
        let relative = address
            .checked_sub(self.start)
            .ok_or(KernelError::InvalidArgument)?;
        let offset = self
            .file_offset
            .checked_add(relative)
            .ok_or(KernelError::InvalidArgument)?;
        Ok(offset / PAGE)
    }

    /// Write back `[start, end)` of this VMA to its backing inode.
    ///
    /// Only shared writable file VMAs that may have been written and still
    /// hold page-cache pins do work; every other VMA returns `Ok(())`. Each
    /// page is read from the resident cache entry, clamped to the current
    /// inode size (writeback never extends the file) and written with the
    /// cache lock released. Callers that cannot fail ignore the error.
    pub(crate) fn writeback_shared_range(&self, start: u64, end: u64) -> KernelResult<()> {
        if self.kind != VmaKind::File || !self.shared || !self.shared_dirty || !self.pinned {
            return Ok(());
        }
        let Some(id) = self.file else {
            return Ok(());
        };
        let Some(inode) = crate::page_cache::inode(id) else {
            return Ok(());
        };
        if !inode.shared_writable() {
            return Ok(());
        }
        let start = start.max(self.start);
        let end = end.min(self.end);
        if start >= end || !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
            return Ok(());
        }
        let mut offset = self
            .file_offset
            .checked_add(start - self.start)
            .ok_or(KernelError::InvalidArgument)?;
        let pages = (end - start) / PAGE;
        for _ in 0..pages {
            let size = inode.size();
            if offset >= size {
                break;
            }
            let len = core::cmp::min(PAGE, size - offset) as usize;
            let page =
                crate::page_cache::resident_page(id, offset / PAGE).ok_or(KernelError::NotFound)?;
            let data = page.as_slice();
            inode.write(offset, &data[..len])?;
            offset = offset
                .checked_add(PAGE)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }
}

/// Sorted, non-overlapping VMA table backed by a heap vector.
#[derive(Clone, Debug)]
pub struct VmaTable {
    slots: Vec<Option<Vma>>,
}

/// Collect transformed entries without a second 64 KiB array on the stack.
///
/// The fixed table itself lives in the per-slot static; operations that can
/// split entries rebuild a heap buffer (with a fallible reservation) and copy
/// the leading slots back in place.
fn transformed_builder(capacity: usize) -> KernelResult<Vec<Option<Vma>>> {
    let mut slots = Vec::new();
    slots
        .try_reserve(capacity)
        .map_err(|_| KernelError::NoMemory)?;
    Ok(slots)
}

impl VmaTable {
    /// Create an empty table.
    pub fn new() -> Self {
        Self {
            slots: alloc::vec![None; MAX_VMAS],
        }
    }

    /// Clear every entry.
    pub fn reset(&mut self) {
        self.slots.fill(None);
    }

    /// Number of stored VMAs.
    pub fn len(&self) -> usize {
        self.slots.iter().take_while(|slot| slot.is_some()).count()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// View the backing array; live entries are the leading `Some` values.
    pub fn as_slice(&self) -> &[Option<Vma>] {
        &self.slots
    }

    /// Entry at `index` in sorted order.
    pub fn get(&self, index: usize) -> Option<Vma> {
        self.slots.iter().flatten().nth(index).copied()
    }

    /// Whether `start..end` is fully covered by one or more adjacent VMAs.
    ///
    /// Empty, misaligned or reversed ranges are not covered.
    pub fn contains(&self, start: u64, end: u64) -> bool {
        if Self::validate_range(start, end).is_err() {
            return false;
        }
        let mut cursor = start;
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= cursor {
                continue;
            }
            if vma.start > cursor {
                return false;
            }
            cursor = vma.end;
            if cursor >= end {
                return true;
            }
        }
        false
    }

    /// Insert a VMA, keeping the table sorted.
    ///
    /// Rejects empty, misaligned or reversed ranges, inconsistent backing
    /// metadata, overlaps and a full table. A file-backed VMA needs an
    /// identity and a 4 KiB aligned offset; an anonymous VMA needs neither.
    /// Adjacent ranges are allowed and are never merged.
    pub fn insert(&mut self, vma: Vma) -> KernelResult<()> {
        Self::validate_range(vma.start, vma.end)?;
        Self::validate_backing(&vma)?;
        let len = self.len();
        let mut position = len;
        for (index, slot) in self.slots.iter().take(len).enumerate() {
            let Some(existing) = *slot else {
                break;
            };
            if vma.start < existing.end && existing.start < vma.end {
                return Err(KernelError::AlreadyExists);
            }
            if position == len && vma.start < existing.start {
                position = index;
            }
        }
        if len == MAX_VMAS {
            return Err(KernelError::NoMemory);
        }
        if position < len {
            self.slots.copy_within(position..len, position + 1);
        }
        self.slots[position] = Some(vma);
        Ok(())
    }

    /// Remove `start..end`, trimming or splitting overlapping VMAs.
    ///
    /// A valid range that overlaps no VMA succeeds. A split needs a free slot;
    /// when the table is full the operation fails unchanged with `NoMemory`.
    pub fn remove_range(&mut self, start: u64, end: u64) -> KernelResult<()> {
        let _ = self.remove_range_reporting(start, end)?;
        Ok(())
    }

    /// Remove `start..end` and return every removed piece.
    ///
    /// Like [`Self::remove_range`], a split needs a free slot and a full table
    /// fails unchanged. Callers use the returned pieces to release page-cache
    /// pins after the page tables have been updated.
    pub fn remove_range_reporting(&mut self, start: u64, end: u64) -> KernelResult<Vec<Vma>> {
        Self::validate_range(start, end)?;
        let len = self.len();
        let mut out = transformed_builder(len.saturating_add(2))?;
        let mut removed = Vec::new();
        removed
            .try_reserve(len.saturating_add(2))
            .map_err(|_| KernelError::NoMemory)?;
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(vma));
                continue;
            }
            let removed_start = vma.start.max(start);
            let removed_end = vma.end.min(end);
            removed.push(sliced(vma, removed_start, removed_end));
            if vma.start < start {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(sliced(vma, vma.start, start)));
            }
            if vma.end > end {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(sliced(vma, end, vma.end)));
            }
        }
        Self::replace_slots(&mut self.slots, &out);
        Ok(removed)
    }

    /// Copy a transformed prefix back into the fixed slot array and clear the
    /// rest, leaving no stale entries behind.
    fn replace_slots(slots: &mut [Option<Vma>], out: &[Option<Vma>]) {
        for (index, slot) in slots.iter_mut().enumerate() {
            *slot = out.get(index).copied().flatten();
        }
    }

    /// Change the protection of `start..end`, splitting VMAs at the boundaries.
    ///
    /// The range must be fully covered by existing VMAs. `WRITE | EXEC` is
    /// rejected with `InvalidArgument` because F2 enforces W^X. The pin state
    /// of every covered piece is preserved.
    pub fn protect_range(&mut self, start: u64, end: u64, prot: u8) -> KernelResult<()> {
        self.protect_range_inner(start, end, prot, None, None)
    }

    /// Like [`Self::protect_range`] but also sets the pin state of the covered
    /// pieces.
    pub fn protect_range_with_pinned(
        &mut self,
        start: u64,
        end: u64,
        prot: u8,
        pinned: bool,
    ) -> KernelResult<()> {
        self.protect_range_inner(start, end, prot, Some(pinned), None)
    }

    /// Like [`Self::protect_range_with_pinned`] but also sets whether the
    /// covered pieces must be written back on teardown.
    pub fn protect_range_with_state(
        &mut self,
        start: u64,
        end: u64,
        prot: u8,
        pinned: bool,
        shared_dirty: bool,
    ) -> KernelResult<()> {
        self.protect_range_inner(start, end, prot, Some(pinned), Some(shared_dirty))
    }

    fn protect_range_inner(
        &mut self,
        start: u64,
        end: u64,
        prot: u8,
        pinned: Option<bool>,
        shared_dirty: Option<bool>,
    ) -> KernelResult<()> {
        Self::validate_range(start, end)?;
        if prot & WX_BITS == WX_BITS {
            return Err(KernelError::InvalidArgument);
        }
        if !self.contains(start, end) {
            return Err(KernelError::NotFound);
        }
        let len = self.len();
        let mut out = transformed_builder(len.saturating_add(2))?;
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(vma));
                continue;
            }
            if vma.start < start {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(sliced(vma, vma.start, start)));
            }
            let covered_start = vma.start.max(start);
            let covered_end = vma.end.min(end);
            let mut covered = sliced(vma, covered_start, covered_end);
            covered.prot = prot;
            covered.pinned = pinned.unwrap_or(vma.pinned);
            covered.shared_dirty = shared_dirty.unwrap_or(vma.shared_dirty);
            if out.len() == MAX_VMAS {
                return Err(KernelError::NoMemory);
            }
            out.push(Some(covered));
            if vma.end > end {
                if out.len() == MAX_VMAS {
                    return Err(KernelError::NoMemory);
                }
                out.push(Some(sliced(vma, end, vma.end)));
            }
        }
        Self::replace_slots(&mut self.slots, &out);
        Ok(())
    }

    /// Find the highest gap for a new mapping of `len` bytes.
    ///
    /// `len` is rounded up to 4 KiB. The returned start is page aligned and in
    /// `[floor, ceiling - len]`; the mapping keeps `guard` bytes from every
    /// stored VMA above and below and ends no higher than `ceiling`. Gaps are
    /// examined from the top of the table downwards.
    pub fn place_top_down(&self, ceiling: u64, floor: u64, len: u64, guard: u64) -> Option<u64> {
        let len = len.checked_add(PAGE - 1).map(|value| value & !(PAGE - 1))?;
        if len == 0 || floor > ceiling {
            return None;
        }
        let mut upper = ceiling;
        for index in (0..self.len()).rev() {
            let Some(vma) = self.slots[index] else {
                break;
            };
            // Gap immediately above this VMA: it starts after the guard and
            // ends at the start of the VMA above (or at the ceiling).
            let lower = floor.max(vma.end.saturating_add(guard));
            if let Some(start) = highest_start(upper, lower, len) {
                return Some(start);
            }
            // Continue with the gap below this VMA.
            upper = upper.min(vma.start.saturating_sub(guard));
        }
        highest_start(upper, floor, len)
    }

    /// Replace this table with a copy of `other`.
    pub fn copy_from(&mut self, other: &VmaTable) {
        for (destination, source) in self.slots.iter_mut().zip(other.slots.iter()) {
            *destination = *source;
        }
    }

    fn validate_backing(vma: &Vma) -> KernelResult<()> {
        match vma.kind {
            VmaKind::Anon => {
                if vma.file.is_some() || vma.file_offset != 0 {
                    return Err(KernelError::InvalidArgument);
                }
            }
            VmaKind::File | VmaKind::Device => {
                if vma.file.is_none() || !vma.file_offset.is_multiple_of(PAGE) {
                    return Err(KernelError::InvalidArgument);
                }
            }
        }
        Ok(())
    }

    fn validate_range(start: u64, end: u64) -> KernelResult<()> {
        if start >= end {
            return Err(KernelError::InvalidArgument);
        }
        if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }
}

impl Default for VmaTable {
    fn default() -> Self {
        Self::new()
    }
}

fn sliced(vma: Vma, start: u64, end: u64) -> Vma {
    let file_offset = if matches!(vma.kind, VmaKind::File | VmaKind::Device) {
        vma.file_offset
            .saturating_add(start.saturating_sub(vma.start))
    } else {
        0
    };
    Vma {
        start,
        end,
        file_offset,
        ..vma
    }
}

fn highest_start(upper: u64, lower: u64, len: u64) -> Option<u64> {
    let end_limit = upper.checked_sub(len)?;
    let start = end_limit & !(PAGE - 1);
    (start >= lower).then_some(start)
}

/// Per-process VMA tables, indexed by process slot.
///
/// Lock order is `PROCESSES -> VMA_TABLES`; never acquire `PROCESSES` while
/// holding this lock.
#[cfg(test)]
pub(crate) static VMA_TEST_LOCK: SpinLock<()> = SpinLock::new(());

pub(super) static VMA_TABLES: SpinLock<[Option<VmaTable>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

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
}

/// Clear the table of `slot`, releasing its page-cache pins and device
/// mappings.
///
/// Out-of-range slots are ignored. The VMA table is the pin ledger, so this is
/// the single place that guarantees an exec, exit or reap does not leak pins
/// or device-mapping references.
pub fn reset_slot(slot: usize) {
    let mut released = Vec::new();
    let mut tables = VMA_TABLES.lock();
    if let Some(table) = tables.get_mut(slot).and_then(|table| table.as_mut()) {
        for vma in table.as_slice().iter().flatten() {
            released.push(*vma);
        }
        table.reset();
    }
    drop(tables);
    for vma in &released {
        release_vma(vma);
    }
}

/// Copy the parent table into the child slot for `fork`.
///
/// Out-of-range slots are ignored. Device VMAs take one mapping reference in
/// the child, matching the shared PTEs copied by `clone_user_space`. The caller
/// holds `PROCESSES`, so the order is `PROCESSES -> VMA_TABLES`.
pub fn copy_slot(parent: usize, child: usize) {
    if parent == child || parent >= MAX_PROCESSES || child >= MAX_PROCESSES {
        return;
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
        return;
    };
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
    let destination = destination.get_or_insert_with(VmaTable::new);
    for (destination_slot, source_slot) in destination.slots.iter_mut().zip(source.slots.iter()) {
        *destination_slot = *source_slot;
    }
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

/// Decide how a file mapping interacts with the page cache.
///
/// Returns `(share_pages, shared_dirty)`. `MAP_SHARED` writable mappings are
/// accepted only for inodes that opt into `Inode::shared_writable`, while
/// read-only mappings of `cache_sharable` inodes keep their existing sharing.
pub(super) fn file_sharing_policy(
    inode: &InodeRef,
    shared: bool,
    protection: u64,
) -> KernelResult<(bool, bool)> {
    let shared_writable = inode.shared_writable();
    if shared && protection & u64::from(PROT_WRITE_BIT) != 0 && !shared_writable {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let writable = protection & u64::from(PROT_WRITE_BIT) != 0;
    let share_pages =
        protection != 0 && ((shared && shared_writable) || (!writable && inode.cache_sharable()));
    let shared_dirty = shared && shared_writable && writable;
    Ok((share_pages, shared_dirty))
}

/// Convert protection bits to page-table flags.
pub(crate) fn page_flags(protection: u64) -> PageFlags {
    let mut flags = PageFlags::USER;
    if protection & u64::from(PROT_READ_BIT) != 0 {
        flags = flags.union(PageFlags::READ);
    }
    if protection & u64::from(PROT_WRITE_BIT) != 0 {
        flags = flags.union(PageFlags::WRITE);
    }
    if protection & u64::from(PROT_EXEC_BIT) != 0 {
        flags = flags.union(PageFlags::EXEC);
    }
    flags
}

/// Materialize `[start, end)` from the page cache.
///
/// With `shared`, every page is pinned and mapped through a `SHARED` PTE; a
/// failure releases the pins taken so far. Without `shared`, every page is
/// copied into a private frame. The caller rolls back the page tables and the
/// VMA on error.
#[allow(clippy::too_many_arguments)]
pub(super) fn materialize_file(
    root: Frame,
    start: u64,
    end: u64,
    file_offset: u64,
    id: (u64, u64),
    inode: &InodeRef,
    protection: u64,
    shared: bool,
) -> KernelResult<()> {
    let flags = page_flags(protection);
    let shared_flags = flags.union(PageFlags::SHARED);
    let first_page = file_offset / PAGE;
    let mut pinned = 0u64;
    let mut page = start;
    let mut offset = file_offset;
    while page < end {
        let file_page = offset / PAGE;
        let outcome = if shared {
            match crate::page_cache::pin_page(id, inode, file_page) {
                Ok(data) => {
                    pinned += 1;
                    crate::user::map_page_phys(root, page, data.physical_address(), shared_flags)
                        .ok_or(KernelError::NoMemory)
                }
                Err(error) => Err(error),
            }
        } else {
            match crate::page_cache::read_page(id, inode, file_page) {
                Ok(data) => crate::user::map_page_bytes(root, page, &data, flags)
                    .ok_or(KernelError::NoMemory),
                Err(error) => Err(error),
            }
        };
        if let Err(error) = outcome {
            if pinned > 0 {
                crate::page_cache::unpin_range(id, first_page, pinned);
            }
            return Err(error);
        }
        page += PAGE;
        offset = offset
            .checked_add(PAGE)
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(())
}

/// Restore shared PTEs in `[start, end)` after a failed private conversion.
pub(super) fn remap_shared_range(
    root: Frame,
    vma: Vma,
    start: u64,
    end: u64,
    protection: u64,
) -> bool {
    let Some(id) = vma.file else {
        return false;
    };
    let Some(inode) = crate::page_cache::inode(id) else {
        return false;
    };
    let flags = page_flags(protection).union(PageFlags::SHARED);
    let mut page = start;
    while page < end {
        let Ok(file_page) = vma.file_page_for(page) else {
            return false;
        };
        let Ok(data) = crate::page_cache::read_page(id, &inode, file_page) else {
            return false;
        };
        if crate::user::map_page_phys(root, page, data.physical_address(), flags).is_none() {
            return false;
        }
        page += PAGE;
    }
    true
}

#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
mod tests;
