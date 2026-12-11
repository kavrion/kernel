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

use kernel_core::mem::PAGE_SIZE;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::MAX_PROCESSES;

/// Maximum number of VMAs tracked per process.
pub const MAX_VMAS: usize = 256;

const PAGE: u64 = PAGE_SIZE as u64;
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
    /// Anonymous VMAs are never pinned. A file VMA is pinned only while it is
    /// read-only (or `PROT_NONE`) and its inode advertises sharable pages.
    pub pinned: bool,
    /// The mapping was created with `MAP_SHARED`.
    ///
    /// F2 only supports read-only shared file mappings. Writable shared
    /// mappings are rejected at `mmap`; `mprotect` uses this flag to reject a
    /// later write request instead of silently privatizing the pages.
    pub shared: bool,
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
}

/// Fixed, sorted, non-overlapping VMA table.
#[derive(Clone, Copy, Debug)]
pub struct VmaTable {
    slots: [Option<Vma>; MAX_VMAS],
}

struct Builder {
    slots: [Option<Vma>; MAX_VMAS],
    len: usize,
}

impl Builder {
    const fn new() -> Self {
        Self {
            slots: [None; MAX_VMAS],
            len: 0,
        }
    }

    fn push(&mut self, vma: Vma) -> bool {
        if self.len == MAX_VMAS {
            return false;
        }
        self.slots[self.len] = Some(vma);
        self.len += 1;
        true
    }
}

impl VmaTable {
    /// Create an empty table.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_VMAS],
        }
    }

    /// Clear every entry.
    pub fn reset(&mut self) {
        *self = Self::new();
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
        Self::validate_range(start, end)?;
        let mut out = Builder::new();
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                if !out.push(vma) {
                    return Err(KernelError::NoMemory);
                }
                continue;
            }
            if vma.start < start && !out.push(sliced(vma, vma.start, start)) {
                return Err(KernelError::NoMemory);
            }
            if vma.end > end && !out.push(sliced(vma, end, vma.end)) {
                return Err(KernelError::NoMemory);
            }
        }
        self.slots = out.slots;
        Ok(())
    }

    /// Remove `start..end` and return every removed piece.
    ///
    /// Like [`Self::remove_range`], a split needs a free slot and a full table
    /// fails unchanged. Callers use the returned pieces to release page-cache
    /// pins after the page tables have been updated.
    pub fn remove_range_reporting(&mut self, start: u64, end: u64) -> KernelResult<Vec<Vma>> {
        Self::validate_range(start, end)?;
        let mut out = Builder::new();
        let mut removed = Vec::new();
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                if !out.push(vma) {
                    return Err(KernelError::NoMemory);
                }
                continue;
            }
            let removed_start = vma.start.max(start);
            let removed_end = vma.end.min(end);
            removed.push(sliced(vma, removed_start, removed_end));
            if vma.start < start && !out.push(sliced(vma, vma.start, start)) {
                return Err(KernelError::NoMemory);
            }
            if vma.end > end && !out.push(sliced(vma, end, vma.end)) {
                return Err(KernelError::NoMemory);
            }
        }
        self.slots = out.slots;
        Ok(removed)
    }

    /// Change the protection of `start..end`, splitting VMAs at the boundaries.
    ///
    /// The range must be fully covered by existing VMAs. `WRITE | EXEC` is
    /// rejected with `InvalidArgument` because F2 enforces W^X. The pin state
    /// of every covered piece is preserved.
    pub fn protect_range(&mut self, start: u64, end: u64, prot: u8) -> KernelResult<()> {
        self.protect_range_inner(start, end, prot, None)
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
        self.protect_range_inner(start, end, prot, Some(pinned))
    }

    fn protect_range_inner(
        &mut self,
        start: u64,
        end: u64,
        prot: u8,
        pinned: Option<bool>,
    ) -> KernelResult<()> {
        Self::validate_range(start, end)?;
        if prot & WX_BITS == WX_BITS {
            return Err(KernelError::InvalidArgument);
        }
        if !self.contains(start, end) {
            return Err(KernelError::NotFound);
        }
        let mut out = Builder::new();
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                if !out.push(vma) {
                    return Err(KernelError::NoMemory);
                }
                continue;
            }
            if vma.start < start && !out.push(sliced(vma, vma.start, start)) {
                return Err(KernelError::NoMemory);
            }
            let covered_start = vma.start.max(start);
            let covered_end = vma.end.min(end);
            let mut covered = sliced(vma, covered_start, covered_end);
            covered.prot = prot;
            covered.pinned = pinned.unwrap_or(vma.pinned);
            if !out.push(covered) {
                return Err(KernelError::NoMemory);
            }
            if vma.end > end && !out.push(sliced(vma, end, vma.end)) {
                return Err(KernelError::NoMemory);
            }
        }
        self.slots = out.slots;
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
        *self = *other;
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
pub(super) static VMA_TABLES: SpinLock<[VmaTable; MAX_PROCESSES]> =
    SpinLock::new([VmaTable::new(); MAX_PROCESSES]);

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
                crate::page_cache::unpin_range(id, vma.file_offset / PAGE, pages);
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
    let mut tables = VMA_TABLES.lock();
    if let Some(table) = tables.get_mut(slot) {
        for vma in table.as_slice().iter().flatten() {
            release_vma(vma);
        }
        table.reset();
    }
}

/// Copy the parent table into the child slot for `fork`.
///
/// Out-of-range slots are ignored. Device VMAs take one mapping reference in
/// the child, matching the shared PTEs copied by `clone_user_space`. The caller
/// holds `PROCESSES`, so the order is `PROCESSES -> VMA_TABLES`.
pub fn copy_slot(parent: usize, child: usize) {
    let mut tables = VMA_TABLES.lock();
    let Some(source) = tables.get(parent).copied() else {
        return;
    };
    for vma in source.as_slice().iter().flatten() {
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
    if let Some(destination) = tables.get_mut(child) {
        *destination = source;
    }
}

/// Run `f` on the table of `slot`, returning `None` for an invalid slot.
///
/// The callback runs while `VMA_TABLES` is held. The caller holds `PROCESSES`
/// if both locks are needed, preserving `PROCESSES -> VMA_TABLES`.
pub fn with_table<R>(slot: usize, f: impl FnOnce(&mut VmaTable) -> R) -> Option<R> {
    let mut tables = VMA_TABLES.lock();
    tables.get_mut(slot).map(f)
}

#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod tests;
