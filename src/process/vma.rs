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

mod slot;

/// Maximum number of VMAs tracked per process.
///
/// Mesa llvmpipe maps `libLLVM`, `libgallium` and their dependency closure
/// through many small `mmap` calls with guard gaps (the previous 256-entry
/// table filled after ~251 mappings); Hyprland and Mesa llvmpipe exceed a
/// thousand mappings during startup, so keep generous headroom here.
pub const MAX_VMAS: usize = 65536;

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
        let mut existing = [0u8; PAGE_SIZE];
        for _ in 0..pages {
            let size = inode.size();
            if offset >= size {
                break;
            }
            let len = core::cmp::min(PAGE, size - offset) as usize;
            let page =
                crate::page_cache::resident_page(id, offset / PAGE).ok_or(KernelError::NotFound)?;
            let data = page.as_slice();
            let data = &data[..len];
            if data.iter().all(|byte| *byte == 0) {
                // Writing zeros over a sparse range is a no-op: keep the
                // inode sparse instead of materializing zero pages. Read the
                // old bytes first so overwriting nonzero data with zeros is
                // still persisted.
                let old = inode
                    .read(offset, &mut existing[..len])
                    .map(|read| read.min(len))
                    .unwrap_or(0);
                if existing[..old].iter().all(|byte| *byte == 0) {
                    offset = offset
                        .checked_add(PAGE)
                        .ok_or(KernelError::InvalidArgument)?;
                    continue;
                }
            }
            inode.write(offset, data)?;
            offset = offset
                .checked_add(PAGE)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }
}

/// Sorted, non-overlapping VMA table backed by a heap vector.
///
/// The backing vector grows on demand instead of reserving all
/// [`MAX_VMAS`] slots per process: with 256 process slots an eager
/// 8192-entry table would reserve ~117 MiB for VMAs alone. Entries are dense
/// (`Some`) and the vector length is the live VMA count, so a typical process
/// pays only a few KiB; [`VmaTable::reset`] returns the allocation to the
/// heap when a slot is recycled or a process exits/execs.
#[derive(Clone, Debug)]
pub struct VmaTable {
    slots: Vec<Option<Vma>>,
}

/// Collect transformed entries without a second fixed-size array on the stack.
///
/// Operations that can split entries build a heap buffer with a fallible
/// reservation and then move it into place.
fn transformed_builder(capacity: usize) -> KernelResult<Vec<Option<Vma>>> {
    let mut slots = Vec::new();
    slots
        .try_reserve(capacity)
        .map_err(|_| KernelError::NoMemory)?;
    Ok(slots)
}

impl VmaTable {
    /// Create an empty table without allocating.
    pub fn new() -> Self {
        Self { slots: Vec::new() }
    }

    /// Clear every entry and release the backing allocation.
    pub fn reset(&mut self) {
        self.slots = Vec::new();
    }

    /// Number of stored VMAs.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// View the backing array; live entries are stored densely as `Some`.
    pub fn as_slice(&self) -> &[Option<Vma>] {
        &self.slots
    }

    /// Entry at `index` in sorted order.
    pub fn get(&self, index: usize) -> Option<Vma> {
        self.slots.get(index).and_then(|slot| *slot)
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

    /// Insert a VMA, keeping the table sorted and merging compatible
    /// neighbours.
    ///
    /// Rejects empty, misaligned or reversed ranges, inconsistent backing
    /// metadata, overlaps and a full table. A file-backed VMA needs an
    /// identity and a 4 KiB aligned offset; an anonymous VMA needs neither.
    /// Adjacent anonymous mappings with identical attributes and adjacent
    /// file mappings with the same backing and contiguous offsets are folded
    /// into one entry, matching Linux VMA merging and keeping long-lived
    /// allocators (such as rustc) far below the map-count limit.
    pub fn insert(&mut self, vma: Vma) -> KernelResult<()> {
        Self::validate_range(vma.start, vma.end)?;
        Self::validate_backing(&vma)?;
        let len = self.slots.len();
        let position = self
            .slots
            .partition_point(|slot| slot.is_some_and(|existing| existing.start < vma.start));
        if let Some(left) = position
            .checked_sub(1)
            .and_then(|index| self.slots.get(index))
            .and_then(|slot| *slot)
            && left.end > vma.start
        {
            return Err(KernelError::AlreadyExists);
        }
        if let Some(right) = self.slots.get(position).and_then(|slot| *slot)
            && right.start < vma.end
        {
            return Err(KernelError::AlreadyExists);
        }
        let left_index = position.checked_sub(1).filter(|&index| {
            self.slots
                .get(index)
                .and_then(|slot| *slot)
                .is_some_and(|left| mergeable(&left, &vma))
        });
        let right_index = if self
            .slots
            .get(position)
            .and_then(|slot| *slot)
            .is_some_and(|right| mergeable(&vma, &right))
        {
            Some(position)
        } else {
            None
        };
        match (left_index, right_index) {
            (Some(left_index), Some(right_index)) => {
                let left = self.slots[left_index].ok_or(KernelError::NoMemory)?;
                let right = self.slots[right_index].ok_or(KernelError::NoMemory)?;
                let mut merged = left;
                merged.end = right.end;
                self.slots[left_index] = Some(merged);
                self.slots.remove(right_index);
                return Ok(());
            }
            (Some(left_index), None) => {
                let left = self.slots[left_index].ok_or(KernelError::NoMemory)?;
                let mut merged = left;
                merged.end = vma.end;
                self.slots[left_index] = Some(merged);
                return Ok(());
            }
            (None, Some(right_index)) => {
                let right = self.slots[right_index].ok_or(KernelError::NoMemory)?;
                let mut merged = right;
                merged.start = vma.start;
                if merged.kind == VmaKind::File {
                    merged.file_offset = vma.file_offset;
                }
                self.slots[right_index] = Some(merged);
                return Ok(());
            }
            (None, None) => {}
        }
        if len == MAX_VMAS {
            return Err(KernelError::NoMemory);
        }
        self.slots
            .try_reserve(1)
            .map_err(|_| KernelError::NoMemory)?;
        if position == len {
            self.slots.push(Some(vma));
        } else {
            self.slots.insert(position, Some(vma));
        }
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
                append_merged(&mut out, vma)?;
                continue;
            }
            let removed_start = vma.start.max(start);
            let removed_end = vma.end.min(end);
            removed.push(sliced(vma, removed_start, removed_end));
            if vma.start < start {
                append_merged(&mut out, sliced(vma, vma.start, start))?;
            }
            if vma.end > end {
                append_merged(&mut out, sliced(vma, end, vma.end))?;
            }
        }
        self.slots = out;
        Ok(removed)
    }

    /// Change the protection of `start..end`, splitting VMAs at the boundaries.
    ///
    /// The range must be fully covered by existing VMAs. `WRITE | EXEC` is
    /// accepted only when every covered VMA is anonymous private (Linux ABI
    /// compatibility for libffi/ctypes/JITs); file and device VMAs reject it
    /// with `InvalidArgument`. The pin state of every covered piece is
    /// preserved.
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
        if !self.contains(start, end) {
            return Err(KernelError::NotFound);
        }
        let write_exec = prot & WX_BITS == WX_BITS;
        let len = self.len();
        let mut out = transformed_builder(len.saturating_add(2))?;
        for slot in &self.slots {
            let Some(vma) = *slot else {
                break;
            };
            if vma.end <= start || vma.start >= end {
                append_merged(&mut out, vma)?;
                continue;
            }
            if vma.start < start {
                append_merged(&mut out, sliced(vma, vma.start, start))?;
            }
            if write_exec && !allows_write_execute(&vma) {
                return Err(KernelError::InvalidArgument);
            }
            let covered_start = vma.start.max(start);
            let covered_end = vma.end.min(end);
            let mut covered = sliced(vma, covered_start, covered_end);
            covered.prot = prot;
            covered.pinned = pinned.unwrap_or(vma.pinned);
            covered.shared_dirty = shared_dirty.unwrap_or(vma.shared_dirty);
            append_merged(&mut out, covered)?;
            if vma.end > end {
                append_merged(&mut out, sliced(vma, end, vma.end))?;
            }
        }
        self.slots = out;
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

    /// Replace this table with a fallible copy of `other`.
    pub fn copy_from(&mut self, other: &VmaTable) -> KernelResult<()> {
        if core::ptr::eq(self, other) {
            return Ok(());
        }
        let needed = other.slots.len();
        self.slots.clear();
        self.slots
            .try_reserve(needed)
            .map_err(|_| KernelError::NoMemory)?;
        self.slots.extend_from_slice(&other.slots);
        Ok(())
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

fn append_merged(out: &mut Vec<Option<Vma>>, vma: Vma) -> KernelResult<()> {
    if let Some(last) = out.last_mut()
        && let Some(existing) = *last
        && mergeable(&existing, &vma)
    {
        let mut merged = existing;
        merged.end = vma.end;
        *last = Some(merged);
        return Ok(());
    }
    if out.len() == MAX_VMAS {
        return Err(KernelError::NoMemory);
    }
    out.push(Some(vma));
    Ok(())
}

fn mergeable(left: &Vma, right: &Vma) -> bool {
    if left.end != right.start
        || left.kind != right.kind
        || left.prot != right.prot
        || left.pinned != right.pinned
        || left.shared != right.shared
        || left.shared_dirty != right.shared_dirty
    {
        return false;
    }
    match left.kind {
        VmaKind::Anon => left.file.is_none() && right.file.is_none(),
        VmaKind::File => {
            left.file.is_some()
                && left.file == right.file
                && left
                    .file_offset
                    .checked_add(left.end - left.start)
                    .is_some_and(|next| next == right.file_offset)
        }
        VmaKind::Device => false,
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

pub(crate) use slot::release_vma;
pub use slot::{copy_slot, register_root, reset_slot, root_slot, with_table};

/// Drop a file mapping's inode reference when no live VMA references `id`.
///
/// Runs after the VMA has been removed from its table; scanning the other
/// slots keeps fork/split/mprotect aliases correct without per-piece refcounts
/// and lets tmpfs/temporary files be reclaimed after munmap/exit.
pub(crate) fn release_file_inode_if_unmapped(id: crate::page_cache::CacheId) {
    let referenced = {
        let tables = VMA_TABLES.lock();
        tables.iter().flatten().any(|table| {
            table
                .as_slice()
                .iter()
                .flatten()
                .any(|vma| vma.file == Some(id))
        })
    };
    if !referenced {
        crate::page_cache::unregister_inode(id);
    }
}

/// Whether a VMA may carry `PROT_WRITE | PROT_EXEC`.
///
/// Only anonymous private mappings allow W+X, matching Linux for libffi,
/// ctypes and JITs. File and device mappings keep the W^X restriction.
pub(super) fn allows_write_execute(vma: &Vma) -> bool {
    vma.kind == VmaKind::Anon && !vma.shared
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

#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wx_tests;
