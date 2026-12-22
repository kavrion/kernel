//! `mremap(25)`: resize, move and duplicate user mappings.
//!
//! The operation works on the high user region tracked by the per-process VMA
//! table and real page tables. Anonymous, file-backed (pinned or private) and
//! device VMAs are moved by relocating their leaf PTEs, so page contents,
//! permissions and page-cache pins are preserved without copying. Growing in
//! place materializes the new pages through the same backing policy as the
//! original VMA. `MREMAP_FIXED` replaces any destination VMAs, while
//! `MREMAP_DONTUNMAP` (private anonymous only) copies the pages to a new VMA
//! and keeps the source mapping backed until userfaultfd exists.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_core::mem::{Frame, PageFlags};
use kernel_core::paging::{
    FrameMemory, FrameSource, IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory,
};
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};

use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP};

use super::super::table::{RLIMIT_AS, rlimit_cur_for_slot};
use super::super::vma::{Vma, VmaKind, VmaTable};
use super::cow::{COW_PAGE, COW_WRITE};
use super::{MEM_LOCK, PAGE, mapping_target, page_flags, unmap_user_range_cow, with_table};

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const MREMAP_FLAGS: u64 = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

#[derive(Clone, Copy, Debug)]
struct Request {
    old_start: u64,
    old_len: u64,
    old_end: u64,
    new_len: u64,
    new_start: u64,
    new_end: u64,
    flags: u64,
}

fn abi(errno: Errno) -> KernelError {
    KernelError::Abi(errno)
}

/// Validate arguments before touching the process table.
fn validate_request(
    old_address: u64,
    old_size: u64,
    new_size: u64,
    flags: u64,
    new_address: u64,
) -> KernelResult<Request> {
    if flags & !MREMAP_FLAGS != 0 {
        return Err(abi(Errno::EINVAL));
    }
    if flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0 {
        return Err(abi(Errno::EINVAL));
    }
    if flags & MREMAP_DONTUNMAP != 0 && (flags & MREMAP_FIXED != 0 || flags & MREMAP_MAYMOVE == 0) {
        return Err(abi(Errno::EINVAL));
    }
    if !old_address.is_multiple_of(PAGE) {
        return Err(abi(Errno::EINVAL));
    }
    if old_size == 0 || new_size == 0 {
        return Err(abi(Errno::EINVAL));
    }
    let old_len = crate::user::page_align_up(old_size).ok_or(abi(Errno::EINVAL))?;
    let new_len = crate::user::page_align_up(new_size).ok_or(abi(Errno::EINVAL))?;
    if new_len > USER_HIGH_LIMIT - USER_HIGH_BASE {
        return Err(KernelError::NoMemory);
    }
    let old_end = old_address.checked_add(old_len).ok_or(abi(Errno::EINVAL))?;
    if old_address < USER_HIGH_BASE || old_end > USER_HIGH_LIMIT {
        return Err(abi(Errno::EFAULT));
    }
    let mut new_start = old_address;
    if flags & MREMAP_FIXED != 0 {
        if !new_address.is_multiple_of(PAGE) {
            return Err(abi(Errno::EINVAL));
        }
        let new_end = new_address.checked_add(new_len).ok_or(abi(Errno::EINVAL))?;
        if new_address < USER_HIGH_BASE || new_end > USER_HIGH_LIMIT {
            return Err(abi(Errno::EINVAL));
        }
        if new_address != old_address && new_address < old_end && old_address < new_end {
            return Err(abi(Errno::EINVAL));
        }
        new_start = new_address;
    }
    if flags & MREMAP_DONTUNMAP != 0 && new_len != old_len {
        return Err(abi(Errno::EINVAL));
    }
    let new_end = new_start.checked_add(new_len).ok_or(abi(Errno::EINVAL))?;
    Ok(Request {
        old_start: old_address,
        old_len,
        old_end,
        new_len,
        new_start,
        new_end,
        flags,
    })
}

fn covering_vma(vmas: &VmaTable, start: u64, end: u64) -> Option<Vma> {
    vmas.as_slice()
        .iter()
        .flatten()
        .find(|vma| vma.start <= start && end <= vma.end)
        .copied()
}

fn range_is_free(vmas: &VmaTable, start: u64, end: u64) -> bool {
    vmas.as_slice()
        .iter()
        .flatten()
        .all(|vma| vma.end <= start || vma.start >= end)
}

fn slice_vma(vma: Vma, start: u64, end: u64) -> Vma {
    let file_offset = match vma.kind {
        VmaKind::Anon => 0,
        VmaKind::File | VmaKind::Device => {
            let delta = start.saturating_sub(vma.start);
            vma.file_offset.saturating_add(delta)
        }
    };
    Vma {
        start,
        end,
        file_offset,
        ..vma
    }
}

fn snapshot_table(index: usize) -> KernelResult<VmaTable> {
    let mut table = VmaTable::new();
    with_table(index, |vmas| table.copy_from(vmas)).ok_or(KernelError::WouldBlock)??;
    Ok(table)
}

fn unmap_pages(root: Frame, start: u64, end: u64) -> KernelResult<()> {
    if start >= end {
        return Ok(());
    }
    unmap_user_range_cow(root, start, end)
}

fn next_table<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    parent: Frame,
    index: usize,
) -> KernelResult<Frame> {
    let entry = builder
        .memory()
        .table(parent)
        .entries
        .get(index)
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    if entry.is_present() {
        if entry.is_huge() {
            return Err(KernelError::NotSupported);
        }
        let bits = entry.bits()
            | PageTableEntry::PRESENT
            | PageTableEntry::WRITABLE
            | PageTableEntry::USER;
        builder.memory_mut().table_mut(parent).entries[index] = PageTableEntry::from_bits(bits);
        return Ok(Frame(entry.address()));
    }
    let frame = builder
        .frames_mut()
        .alloc_frame()
        .ok_or(KernelError::NoMemory)?;
    for slot in builder.memory_mut().table_mut(frame).entries.iter_mut() {
        *slot = PageTableEntry::new();
    }
    let bits = frame.start().get()
        | PageTableEntry::PRESENT
        | PageTableEntry::WRITABLE
        | PageTableEntry::USER;
    builder.memory_mut().table_mut(parent).entries[index] = PageTableEntry::from_bits(bits);
    Ok(frame)
}

fn ensure_page_tables<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    page: u64,
) -> KernelResult<()> {
    let root = builder.root();
    let pdpt = next_table(builder, root, ((page >> 39) & 0x1ff) as usize)?;
    let pd = next_table(builder, pdpt, ((page >> 30) & 0x1ff) as usize)?;
    let _pt = next_table(builder, pd, ((page >> 21) & 0x1ff) as usize)?;
    Ok(())
}

fn find_leaf<M: PageTableMemory, F: FrameSource>(
    builder: &PageTableBuilder<M, F>,
    page: u64,
) -> KernelResult<Option<PageTableEntry>> {
    let root = builder.root();
    let pml4 = builder.memory().table(root).entries[((page >> 39) & 0x1ff) as usize];
    if !pml4.is_present() {
        return Ok(None);
    }
    if pml4.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pdpt =
        builder.memory().table(Frame(pml4.address())).entries[((page >> 30) & 0x1ff) as usize];
    if !pdpt.is_present() {
        return Ok(None);
    }
    if pdpt.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pd = builder.memory().table(Frame(pdpt.address())).entries[((page >> 21) & 0x1ff) as usize];
    if !pd.is_present() {
        return Ok(None);
    }
    if pd.is_huge() {
        return Err(KernelError::NotSupported);
    }
    let pt = Frame(pd.address());
    Ok(Some(
        builder.memory().table(pt).entries[((page >> 12) & 0x1ff) as usize],
    ))
}

fn leaf_slot<M: PageTableMemory, F: FrameSource>(
    builder: &PageTableBuilder<M, F>,
    page: u64,
) -> KernelResult<(Frame, usize)> {
    let root = builder.root();
    let pml4 = builder.memory().table(root).entries[((page >> 39) & 0x1ff) as usize];
    if !pml4.is_present() || pml4.is_huge() {
        return Err(KernelError::NotFound);
    }
    let pdpt =
        builder.memory().table(Frame(pml4.address())).entries[((page >> 30) & 0x1ff) as usize];
    if !pdpt.is_present() || pdpt.is_huge() {
        return Err(KernelError::NotFound);
    }
    let pd = builder.memory().table(Frame(pdpt.address())).entries[((page >> 21) & 0x1ff) as usize];
    if !pd.is_present() || pd.is_huge() {
        return Err(KernelError::NotFound);
    }
    let pt = Frame(pd.address());
    if !builder
        .memory()
        .table(pt)
        .entries
        .get(((page >> 12) & 0x1ff) as usize)
        .is_some()
    {
        return Err(KernelError::NotFound);
    }
    Ok((pt, ((page >> 12) & 0x1ff) as usize))
}

/// Move present leaf PTEs from `from` to `to` preserving backing and flags.
fn move_pages(root: Frame, from: u64, to: u64, len: u64) -> KernelResult<()> {
    if len == 0 {
        return Ok(());
    }
    let end = to.checked_add(len).ok_or(KernelError::InvalidArgument)?;
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root)?;
        let mut page = to;
        let mut old = from;
        while page < end {
            ensure_page_tables(&mut builder, page)?;
            if let Some(entry) = find_leaf(&builder, old)?
                && entry.is_present()
                && entry.is_huge()
            {
                return Err(KernelError::NotSupported);
            }
            page += PAGE;
            old += PAGE;
        }
        page = to;
        old = from;
        while page < end {
            let entry = find_leaf(&builder, old)?.unwrap_or_default();
            let (dest_pt, dest_index) = leaf_slot(&builder, page)?;
            builder.memory_mut().table_mut(dest_pt).entries[dest_index] = entry;
            if entry.is_present() {
                let (src_pt, src_index) = leaf_slot(&builder, old)?;
                builder.memory_mut().table_mut(src_pt).entries[src_index] = PageTableEntry::new();
            }
            page += PAGE;
            old += PAGE;
        }
        Ok(())
    })
}

/// Copy private anonymous pages into fresh frames for `MREMAP_DONTUNMAP`.
fn copy_anon_pages(root: Frame, from: u64, to: u64, len: u64, writable: bool) -> KernelResult<()> {
    if len == 0 {
        return Ok(());
    }
    let end = to.checked_add(len).ok_or(KernelError::InvalidArgument)?;
    crate::init::with_frames(|frames| {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, root)?;
        let mut page = to;
        while page < end {
            ensure_page_tables(&mut builder, page)?;
            page += PAGE;
        }
        let mut page = to;
        let mut old = from;
        while page < end {
            if let Some(entry) = find_leaf(&builder, old)?
                && entry.is_present()
            {
                let cow = entry.bits() & COW_PAGE != 0;
                if entry.is_shared() && !cow {
                    return Err(abi(Errno::EINVAL));
                }
                let source = Frame(entry.address());
                let destination = builder
                    .frames_mut()
                    .alloc_frame()
                    .ok_or(KernelError::NoMemory)?;
                let mut memory = IdentityPageMemory;
                memory.copy_frame(source, destination);
                let mut flags = entry.bits() & !(ADDRESS_MASK | COW_PAGE | COW_WRITE);
                if cow {
                    if writable {
                        flags |= PageTableEntry::WRITABLE;
                    } else {
                        flags &= !PageTableEntry::WRITABLE;
                    }
                }
                let bits = flags | destination.start().get();
                let (dest_pt, dest_index) = leaf_slot(&builder, page)?;
                builder.memory_mut().table_mut(dest_pt).entries[dest_index] =
                    PageTableEntry::from_bits(bits);
            }
            page += PAGE;
            old += PAGE;
        }
        Ok(())
    })
}

/// Materialize the newly added tail of a growing mapping.
fn materialize_extension(
    root: Frame,
    piece: &Vma,
    ext_start: u64,
    ext_end: u64,
) -> KernelResult<()> {
    if piece.prot == 0 || ext_start >= ext_end {
        return Ok(());
    }
    let protection = u64::from(piece.prot);
    let result = match piece.kind {
        VmaKind::Anon => {
            let flags = page_flags(protection);
            let mut page = ext_start;
            let mut outcome = Ok(());
            while page < ext_end {
                if crate::user::map_zero_page(root, page, flags).is_none() {
                    outcome = Err(KernelError::NoMemory);
                    break;
                }
                page += PAGE;
            }
            outcome
        }
        VmaKind::File => {
            let id = piece.file.ok_or(KernelError::NoMemory)?;
            let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
            let delta = ext_start
                .checked_sub(piece.start)
                .ok_or(KernelError::InvalidArgument)?;
            let offset = piece
                .file_offset
                .checked_add(delta)
                .ok_or(KernelError::InvalidArgument)?;
            super::materialize_file(
                root,
                ext_start,
                ext_end,
                offset,
                id,
                &inode,
                protection,
                piece.pinned,
            )
        }
        VmaKind::Device => {
            let Some((token, _)) = piece.file else {
                return Err(KernelError::NoMemory);
            };
            let mapping = kernel_fs::char::device_mapping(token).ok_or(KernelError::NoMemory)?;
            let delta = ext_start
                .checked_sub(piece.start)
                .ok_or(KernelError::InvalidArgument)?;
            let first_page = piece
                .file_offset
                .checked_add(delta)
                .ok_or(KernelError::InvalidArgument)?
                / PAGE;
            let pages = (ext_end - ext_start) / PAGE;
            kernel_fs::char::retain_device_mapping(token, first_page, pages)?;
            let flags = page_flags(protection).union(PageFlags::SHARED);
            let mut page = ext_start;
            let mut mapped = 0u64;
            let mut outcome = Ok(());
            while page < ext_end {
                match mapping.page_physical(first_page + mapped) {
                    Some(physical) => {
                        if crate::user::map_page_phys(root, page, physical, flags).is_none() {
                            outcome = Err(KernelError::NoMemory);
                            break;
                        }
                    }
                    None => {
                        outcome = Err(KernelError::NoMemory);
                        break;
                    }
                }
                page += PAGE;
                mapped += 1;
            }
            if outcome.is_err() {
                let _ = kernel_fs::char::release_device_mapping(token, first_page, mapped);
            }
            outcome
        }
    };
    if result.is_err() {
        let _ = unmap_pages(root, ext_start, ext_end);
    }
    result
}

/// Release the backing references of an extension that was materialized but
/// never published in the VMA table.
fn rollback_extension(root: Frame, piece: &Vma, ext_start: u64, ext_end: u64) {
    if ext_start >= ext_end {
        return;
    }
    let _ = unmap_pages(root, ext_start, ext_end);
    match piece.kind {
        VmaKind::File if piece.pinned => {
            if let Some(id) = piece.file
                && let Some(delta) = ext_start.checked_sub(piece.start)
                && let Some(offset) = piece.file_offset.checked_add(delta)
            {
                let pages = (ext_end - ext_start) / PAGE;
                crate::page_cache::unpin_range(id, offset / PAGE, pages);
            }
        }
        VmaKind::Device => {
            if let Some((token, _)) = piece.file
                && let Some(delta) = ext_start.checked_sub(piece.start)
                && let Some(offset) = piece.file_offset.checked_add(delta)
            {
                let pages = (ext_end - ext_start) / PAGE;
                let _ = kernel_fs::char::release_device_mapping(token, offset / PAGE, pages);
            }
        }
        VmaKind::Anon | VmaKind::File => {}
    }
}

fn shrink_in_place(index: usize, root: Frame, req: &Request, piece: Vma) -> KernelResult<u64> {
    let mut preview = snapshot_table(index)?;
    let removed = preview.remove_range_reporting(req.old_start, req.old_end)?;
    if removed.len() != 1 {
        return Err(abi(Errno::EFAULT));
    }
    let kept = Vma {
        end: req.old_start + req.new_len,
        ..piece
    };
    let tail = slice_vma(piece, req.old_start + req.new_len, req.old_end);
    preview.insert(kept)?;
    unmap_pages(root, tail.start, tail.end)?;
    if with_table(index, |vmas| *vmas = preview).is_none() {
        return Err(KernelError::WouldBlock);
    }
    super::flush_user_tlb(tail.start, tail.end);
    super::release_vma(&tail);
    Ok(req.old_start)
}

fn grow_in_place(index: usize, root: Frame, req: &Request, piece: Vma) -> KernelResult<u64> {
    let mut preview = snapshot_table(index)?;
    let removed = preview.remove_range_reporting(req.old_start, req.old_end)?;
    if removed.len() != 1 {
        return Err(abi(Errno::EFAULT));
    }
    let extended = Vma {
        end: req.new_end,
        ..piece
    };
    preview.insert(extended)?;
    materialize_extension(root, &piece, req.old_end, req.new_end)?;
    if with_table(index, |vmas| *vmas = preview).is_none() {
        rollback_extension(root, &piece, req.old_end, req.new_end);
        return Err(KernelError::WouldBlock);
    }
    super::flush_user_tlb(req.old_start, req.new_end);
    Ok(req.old_start)
}

fn move_mapping(index: usize, root: Frame, req: &Request, source: Vma) -> KernelResult<u64> {
    let new_start = if req.flags & MREMAP_FIXED != 0 {
        req.new_start
    } else {
        with_table(index, |vmas| {
            vmas.place_top_down(USER_HIGH_MMAP_TOP, USER_HIGH_MMAP_FLOOR, req.new_len, PAGE)
        })
        .ok_or(KernelError::WouldBlock)?
        .ok_or(KernelError::NoMemory)?
    };
    let new_end = new_start
        .checked_add(req.new_len)
        .ok_or(KernelError::InvalidArgument)?;
    if new_start < source.end && source.start < new_end {
        return Err(abi(Errno::EINVAL));
    }

    let mut preview = snapshot_table(index)?;
    if req.flags & MREMAP_FIXED != 0 {
        let _ = preview.remove_range_reporting(new_start, new_end)?;
    }
    let old_removed = preview.remove_range_reporting(req.old_start, req.old_end)?;
    if old_removed.len() != 1 {
        return Err(abi(Errno::EFAULT));
    }
    let old_piece = old_removed[0];
    let moved_len = req.old_len.min(req.new_len);
    let tail = (req.new_len < req.old_len)
        .then(|| slice_vma(old_piece, req.old_start + req.new_len, req.old_end));
    let new_piece = Vma {
        start: new_start,
        end: new_end,
        ..old_piece
    };
    preview.insert(new_piece)?;

    if req.flags & MREMAP_FIXED != 0 {
        unmap_pages(root, new_start, new_end)?;
        let removed = with_table(index, |vmas| {
            vmas.remove_range_reporting(new_start, new_end)
        })
        .ok_or(KernelError::WouldBlock)??;
        super::flush_user_tlb(new_start, new_end);
        for vma in &removed {
            super::release_vma(vma);
        }
    }

    let ext_start = new_start + moved_len;
    if new_end > ext_start {
        materialize_extension(root, &new_piece, ext_start, new_end)?;
    }
    if let Err(error) = move_pages(root, req.old_start, new_start, moved_len) {
        rollback_extension(root, &new_piece, ext_start, new_end);
        return Err(error);
    }
    if let Some(tail_vma) = tail
        && let Err(error) = unmap_pages(root, tail_vma.start, tail_vma.end)
    {
        let _ = move_pages(root, new_start, req.old_start, moved_len);
        rollback_extension(root, &new_piece, ext_start, new_end);
        return Err(error);
    }
    if with_table(index, |vmas| *vmas = preview).is_none() {
        let _ = move_pages(root, new_start, req.old_start, moved_len);
        rollback_extension(root, &new_piece, ext_start, new_end);
        return Err(KernelError::WouldBlock);
    }
    super::flush_user_tlb(req.old_start, req.old_end);
    super::flush_user_tlb(new_start, new_end);
    if let Some(tail_vma) = tail {
        super::release_vma(&tail_vma);
    }
    Ok(new_start)
}

fn dontunmap(index: usize, root: Frame, req: &Request, source: Vma) -> KernelResult<u64> {
    if source.kind != VmaKind::Anon || source.shared {
        return Err(abi(Errno::EINVAL));
    }
    let new_start = with_table(index, |vmas| {
        vmas.place_top_down(USER_HIGH_MMAP_TOP, USER_HIGH_MMAP_FLOOR, req.new_len, PAGE)
    })
    .ok_or(KernelError::WouldBlock)?
    .ok_or(KernelError::NoMemory)?;
    let new_end = new_start
        .checked_add(req.new_len)
        .ok_or(KernelError::InvalidArgument)?;
    let old_piece = slice_vma(source, req.old_start, req.old_end);
    let new_piece = Vma {
        start: new_start,
        end: new_end,
        ..old_piece
    };
    let mut preview = snapshot_table(index)?;
    preview.insert(new_piece)?;
    unmap_pages(root, new_start, new_end)?;
    let writable = source.prot & (1 << 1) != 0;
    if let Err(error) = copy_anon_pages(root, req.old_start, new_start, req.new_len, writable) {
        let _ = unmap_pages(root, new_start, new_end);
        return Err(error);
    }
    if with_table(index, |vmas| *vmas = preview).is_none() {
        let _ = unmap_pages(root, new_start, new_end);
        return Err(KernelError::WouldBlock);
    }
    super::flush_user_tlb(new_start, new_end);
    Ok(new_start)
}

fn mremap_request(index: usize, root: Frame, req: Request) -> KernelResult<u64> {
    let address_limit = rlimit_cur_for_slot(index, RLIMIT_AS as usize);
    if address_limit != u64::MAX && req.new_len > req.old_len {
        let current = with_table(index, |vmas| {
            vmas.as_slice()
                .iter()
                .flatten()
                .try_fold(0u64, |total, vma| {
                    total.checked_add(vma.end.checked_sub(vma.start)?)
                })
        })
        .ok_or(KernelError::WouldBlock)?
        .ok_or(KernelError::NoMemory)?;
        let extra = req
            .new_len
            .checked_sub(req.old_len)
            .ok_or(KernelError::NoMemory)?;
        let total = current.checked_add(extra).ok_or(KernelError::NoMemory)?;
        if total > address_limit {
            return Err(KernelError::NoMemory);
        }
    }
    let source = with_table(index, |vmas| covering_vma(vmas, req.old_start, req.old_end))
        .ok_or(KernelError::WouldBlock)?
        .ok_or(abi(Errno::EFAULT))?;
    if req.flags & MREMAP_DONTUNMAP != 0 {
        return dontunmap(index, root, &req, source);
    }
    let in_place_allowed = req.flags & MREMAP_FIXED == 0 || req.new_start == req.old_start;
    if in_place_allowed {
        if req.new_len == req.old_len {
            return Ok(req.old_start);
        }
        if req.new_len < req.old_len {
            let piece = slice_vma(source, req.old_start, req.old_end);
            return shrink_in_place(index, root, &req, piece);
        }
        let gap_free = with_table(index, |vmas| {
            req.new_end <= USER_HIGH_LIMIT
                && source.end == req.old_end
                && range_is_free(vmas, req.old_end, req.new_end)
        })
        .ok_or(KernelError::WouldBlock)?;
        if gap_free {
            let piece = slice_vma(source, req.old_start, req.old_end);
            return grow_in_place(index, root, &req, piece);
        }
        if req.flags & MREMAP_FIXED != 0 || req.flags & MREMAP_MAYMOVE == 0 {
            return Err(KernelError::NoMemory);
        }
    }
    move_mapping(index, root, &req, source)
}

impl VmaTable {
    /// Process-level `mremap(old_address, old_size, new_size, flags, new_address)`.
    pub fn mremap(
        old_address: u64,
        old_size: u64,
        new_size: u64,
        flags: u64,
        new_address: u64,
    ) -> KernelResult<u64> {
        let _mem = MEM_LOCK.lock();
        let req = validate_request(old_address, old_size, new_size, flags, new_address)?;
        if !super::super::table::INIT_OK.load(Ordering::Acquire) {
            return Err(KernelError::WouldBlock);
        }
        let (root, index) = mapping_target()?;
        mremap_request(index, root, req)
    }
}

#[cfg(test)]
impl VmaTable {
    /// Host entry point with an explicit slot and page-table root.
    pub(crate) fn mremap_for_test(
        index: usize,
        root: Frame,
        old_address: u64,
        old_size: u64,
        new_size: u64,
        flags: u64,
        new_address: u64,
    ) -> KernelResult<u64> {
        let _mem = MEM_LOCK.lock();
        let req = validate_request(old_address, old_size, new_size, flags, new_address)?;
        mremap_request(index, root, req)
    }

    /// Pure validation entry point for dispatcher host tests.
    pub(crate) fn mremap_validate_for_test(
        old_address: u64,
        old_size: u64,
        new_size: u64,
        flags: u64,
        new_address: u64,
    ) -> Result<(), Errno> {
        validate_request(old_address, old_size, new_size, flags, new_address)
            .map(|_| ())
            .map_err(|error| error.as_errno())
    }
}
