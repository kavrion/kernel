//! Kernel implementation of the `MmioMapper` contract.
//!
//! BAR windows are installed in the active page tables at a dedicated
//! supervisor virtual window, [`MMIO_WINDOW_BASE`]. The mapper:
//!
//! 1. reserves a non-overlapping, page-aligned virtual range from a small
//!    fixed-size window allocator;
//! 2. reopens the active root with
//!    [`PageTableBuilder::with_root`] and maps every page with supervisor
//!    read/write, non-executable, cache-disabled leaves;
//! 3. flushes the TLB for the new range.
//!
//! The physical range is validated for alignment, length, overflow and the
//! x86_64 52-bit physical limit. Existing virtual leaves inside the reserved
//! window are treated as a collision (`Busy`) before any PTE is written.
//!
//! Limits: intermediate page tables allocated for the window are never
//! released (the kernel has no page-table free path), and a failed mapping may
//! leave already-installed leaves behind. Both are harmless while the window
//! is only used for BAR aliases and the mapper never reuses a released range
//! for a different physical page.
//!
//! This is the only module that adds `unsafe` to the kernel for F4.1b: the
//! `unsafe impl MmioMapper` marker. All page-table writes go through the safe
//! [`PageTableBuilder`] and [`IdentityPageMemory`] abstractions.

use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags, PhysAddr, VirtAddr};
use kernel_core::mmio::MmioMapper;
use kernel_core::paging::{FrameSource, IdentityPageMemory, PageTableBuilder, PageTableMemory};
use kernel_core::sync::SpinLock;
use kernel_core::user_space::flush_tlb_range;
use kernel_core::{KernelError, KernelResult};

/// Base of the reserved MMIO virtual window.
///
/// PML4 slot `0x140`, far away from the direct map (`0x100`) and the kernel
/// image (`0x1ff`). The window is supervisor-only and never handed to user
/// mappings.
pub(crate) const MMIO_WINDOW_BASE: u64 = 0xffff_a000_0000_0000;
/// Size of the reserved MMIO virtual window (64 MiB).
pub(crate) const MMIO_WINDOW_SIZE: u64 = 64 * 1024 * 1024;
/// Maximum number of live virtual ranges tracked in the window.
///
/// Each modern virtio function maps up to four capability windows and the
/// live VM has several (gpu, net, rng, blk), plus xHCI, NVMe, AHCI and
/// virtio-input, so the table must cover every device simultaneously.
pub(crate) const MAX_MMIO_RANGES: usize = 64;
/// Page flags used for every device register mapping.
pub(crate) const MMIO_MAP_FLAGS: PageFlags = PageFlags::READ
    .union(PageFlags::WRITE)
    .union(PageFlags::CACHE_DISABLE);

/// Largest physical address representable by four-level x86_64 paging.
const MAX_PHYS_EXCLUSIVE: u64 = 1 << 52;
/// Bytes in one page.
const PAGE: u64 = PAGE_SIZE as u64;

static MMIO_WINDOW: SpinLock<MmioWindow> = SpinLock::new(MmioWindow::new());

/// One reserved virtual range inside the MMIO window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowRange {
    start: u64,
    end: u64,
}

impl WindowRange {
    const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Fixed-size first-fit allocator for the reserved virtual window.
///
/// The allocator never rewinds `next`, so a range released after a failed
/// mapping is not reused by a later mapping (partially installed leaves remain
/// in the page tables).
pub(crate) struct MmioWindow {
    ranges: [Option<WindowRange>; MAX_MMIO_RANGES],
    next: u64,
}

impl MmioWindow {
    pub(crate) const fn new() -> Self {
        Self {
            ranges: [None; MAX_MMIO_RANGES],
            next: MMIO_WINDOW_BASE,
        }
    }

    /// Reserve `len` page-aligned bytes and return the virtual base.
    pub(crate) fn allocate(&mut self, len: u64) -> KernelResult<VirtAddr> {
        if len == 0 || !len.is_multiple_of(PAGE) {
            return Err(KernelError::InvalidArgument);
        }
        if len > MMIO_WINDOW_SIZE {
            return Err(KernelError::NoMemory);
        }
        let start = self.next;
        let end = start.checked_add(len).ok_or(KernelError::NoMemory)?;
        let window_end = MMIO_WINDOW_BASE
            .checked_add(MMIO_WINDOW_SIZE)
            .ok_or(KernelError::NoMemory)?;
        if !start.is_multiple_of(PAGE) || end > window_end {
            return Err(KernelError::NoMemory);
        }
        let candidate = WindowRange { start, end };
        if self
            .ranges
            .iter()
            .flatten()
            .any(|range| range.overlaps(candidate))
        {
            return Err(KernelError::Busy);
        }
        let slot = self
            .ranges
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(KernelError::NoMemory)?;
        *slot = Some(candidate);
        self.next = end;
        Ok(VirtAddr::new(start))
    }

    /// Forget a reservation previously returned by [`Self::allocate`].
    ///
    /// `next` is deliberately not rewound.
    pub(crate) fn release(&mut self, start: u64) {
        for slot in &mut self.ranges {
            if matches!(slot, Some(range) if range.start == start) {
                *slot = None;
                return;
            }
        }
    }

    #[cfg(test)]
    fn reserved(&self) -> usize {
        self.ranges.iter().flatten().count()
    }
}

impl Default for MmioWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Maps BARs into the active address space.
pub(crate) struct ActivePageTablesMapper {
    root: Frame,
}

impl ActivePageTablesMapper {
    /// Capture the active PML4 from CR3.
    ///
    /// Returns `NotSupported` on host builds (CR3 reads as zero) and for a
    /// misaligned or out-of-range root.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    pub(crate) fn new() -> KernelResult<Self> {
        let cr3 = kernel_core::cpu::read_cr3() & !(PAGE - 1);
        if cr3 == 0 || cr3 >= MAX_PHYS_EXCLUSIVE {
            return Err(KernelError::NotSupported);
        }
        Ok(Self {
            root: Frame(PhysAddr::new(cr3)),
        })
    }

    /// Host builds have no CR3 and cannot map page tables.
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    pub(crate) fn new() -> KernelResult<Self> {
        Err(KernelError::NotSupported)
    }
}

// SAFETY: `map_mmio` installs supervisor read/write, non-executable,
// cache-disabled 4 KiB leaves for exactly `phys..phys + len` inside the
// reserved high-half window. All leaves stay valid while the `MmioRegion`
// exists because the window is never unmapped or reused. The mapper rejects
// overlapping virtual leaves before writing any PTE and flushes the TLB after
// a successful mapping. `unmap_mmio` keeps the default `NotSupported`, so the
// region cannot outlive the mapping by accident.
unsafe impl MmioMapper for ActivePageTablesMapper {
    fn map_mmio(&mut self, phys: PhysAddr, len: u64, flags: PageFlags) -> KernelResult<VirtAddr> {
        validate_request(phys, len, flags)?;
        let mut window = MMIO_WINDOW.lock();
        let virt = window.allocate(len)?;
        drop(window);

        let result = crate::init::with_frames(|frames| {
            let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, self.root)?;
            map_pages(&mut builder, phys, virt, len)
        });

        let end = virt.get().saturating_add(len);
        match result {
            Ok(()) => {
                flush_tlb_range(virt.get(), end);
                Ok(virt)
            }
            Err(error) => {
                MMIO_WINDOW.lock().release(virt.get());
                flush_tlb_range(virt.get(), end);
                Err(error)
            }
        }
    }
}

/// Validate the physical range and the flags accepted for device registers.
fn validate_request(phys: PhysAddr, len: u64, flags: PageFlags) -> KernelResult<()> {
    if len == 0 || !len.is_multiple_of(PAGE) {
        return Err(KernelError::InvalidArgument);
    }
    let start = phys.get();
    if start == 0
        || !start.is_multiple_of(PAGE)
        || start >= MAX_PHYS_EXCLUSIVE
        || start
            .checked_add(len)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
    {
        return Err(KernelError::InvalidArgument);
    }
    if !flags.contains(PageFlags::READ)
        || !flags.contains(PageFlags::WRITE)
        || flags.contains(PageFlags::EXEC)
        || flags.contains(PageFlags::USER)
        || flags.is_wx()
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Install one mapping with the fixed device flags.
///
/// Shared with the host tests so the page-table path can be exercised with a
/// mock [`PageTableMemory`]/[`FrameSource`] pair.
fn map_pages<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    phys: PhysAddr,
    virt: VirtAddr,
    len: u64,
) -> KernelResult<()> {
    if len == 0 || !len.is_multiple_of(PAGE) {
        return Err(KernelError::InvalidArgument);
    }
    if phys.get() == 0
        || !phys.get().is_multiple_of(PAGE)
        || !virt.get().is_multiple_of(PAGE)
        || phys.get() >= MAX_PHYS_EXCLUSIVE
        || phys
            .get()
            .checked_add(len)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
        || virt.get().checked_add(len).is_none()
    {
        return Err(KernelError::InvalidArgument);
    }

    // Validate every virtual leaf before installing the first PTE so a
    // collision leaves the tables unchanged.
    let mut offset = 0;
    while offset < len {
        let page = VirtAddr::new(virt.get() + offset);
        if builder.translate(page).is_some() {
            return Err(KernelError::Busy);
        }
        offset += PAGE;
    }

    let mut offset = 0;
    while offset < len {
        builder.map(
            VirtAddr::new(virt.get() + offset),
            PhysAddr::new(phys.get() + offset),
            MMIO_MAP_FLAGS,
        )?;
        offset += PAGE;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use kernel_core::paging::{ENTRY_COUNT, PageTable, PageTableEntry};

    struct MockMemory {
        tables: BTreeMap<u64, Box<PageTable>>,
    }

    impl MockMemory {
        fn empty() -> Self {
            Self {
                tables: BTreeMap::new(),
            }
        }
    }

    impl PageTableMemory for MockMemory {
        fn table(&self, frame: Frame) -> &PageTable {
            self.tables
                .get(&frame.number())
                .expect("table frame was not allocated")
        }

        fn table_mut(&mut self, frame: Frame) -> &mut PageTable {
            self.tables
                .entry(frame.number())
                .or_insert_with(|| Box::new(PageTable::new()))
        }
    }

    struct MockFrames {
        next: u64,
        limit: u64,
    }

    impl MockFrames {
        fn new(first: u64, limit: u64) -> Self {
            Self { next: first, limit }
        }
    }

    impl FrameSource for MockFrames {
        fn alloc_frame(&mut self) -> Option<Frame> {
            if self.next >= self.limit {
                return None;
            }
            let frame = Frame::from_number(self.next);
            self.next += 1;
            Some(frame)
        }

        fn free_frame(&mut self, _frame: Frame) {}
    }

    fn builder() -> PageTableBuilder<MockMemory, MockFrames> {
        PageTableBuilder::new(MockMemory::empty(), MockFrames::new(0x100, 0x200))
            .expect("mock page tables")
    }

    fn pml4_index(addr: u64) -> usize {
        ((addr >> 39) & 0x1ff) as usize
    }

    fn pdpt_index(addr: u64) -> usize {
        ((addr >> 30) & 0x1ff) as usize
    }

    fn pd_index(addr: u64) -> usize {
        ((addr >> 21) & 0x1ff) as usize
    }

    fn pt_index(addr: u64) -> usize {
        ((addr >> 12) & 0x1ff) as usize
    }

    fn leaf(builder: &PageTableBuilder<MockMemory, MockFrames>, virt: VirtAddr) -> PageTableEntry {
        let addr = virt.get();
        let root = builder.memory().table(builder.root());
        assert_eq!(root.entries.len(), ENTRY_COUNT);
        let pml4 = root.entries[pml4_index(addr)];
        let pdpt = builder.memory().table(Frame(pml4.address()));
        let pd = builder
            .memory()
            .table(Frame(pdpt.entries[pdpt_index(addr)].address()));
        let pt = builder
            .memory()
            .table(Frame(pd.entries[pd_index(addr)].address()));
        pt.entries[pt_index(addr)]
    }

    #[test]
    fn window_allocations_are_page_aligned_and_disjoint() {
        let mut window = MmioWindow::new();
        let first = window.allocate(PAGE).unwrap();
        let second = window.allocate(2 * PAGE).unwrap();
        assert_eq!(first.get(), MMIO_WINDOW_BASE);
        assert_eq!(second.get(), MMIO_WINDOW_BASE + PAGE);
        assert_eq!(window.reserved(), 2);

        let third = window.allocate(PAGE).unwrap();
        assert_eq!(third.get(), MMIO_WINDOW_BASE + 3 * PAGE);

        window.release(second.get());
        assert_eq!(window.reserved(), 2);
        let fourth = window.allocate(PAGE).unwrap();
        assert_eq!(fourth.get(), MMIO_WINDOW_BASE + 4 * PAGE);
    }

    #[test]
    fn window_rejects_bad_lengths_and_exhaustion() {
        let mut window = MmioWindow::new();
        assert_eq!(window.allocate(0), Err(KernelError::InvalidArgument));
        assert_eq!(window.allocate(1), Err(KernelError::InvalidArgument));
        assert_eq!(
            window.allocate(MMIO_WINDOW_SIZE + PAGE),
            Err(KernelError::NoMemory)
        );
        assert_eq!(
            window.allocate(MMIO_WINDOW_SIZE).unwrap().get(),
            MMIO_WINDOW_BASE
        );
        assert_eq!(window.allocate(PAGE), Err(KernelError::NoMemory));

        let mut slots = MmioWindow::new();
        for _ in 0..MAX_MMIO_RANGES {
            assert!(slots.allocate(PAGE).is_ok());
        }
        assert_eq!(slots.allocate(PAGE), Err(KernelError::NoMemory));
        assert_eq!(slots.reserved(), MAX_MMIO_RANGES);
    }

    #[test]
    fn maps_pages_with_uncached_supervisor_leaves() {
        let mut builder = builder();
        let virt = VirtAddr::new(MMIO_WINDOW_BASE + 0x2000);
        let phys = PhysAddr::new(0x8000_0000);
        map_pages(&mut builder, phys, virt, 2 * PAGE).unwrap();

        assert_eq!(builder.translate(virt), Some(phys));
        assert_eq!(
            builder.translate(VirtAddr::new(virt.get() + PAGE + 0x123)),
            Some(PhysAddr::new(phys.get() + PAGE + 0x123))
        );

        let entry = leaf(&builder, virt);
        assert!(entry.is_present());
        assert!(entry.is_writable());
        assert!(!entry.is_user());
        assert!(!entry.is_huge());
        assert_eq!(
            entry.bits() & PageTableEntry::CACHE_DISABLE,
            PageTableEntry::CACHE_DISABLE
        );
        assert_eq!(
            entry.bits() & PageTableEntry::NO_EXECUTE,
            PageTableEntry::NO_EXECUTE
        );
    }

    #[test]
    fn rejects_unaligned_empty_and_overflowing_ranges() {
        let mut builder = builder();
        let virt = VirtAddr::new(MMIO_WINDOW_BASE);
        let phys = PhysAddr::new(0x8000_0000);
        assert_eq!(
            map_pages(&mut builder, PhysAddr::new(0x8000_0001), virt, PAGE),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            map_pages(
                &mut builder,
                phys,
                VirtAddr::new(MMIO_WINDOW_BASE + 1),
                PAGE
            ),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            map_pages(&mut builder, phys, virt, 0),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            map_pages(&mut builder, phys, virt, PAGE + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            map_pages(
                &mut builder,
                PhysAddr::new(u64::MAX - PAGE + 1),
                virt,
                2 * PAGE
            ),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            map_pages(&mut builder, PhysAddr::new(MAX_PHYS_EXCLUSIVE), virt, PAGE),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(builder.translate(virt), None);
    }

    #[test]
    fn existing_leaf_is_a_collision_and_leaves_tables_untouched() {
        let mut builder = builder();
        let virt = VirtAddr::new(MMIO_WINDOW_BASE + 0x4000);
        let old_phys = PhysAddr::new(0x9000_0000);
        builder
            .map(virt, old_phys, PageFlags::READ.union(PageFlags::WRITE))
            .unwrap();

        let result = map_pages(&mut builder, PhysAddr::new(0x8000_0000), virt, PAGE);
        assert_eq!(result, Err(KernelError::Busy));
        assert_eq!(builder.translate(virt), Some(old_phys));
    }

    #[test]
    fn request_validation_rejects_user_exec_and_bad_physical_ranges() {
        let flags = MmioMapTestFlags::valid();
        assert!(validate_request(PhysAddr::new(0x8000_0000), PAGE, flags).is_ok());
        assert_eq!(
            validate_request(PhysAddr::new(0), PAGE, flags),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            validate_request(PhysAddr::new(0x8000_0001), PAGE, flags),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            validate_request(PhysAddr::new(0x8000_0000), 0, flags),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            validate_request(
                PhysAddr::new(0x8000_0000),
                PAGE,
                PageFlags::READ
                    .union(PageFlags::WRITE)
                    .union(PageFlags::USER)
            ),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            validate_request(
                PhysAddr::new(0x8000_0000),
                PAGE,
                PageFlags::READ
                    .union(PageFlags::WRITE)
                    .union(PageFlags::EXEC)
            ),
            Err(KernelError::InvalidArgument)
        );
    }

    #[test]
    fn active_mapper_is_unavailable_on_the_host() {
        assert_eq!(
            ActivePageTablesMapper::new().err(),
            Some(KernelError::NotSupported)
        );
    }

    /// Tiny helper so the validation test reads like production flags.
    struct MmioMapTestFlags;

    impl MmioMapTestFlags {
        fn valid() -> PageFlags {
            PageFlags::READ
                .union(PageFlags::WRITE)
                .union(PageFlags::CACHE_DISABLE)
        }
    }
}
