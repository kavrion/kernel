//! Kernel init and the idle loop.
//!
//! F0.1: validate the boot handoff, draw a framebuffer pattern, initialize the
//! physical frame allocator and parse the static ACPI tables. Userland and
//! page-table switching arrive in F0.2/F1.

use kernel_boot::{BootInfo, FramebufferInfo, PhysRange, PixelFormat};
use kernel_core::console::Console;
use kernel_core::cpu;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags, PhysAddr, VirtAddr};
use kernel_core::paging::{DIRECT_MAP_BASE, HUGE_PAGE_SIZE, IdentityPageMemory, PageTableBuilder};
use kernel_core::pe::PeHeaders;
use kernel_core::sync::SpinLock;
use kernel_drivers::acpi;

static FRAME_ALLOCATOR: SpinLock<BitmapFrameAllocator> = SpinLock::new(BitmapFrameAllocator::new());

const MAX_ACPI_TABLE: usize = 1 << 20;
const PAGE_BYTES: u64 = PAGE_SIZE as u64;

/// Boot the kernel from a validated boot block.
pub fn kernel_main(boot: &BootInfo) -> ! {
    let console = &crate::console::EARLY_CONSOLE;

    if boot.validate().is_err() {
        console.write_str("kernel: boot error\n");
        idle();
    }
    console.write_str("kernel: boot ok\n");

    kernel_core::arch::init();
    console.write_str("kernel: arch ok\n");

    match boot.framebuffer {
        Some(fb) => {
            draw_test_pattern(&fb);
            console.write_str("kernel: framebuffer ");
            console.write_u64(fb.width as u64);
            console.write_str("x");
            console.write_u64(fb.height as u64);
            console.write_str(" stride=");
            console.write_u64(fb.stride as u64);
            console.write_str(" format=");
            console.write_u64(match fb.format {
                PixelFormat::Rgb => 1,
                PixelFormat::Bgr => 2,
                PixelFormat::BitMask => 3,
                PixelFormat::Unknown => 0,
            });
            console.write_str("\n");
        }
        None => console.write_str("kernel: framebuffer none\n"),
    }

    // SAFETY: `validate()` checked the map pointer, and the loader-owned map
    // outlives this call (the kernel never returns to the loader).
    let regions = unsafe { boot.memory_map.as_slice() };
    let mut allocator = FRAME_ALLOCATOR.lock();
    match allocator.init(regions) {
        Ok(()) => {
            console.write_str("kernel: memory free_mib=");
            console.write_u64(allocator.usable_bytes() / (1024 * 1024));
            console.write_str(" frames=");
            console.write_u64(allocator.free_frames() as u64);
            console.write_str("\n");
        }
        Err(_) => console.write_str("kernel: memory error\n"),
    }

    // Build and, if successful, activate our own page tables.
    let free_before = allocator.free_frames();
    let paging_root = build_page_tables(boot, regions, &mut allocator, cpu::read_rsp());
    if let Some(root) = paging_root {
        console.write_str("kernel: paging root=");
        console.write_hex(root.start().get());
        console.write_str(" pages=");
        console.write_u64(free_before.saturating_sub(allocator.free_frames()) as u64);
        console.write_str("\n");
    } else {
        console.write_str("kernel: paging skipped\n");
    }
    drop(allocator);

    match boot.rsdp {
        Some(rsdp) => probe_acpi(rsdp),
        None => console.write_str("kernel: acpi none\n"),
    }

    if let Some(root) = paging_root {
        console.write_str("kernel: paging activating\n");
        // SAFETY: the root frame is a fully built 4-level table that maps the
        // current code, stack, framebuffer, ACPI memory and direct map. The
        // current stack and RIP are identity-mapped by `build_page_tables`.
        unsafe {
            cpu::write_cr3(root.start().get());
        }
        console.write_str("kernel: paging active\n");
    }

    idle();
}

fn build_page_tables(
    boot: &BootInfo,
    regions: &[kernel_boot::MemoryRegion],
    allocator: &mut BitmapFrameAllocator,
    rsp: u64,
) -> Option<Frame> {
    let image = boot.kernel_image?;

    let header_len = image.len.min(64 * 1024) as usize;
    // SAFETY: the image range comes from UEFI LoadedImage and is identity-mapped.
    let header_bytes = unsafe { phys_slice(image.start, header_len) }?;
    let headers = PeHeaders::parse(header_bytes).ok()?;

    let stack_start = (rsp.saturating_sub(1024 * 1024)) & !(PAGE_BYTES - 1);
    let stack_end = (rsp + PAGE_BYTES) & !(PAGE_BYTES - 1);
    if stack_end <= stack_start {
        return None;
    }
    let stack = PhysRange {
        start: stack_start,
        len: stack_end - stack_start,
    };
    let framebuffer = boot.framebuffer.map(|fb| PhysRange {
        start: fb.base,
        len: fb.size,
    });

    let mut max_phys = regions
        .iter()
        .map(|region| region.start.saturating_add(region.len))
        .max()
        .unwrap_or(0)
        .max(image.start.saturating_add(image.len))
        .max(stack.start.saturating_add(stack.len));
    if let Some(fb) = framebuffer {
        max_phys = max_phys.max(fb.start.saturating_add(fb.len));
    }
    let max_phys = max_phys.min(16 * 1024 * 1024 * 1024);
    let max_phys = (max_phys + HUGE_PAGE_SIZE - 1) & !(HUGE_PAGE_SIZE - 1);

    let mut builder = PageTableBuilder::new(IdentityPageMemory, allocator).ok()?;

    // Identity map: huge pages except 2 MiB windows containing the image,
    // stack or framebuffer, which are mapped with per-page permissions.
    let mut phys = 0;
    while phys < max_phys {
        let special = overlaps(phys, HUGE_PAGE_SIZE, image)
            || overlaps(phys, HUGE_PAGE_SIZE, stack)
            || framebuffer.is_some_and(|fb| overlaps(phys, HUGE_PAGE_SIZE, fb));
        if special {
            let mut page = phys;
            while page < phys + HUGE_PAGE_SIZE {
                let flags = page_flags(page, image, &headers, stack, framebuffer)?;
                builder
                    .map(VirtAddr::new(page), PhysAddr::new(page), flags)
                    .ok()?;
                page += PAGE_BYTES;
            }
        } else {
            builder
                .map_huge(
                    VirtAddr::new(phys),
                    PhysAddr::new(phys),
                    PageFlags::READ.union(PageFlags::WRITE),
                )
                .ok()?;
        }
        phys += HUGE_PAGE_SIZE;
    }

    // High direct map of all physical memory.
    let mut phys = 0;
    while phys < max_phys {
        builder
            .map_huge(
                VirtAddr::new(DIRECT_MAP_BASE + phys),
                PhysAddr::new(phys),
                PageFlags::READ
                    .union(PageFlags::WRITE)
                    .union(PageFlags::GLOBAL),
            )
            .ok()?;
        phys += HUGE_PAGE_SIZE;
    }

    Some(builder.root())
}

fn overlaps(start: u64, len: u64, range: PhysRange) -> bool {
    let end = start.saturating_add(len);
    start < range.start.saturating_add(range.len) && range.start < end
}

fn page_flags(
    page: u64,
    image: PhysRange,
    headers: &PeHeaders,
    stack: PhysRange,
    framebuffer: Option<PhysRange>,
) -> Option<PageFlags> {
    if stack.contains(page) {
        return Some(PageFlags::READ.union(PageFlags::WRITE));
    }
    if let Some(fb) = framebuffer
        && fb.contains(page)
    {
        return Some(
            PageFlags::READ
                .union(PageFlags::WRITE)
                .union(PageFlags::WRITE_COMBINE),
        );
    }
    if image.contains(page) {
        let rva = (page - image.start) as u32;
        if let Some(section) = headers.section_for_rva(rva) {
            if section.is_writable() && section.is_executable() {
                return None;
            }
            let mut flags = PageFlags::READ;
            if section.is_writable() {
                flags = flags.union(PageFlags::WRITE);
            }
            if section.is_executable() {
                flags = flags.union(PageFlags::EXEC);
            }
            return Some(flags);
        }
        // PE headers and alignment gaps are read-only.
        return Some(PageFlags::READ);
    }
    Some(PageFlags::READ.union(PageFlags::WRITE))
}

fn idle() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

fn draw_test_pattern(fb: &FramebufferInfo) {
    let width = fb.width as u64;
    let height = fb.height as u64;
    let stride = fb.stride as u64;
    if width == 0 || height == 0 || stride < width.saturating_mul(4) {
        return;
    }
    if fb.size < stride.saturating_mul(height) || fb.base == 0 {
        return;
    }

    let base = fb.base as *mut u8;
    let (red, green, blue) = match fb.format {
        PixelFormat::Rgb => (0x0000_00ffu32, 0x0000_ff00u32, 0x00ff_0000u32),
        PixelFormat::Bgr | PixelFormat::BitMask | PixelFormat::Unknown => {
            (0x00ff_0000u32, 0x0000_ff00u32, 0x0000_00ffu32)
        }
    };

    for y in 0..height {
        for x in 0..width {
            let band = (x * 4 / width) as u32;
            let color = match band {
                0 => red,
                1 => green,
                2 => blue,
                _ => 0x00ff_ffff,
            };
            let offset = y * stride + x * 4;
            // SAFETY: `offset + 4 <= stride*height <= fb.size`, the framebuffer
            // is identity-mapped by the firmware, and writes are volatile.
            unsafe {
                core::ptr::write_volatile(base.add(offset as usize) as *mut u32, color);
            }
        }
    }
}

fn probe_acpi(rsdp_addr: u64) {
    let console = &crate::console::EARLY_CONSOLE;

    // SAFETY: the RSDP address comes from the UEFI configuration table and the
    // first 20 bytes are the ACPI 1.0 structure.
    let Some(first) = (unsafe { phys_slice(rsdp_addr, 20) }) else {
        console.write_str("kernel: acpi invalid\n");
        return;
    };
    let length = if first[9] >= 2 { 36 } else { 20 };
    // SAFETY: same firmware-owned ACPI region; `length` is 20 or 36.
    let Some(bytes) = (unsafe { phys_slice(rsdp_addr, length) }) else {
        console.write_str("kernel: acpi invalid\n");
        return;
    };
    let Ok(rsdp) = acpi::Rsdp::parse(bytes) else {
        console.write_str("kernel: acpi rsdp error\n");
        return;
    };

    console.write_str("kernel: acpi rsdp=");
    console.write_hex(rsdp_addr);
    console.write_str("\n");

    let (root_addr, entry_size) = match (rsdp.xsdt_address, rsdp.rsdt_address) {
        (Some(xsdt), _) => (xsdt, 8),
        (None, Some(rsdt)) => (rsdt as u64, 4),
        _ => {
            console.write_str("kernel: acpi no root table\n");
            return;
        }
    };

    let Some((root, header)) = read_table(root_addr) else {
        console.write_str("kernel: acpi root error\n");
        return;
    };
    if !header.has_signature(b"XSDT") && !header.has_signature(b"RSDT") {
        console.write_str("kernel: acpi root signature\n");
        return;
    }

    let entries_len = header.length as usize - 36;
    let entries = &root[36..36 + entries_len];
    for chunk in entries.chunks_exact(entry_size) {
        let table_addr = if entry_size == 8 {
            u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64
        };
        let Some((table, table_header)) = read_table(table_addr) else {
            continue;
        };
        match &table_header.signature {
            b"APIC" => match acpi::Madt::parse(table) {
                Ok(madt) => {
                    console.write_str("kernel: acpi madt cpus=");
                    console.write_u64(madt.local_apic_count() as u64);
                    console.write_str(" entries=");
                    console.write_u64(madt.entry_count() as u64);
                    console.write_str("\n");
                }
                Err(_) => console.write_str("kernel: acpi madt error\n"),
            },
            b"MCFG" => match acpi::Mcfg::parse(table) {
                Ok(mcfg) => {
                    console.write_str("kernel: acpi mcfg entries=");
                    console.write_u64(mcfg.entry_count() as u64);
                    console.write_str("\n");
                }
                Err(_) => console.write_str("kernel: acpi mcfg error\n"),
            },
            b"FACP" => match acpi::Fadt::parse(table) {
                Ok(_) => console.write_str("kernel: acpi fadt ok\n"),
                Err(_) => console.write_str("kernel: acpi fadt error\n"),
            },
            _ => {}
        }
    }
}

fn read_table(addr: u64) -> Option<(&'static [u8], acpi::TableHeader)> {
    // SAFETY: ACPI table addresses are firmware-reserved and identity-mapped.
    let header_bytes = unsafe { phys_slice(addr, 36) }?;
    let header = acpi::TableHeader::decode(header_bytes).ok()?;
    let length = header.length as usize;
    if !(36..=MAX_ACPI_TABLE).contains(&length) {
        return None;
    }
    // SAFETY: same firmware-owned table; the length was read from its header
    // and bounded by MAX_ACPI_TABLE.
    let table = unsafe { phys_slice(addr, length) }?;
    if !acpi::checksum_ok(table) {
        return None;
    }
    Some((table, header))
}

/// # Safety
/// `addr..addr+len` must be firmware-reserved, identity-mapped memory.
unsafe fn phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
    if addr == 0 || len == 0 || addr > u64::MAX - len as u64 {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
}
