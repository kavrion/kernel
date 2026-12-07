//! Minimal UEFI stub for the kernel.
//!
//! This binary is the bootable PE/COFF image. It exits UEFI boot services,
//! builds a `BootInfo` from the firmware memory map and jumps into the kernel.
//! GOP/ACPI handoff is added in F0.1; F0 only needs a serial handoff.

#![no_std]
#![no_main]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_boot::{
    BOOT_MAGIC, BOOT_VERSION, BootInfo, ByteSlice, FramebufferInfo, MemoryKind, MemoryMap,
    MemoryRegion, PixelFormat,
};
use uefi::mem::memory_map::{MemoryMap as _, MemoryType};
use uefi::prelude::*;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat as UefiPixelFormat};
use uefi::proto::loaded_image::LoadedImage;
use uefi::table::cfg::ConfigTableEntry;

/// Maximum UEFI descriptors copied into the kernel boot info.
const MAX_REGIONS: usize = 256;
/// Bootstrap heap for F0. A real physical allocator replaces it in F1.
const HEAP_SIZE: usize = 1 << 20;

struct Heap(UnsafeCell<[u8; HEAP_SIZE]>);

// SAFETY: the bump allocator serializes access through `NEXT`.
unsafe impl Sync for Heap {}

static HEAP: Heap = Heap(UnsafeCell::new([0; HEAP_SIZE]));
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Bump;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut current = NEXT.load(Ordering::Relaxed);
        loop {
            let align = layout.align();
            let aligned = match current.checked_add(align - 1) {
                Some(v) => v & !(align - 1),
                None => return null_mut(),
            };
            let end = match aligned.checked_add(layout.size()) {
                Some(v) => v,
                None => return null_mut(),
            };
            if end > HEAP_SIZE {
                return null_mut();
            }
            match NEXT.compare_exchange_weak(current, end, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    // SAFETY: `aligned..end` is inside the static heap.
                    return unsafe { HEAP.0.get().cast::<u8>().add(aligned) };
                }
                Err(actual) => current = actual,
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump allocator: no-op for F0.
    }
}

#[global_allocator]
static ALLOCATOR: Bump = Bump;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    serial_write(b"kernel-uefi: panic\n");
    loop {
        core::hint::spin_loop();
    }
}

#[entry]
fn main() -> Status {
    serial_write(b"kernel-uefi: start\n");

    // Probe firmware interfaces while boot services are still available.
    let framebuffer = probe_framebuffer();
    let rsdp = probe_rsdp();
    let kernel_image = probe_image();

    // SAFETY: after this call we never touch UEFI boot services again. The
    // stub only uses raw serial I/O, the framebuffer and the memory map.
    let mmap = unsafe { uefi::boot::exit_boot_services(None) };
    serial_write(b"kernel-uefi: boot services exited\n");

    let mut regions = [MemoryRegion {
        start: 0,
        len: 0,
        kind: MemoryKind::Reserved,
    }; MAX_REGIONS];
    let mut count = 0;

    for desc in mmap.entries() {
        if count == MAX_REGIONS {
            break;
        }
        let kind = match desc.ty {
            MemoryType::CONVENTIONAL => MemoryKind::Conventional,
            MemoryType::LOADER_CODE | MemoryType::LOADER_DATA => MemoryKind::LoaderData,
            MemoryType::BOOT_SERVICES_CODE => MemoryKind::BootServicesCode,
            MemoryType::BOOT_SERVICES_DATA => MemoryKind::BootServicesData,
            MemoryType::RUNTIME_SERVICES_CODE => MemoryKind::RuntimeServicesCode,
            MemoryType::RUNTIME_SERVICES_DATA => MemoryKind::RuntimeServicesData,
            MemoryType::ACPI_RECLAIM => MemoryKind::AcpiReclaim,
            MemoryType::ACPI_NON_VOLATILE => MemoryKind::AcpiNvs,
            MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE => MemoryKind::Mmio,
            MemoryType::UNUSABLE => MemoryKind::Unusable,
            _ => MemoryKind::Reserved,
        };
        regions[count] = MemoryRegion {
            start: desc.phys_start,
            len: desc.page_count.saturating_mul(4096),
            kind,
        };
        count += 1;
    }

    let boot_info = BootInfo {
        magic: BOOT_MAGIC,
        version: BOOT_VERSION,
        memory_map: MemoryMap {
            ptr: regions.as_ptr(),
            len: count,
        },
        framebuffer,
        rsdp,
        kernel_image,
        initrd: None,
        cmdline: ByteSlice::empty(),
        efi_runtime: None,
        tpm_event_log: None,
    };

    serial_write(b"kernel-uefi: handoff\n");
    kernel::kernel_main(&boot_info);
}

fn probe_framebuffer() -> Option<FramebufferInfo> {
    let handle = uefi::boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = uefi::boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let info = gop.current_mode_info();

    let format = match info.pixel_format() {
        UefiPixelFormat::Rgb => PixelFormat::Rgb,
        UefiPixelFormat::Bgr => PixelFormat::Bgr,
        UefiPixelFormat::Bitmask => PixelFormat::BitMask,
        UefiPixelFormat::BltOnly => return None,
    };

    let (width, height) = info.resolution();
    let stride_pixels = info.stride();
    if width == 0 || height == 0 || stride_pixels < width || stride_pixels > u32::MAX as usize / 4 {
        return None;
    }

    let mut fb = gop.frame_buffer();
    let base = fb.as_mut_ptr() as u64;
    let size = fb.size() as u64;
    let stride = (stride_pixels * 4) as u32;
    if base == 0 || size < (stride as u64).saturating_mul(height as u64) {
        return None;
    }

    Some(FramebufferInfo {
        base,
        size,
        width: width as u32,
        height: height as u32,
        stride,
        format,
    })
}

fn probe_rsdp() -> Option<u64> {
    uefi::system::with_config_table(|entries| {
        entries
            .iter()
            .find(|entry| entry.guid == ConfigTableEntry::ACPI2_GUID)
            .or_else(|| {
                entries
                    .iter()
                    .find(|entry| entry.guid == ConfigTableEntry::ACPI_GUID)
            })
            .map(|entry| entry.address as u64)
    })
}

fn probe_image() -> Option<kernel_boot::PhysRange> {
    let handle = uefi::boot::image_handle();
    let loaded = uefi::boot::open_protocol_exclusive::<LoadedImage>(handle).ok()?;
    let (base, size) = loaded.info();
    if base.is_null() || size == 0 {
        return None;
    }
    Some(kernel_boot::PhysRange {
        start: base as u64,
        len: size,
    })
}

fn serial_write(bytes: &[u8]) {
    for &byte in bytes {
        // SAFETY: COM1 is reserved for the boot log in F0.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x3f8u16,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}
