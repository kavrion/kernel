//! Minimal UEFI stub for the kernel.
//!
//! This binary is the bootable PE/COFF image. It exits UEFI boot services,
//! builds a `BootInfo` from the firmware memory map and jumps into the kernel.
//! GOP/ACPI handoff is added in F0.1; F0 only needs a serial handoff.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use free_list_alloc::FreeListAllocator;
use kernel_boot::{
    BOOT_MAGIC, BOOT_VERSION, BootInfo, ByteSlice, FramebufferInfo, MemoryKind, MemoryMap,
    MemoryRegion, PixelFormat,
};
use kernel_libs::pe::{KAVRION_INITRD_SECTION, PeImage};
use uefi::cstr16;
use uefi::fs::FileSystem;
use uefi::mem::memory_map::{MemoryMap as _, MemoryType};
use uefi::prelude::*;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat as UefiPixelFormat};
use uefi::proto::loaded_image::LoadedImage;
use uefi::table::cfg::ConfigTableEntry;

/// Maximum UEFI descriptors copied into the kernel boot info.
const MAX_REGIONS: usize = 256;
/// Maximum loader command line bytes copied into the kernel boot info.
const MAX_CMDLINE: usize = 512;
/// Bootstrap heap used by the firmware side and by the kernel after the
/// handoff. The initramfs is read into it before `ExitBootServices` (the
/// busybox fixture pushes the cpio past 1 MiB) and the kernel later allocates
/// VFS/process structures and 8 x 64 KiB kernel stacks. Unlike the old bump
/// allocator, freed blocks are reused. 128 MiB leaves room for the fixture and
/// for fragmentation without stealing a large slice of physical memory
/// (QEMU/OVMF runs with 2 GiB).
const HEAP_SIZE: usize = 128 * 1024 * 1024;

#[repr(align(16))]
struct HeapArena(UnsafeCell<[u8; HEAP_SIZE]>);

// SAFETY: `ALLOCATOR` serializes every access to the arena and hands it to the
// free-list allocator exactly once.
unsafe impl Sync for HeapArena {}

static HEAP: HeapArena = HeapArena(UnsafeCell::new([0; HEAP_SIZE]));

struct LockedHeap {
    locked: AtomicBool,
    initialized: UnsafeCell<bool>,
    allocator: UnsafeCell<FreeListAllocator>,
}

// SAFETY: all access to the `UnsafeCell` fields happens while `locked` is held.
// UEFI runs a single thread here; the spin lock only guards reentrancy from
// allocator calls made before `main`. The lock does not disable interrupts, so
// kernel interrupt handlers must never allocate while a thread holds it.
unsafe impl Sync for LockedHeap {}

impl LockedHeap {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            initialized: UnsafeCell::new(false),
            allocator: UnsafeCell::new(FreeListAllocator::empty()),
        }
    }

    fn lock(&self) -> HeapGuard<'_> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        HeapGuard { heap: self }
    }

    /// Initialize the static arena on first use. The `uefi` crate may allocate
    /// before `main`, so lazy initialization is required.
    ///
    /// # Safety
    /// The caller must hold [`Self::lock`].
    unsafe fn ensure_init(&self) {
        // SAFETY: the lock is held, so this is the only access to the flag.
        if unsafe { *self.initialized.get() } {
            return;
        }
        let base = HEAP.0.get().cast::<u8>();
        // SAFETY: `HEAP` is a static, 16-aligned, zeroed arena that is never
        // used through another reference. The lock serializes initialization.
        let arena = unsafe { core::slice::from_raw_parts_mut(base, HEAP_SIZE) };
        // SAFETY: the arena is static and becomes exclusively owned by the
        // allocator for the rest of the boot.
        if unsafe { (*self.allocator.get()).init(arena) }.is_ok() {
            // SAFETY: the lock is held.
            unsafe { *self.initialized.get() = true };
        } else {
            serial_write(b"kernel-uefi: heap init error\n");
        }
    }
}

struct HeapGuard<'a> {
    heap: &'a LockedHeap,
}

impl Drop for HeapGuard<'_> {
    fn drop(&mut self) {
        self.heap.locked.store(false, Ordering::Release);
    }
}

unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _guard = self.lock();
        // SAFETY: the lock is held; initialization only touches statics.
        unsafe { self.ensure_init() };
        // SAFETY: the lock is held and `ensure_init` has run.
        if unsafe { !*self.initialized.get() } {
            return null_mut();
        }
        // SAFETY: the lock is held and the allocator is initialized.
        let allocator = unsafe { &mut *self.allocator.get() };
        match allocator.alloc(layout.size(), layout.align()) {
            Some(ptr) => ptr.as_ptr(),
            None => null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        let _guard = self.lock();
        // SAFETY: the lock is held; an uninitialized allocator ignores `ptr`.
        unsafe { (*self.allocator.get()).dealloc(ptr) };
    }
}

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::new();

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
    let loaded_image = probe_loaded_image();
    let kernel_image = loaded_image.map(|(start, len)| kernel_boot::PhysRange {
        start,
        len: len as u64,
    });
    let initrd = probe_initrd(loaded_image);
    let cmdline = probe_cmdline();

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
        initrd: initrd.as_ref().map(|bytes| kernel_boot::PhysRange {
            start: bytes.as_ptr() as u64,
            len: bytes.len() as u64,
        }),
        cmdline: match cmdline {
            Some(bytes) => ByteSlice {
                ptr: bytes.as_ptr(),
                len: bytes.len(),
            },
            None => ByteSlice::empty(),
        },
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

/// Prefer the KBI embedded initramfs, then fall back to the ESP file.
///
/// The embedded section lives inside the loaded PE image, which the firmware
/// unmaps (or reuses) after `ExitBootServices`. It is copied to the bootstrap
/// heap here, before the exit, and the kernel receives that copy through
/// `BootInfo`.
fn probe_initrd(image: Option<(u64, usize)>) -> Option<Vec<u8>> {
    if let Some(bytes) = probe_embedded_initrd(image) {
        return Some(bytes);
    }
    probe_initrd_file()
}

fn probe_embedded_initrd(image: Option<(u64, usize)>) -> Option<Vec<u8>> {
    let (base, size) = image?;
    // SAFETY: the `LoadedImage` protocol reports the base and mapped size of
    // our own image. The range is loader-owned and stays valid until we exit
    // boot services; this function only reads it and copies the section now.
    let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, size) };
    let pe = match PeImage::parse(bytes) {
        Ok(pe) => pe,
        Err(_) => {
            serial_write(b"initrd: embedded none\n");
            return None;
        }
    };
    let range = match pe.find_section(KAVRION_INITRD_SECTION) {
        Ok(range) => range,
        Err(_) => {
            serial_write(b"initrd: embedded none\n");
            return None;
        }
    };
    if range.size == 0 {
        serial_write(b"initrd: embedded empty\n");
        return None;
    }
    let Some(end) = range.offset.checked_add(range.size) else {
        serial_write(b"initrd: embedded error\n");
        return None;
    };
    let Some(data) = bytes.get(range.offset..end) else {
        serial_write(b"initrd: embedded error\n");
        return None;
    };
    serial_write(b"initrd: embedded size=");
    serial_write_u64(data.len() as u64);
    serial_write(b"\n");
    Some(data.to_vec())
}

fn probe_initrd_file() -> Option<Vec<u8>> {
    let fs = match uefi::boot::get_image_file_system(uefi::boot::image_handle()) {
        Ok(fs) => fs,
        Err(_) => {
            serial_write(b"initrd: no fs\n");
            return None;
        }
    };
    let mut fs = FileSystem::new(fs);
    match fs.read(cstr16!("EFI\\BOOT\\initramfs.cpio")) {
        Ok(bytes) => {
            serial_write(b"initrd: file size=");
            serial_write_u64(bytes.len() as u64);
            serial_write(b"\n");
            Some(bytes)
        }
        Err(_) => {
            serial_write(b"initrd: read error\n");
            None
        }
    }
}

fn probe_loaded_image() -> Option<(u64, usize)> {
    let handle = uefi::boot::image_handle();
    let loaded = uefi::boot::open_protocol_exclusive::<LoadedImage>(handle).ok()?;
    let (base, size) = loaded.info();
    if base.is_null() || size == 0 {
        return None;
    }
    Some((base as u64, usize::try_from(size).ok()?))
}

/// Copy the UEFI `LoadOptions` command line handed over by the boot loader.
///
/// `systemd-boot` and other EFI loaders pass the entry options as a
/// NUL-terminated UCS-2 string, while direct firmware launches may use raw
/// ASCII bytes. The result is leaked into the bootstrap heap so the pointer
/// stays valid after `ExitBootServices` for the kernel lifetime.
fn probe_cmdline() -> Option<&'static [u8]> {
    let handle = uefi::boot::image_handle();
    let loaded = uefi::boot::open_protocol_exclusive::<LoadedImage>(handle).ok()?;
    let raw = loaded.load_options_as_bytes()?;
    let text = decode_cmdline(raw);
    if text.is_empty() {
        return None;
    }
    serial_write(b"kernel-uefi: cmdline len=");
    serial_write_u64(text.len() as u64);
    serial_write(b"\n");
    Some(Box::leak(text.into_boxed_slice()))
}

fn decode_cmdline(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let utf16 = raw.len() >= 2
        && raw.len().is_multiple_of(2)
        && raw.iter().skip(1).step_by(2).all(|&byte| byte == 0)
        && raw.iter().step_by(2).any(|&byte| byte != 0);
    if utf16 {
        for pair in raw.as_chunks::<2>().0 {
            let code = u16::from_le_bytes(*pair);
            if code == 0 || out.len() >= MAX_CMDLINE {
                break;
            }
            out.push(match code {
                0x09 => b'\t',
                0x20..=0x7e => code as u8,
                _ => b'?',
            });
        }
    } else {
        for &byte in raw {
            if byte == 0 || out.len() >= MAX_CMDLINE {
                break;
            }
            out.push(match byte {
                b'\t' | 0x20..=0x7e => byte,
                _ => b'?',
            });
        }
    }
    out
}

fn serial_write_u64(mut value: u64) {
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    loop {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    serial_write(&buffer[index..]);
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
