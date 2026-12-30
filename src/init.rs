//! Kernel init and the idle loop.
//!
//! F0.1: validate the boot handoff, clear the framebuffer, initialize the
//! physical frame allocator and parse the static ACPI tables. Userland and
//! page-table switching arrive in F0.2/F1.

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_boot::{BootInfo, FramebufferInfo, PhysRange, PixelFormat};
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::console::Console;
use kernel_core::cpu;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags, PhysAddr, VirtAddr};
use kernel_core::paging::{DIRECT_MAP_BASE, HUGE_PAGE_SIZE, IdentityPageMemory, PageTableBuilder};
use kernel_core::pe::PeHeaders;

use crate::acpi::phys_slice;

const PAGE_BYTES: u64 = PAGE_SIZE as u64;

/// Boot the kernel from a validated boot block.
pub fn kernel_main(boot: &BootInfo) -> ! {
    let console = &crate::console::EARLY_CONSOLE;
    kernel_services::mmio_mapper::install_frame_hook();

    if boot.validate().is_err() {
        console.write_str("kernel: boot error\n");
        idle();
    }
    console.write_str("kernel: boot ok\n");

    // SAFETY: `validate()` checked the command-line pointer when len is
    // non-zero and the loader-owned bytes outlive this call (the kernel never
    // returns to the loader).
    let boot_cmdline = unsafe { boot.cmdline.as_slice() };
    crate::proc_backend::set_boot_cmdline(boot_cmdline);
    // Mix the boot command line as zero-credit entropy; hardware and device
    // seeding below adds the credited randomness.
    crate::crypto::random::mix_entropy(boot_cmdline, 0);
    console.write_str("kernel: cmdline len=");
    console.write_u64(boot_cmdline.len() as u64);
    console.write_str("\n");

    kernel_core::arch::init();
    console.write_str("kernel: cpu ok\n");
    let protections = kernel_core::arch::x86_64::hardening::active_protections();
    console.write_str("kernel: hardening nx=");
    console.write_u64(protections.nx as u64);
    console.write_str(" wp=");
    console.write_u64(protections.wp as u64);
    console.write_str(" smep=");
    console.write_u64(protections.smep as u64);
    console.write_str(" smap=");
    console.write_u64(protections.smap as u64);
    console.write_str(" ac=");
    console.write_u64(kernel_core::arch::x86_64::hardening::ac_enabled() as u64);
    console.write_str("\n");

    // Select the neutral entry/memory policy of the active profile before
    // programming the hardware entry MSRs. The native profile keeps strict
    // W^X and the neutral KNA-1 layout; the compatibility adapter installs its
    // own entry layout, int 0x80 hook and user-W+X policy from `abi-linux`.
    #[cfg(feature = "abi-linux")]
    {
        abi_linux::linux_entry::install();
        // Exec/stack hooks must be registered before the boot init image is
        // loaded from the initramfs below.
        abi_linux::dispatch::install_kernel_hooks();
        // Linux virtual view hooks must precede driver probes so device
        // registration sees the Linux devtmpfs catalog and proc/sysfs roots
        // are ready when the VFS mounts them.
        abi_linux::linux_views::install();
    }
    #[cfg(not(feature = "abi-linux"))]
    {
        kernel_core::arch::set_syscall_entry_layout(kernel_core::arch::SyscallEntryLayout::NEUTRAL);
        kernel_core::policy::set_write_execute_policy(
            kernel_core::policy::WriteExecutePolicy::Strict,
        );
    }
    // Native `syscall`/`iretq` entry plus the registered dispatcher. Must run
    // after the GDT/TSS and before any transition to ring 3.
    kernel_core::arch::init_syscall();
    kernel_core::arch::set_syscall_handler(crate::abi::dispatch_current);
    // The compat personality installs its Linux result encoder inside
    // `install_kernel_hooks()`; only the native-only build needs the neutral
    // composition encoder here.
    #[cfg(not(feature = "abi-linux"))]
    kernel_services::process::set_result_encoder(crate::abi::encode_result);
    console.write_str("kernel: syscall ok\n");

    match boot.framebuffer {
        Some(fb) => {
            clear_framebuffer(&fb);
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
            match crate::gfx::fbcon::format_from_boot(fb.format) {
                Some(format) => crate::gfx::fbcon::init(fb, format),
                None => crate::gfx::fbcon::off("unsupported-format"),
            }
        }
        None => {
            console.write_str("kernel: framebuffer none\n");
            crate::gfx::fbcon::off("no-framebuffer");
        }
    }

    // SAFETY: `validate()` checked the map pointer, and the loader-owned map
    // outlives this call (the kernel never returns to the loader).
    let regions = unsafe { boot.memory_map.as_slice() };
    let memory = kernel_services::init::with_frames(|allocator| {
        // The user virtual window is identity-mapped first, then replaced by
        // user pages. Reserve its physical frames so page tables never land
        // there.
        match allocator.init(regions) {
            Ok(()) => {
                let usable = allocator.usable_bytes();
                let frames = allocator.free_frames() as u64;
                crate::fs::tmpfs::set_total_memory_bytes(usable);
                allocator.reserve_range(USER_BASE, USER_LIMIT - USER_BASE);
                Some((usable, frames))
            }
            Err(_) => None,
        }
    });
    match memory {
        Some((usable, frames)) => {
            console.write_str("kernel: memory free_mib=");
            console.write_u64(usable / (1024 * 1024));
            console.write_str(" frames=");
            console.write_u64(frames);
            console.write_str("\n");
        }
        None => console.write_str("kernel: memory error\n"),
    }

    match boot.initrd {
        Some(range) => {
            console.write_str("kernel: initrd len=");
            console.write_u64(range.len);
            console.write_str("\n");
        }
        None => console.write_str("kernel: initrd none\n"),
    }

    let initramfs = boot.initrd.and_then(|range| {
        let len = usize::try_from(range.len).ok()?;
        phys_slice(range.start, len)
    });
    if let Some(bytes) = initramfs {
        // Keep the image reachable after boot: `execve` resolves programs from
        // this same stable, identity-mapped copy.
        kernel_services::init::set_initramfs(bytes);
    }
    if let Some(range) = boot.kernel_image
        && range.len > 0
        && range.len <= 64 * 1024 * 1024
        && let Ok(len) = usize::try_from(range.len)
    {
        // Capture the loaded kernel image for boot measurement (SHA-256 into
        // TPM PCR 16) when no initramfs is present.
        if let Some(bytes) = phys_slice(range.start, len) {
            kernel_services::init::set_kernel_image(bytes);
        }
    }

    // Weak boot metadata (zero credit) precedes the boot init image so static
    // AT_RANDOM has a per-boot key even without RDRAND; RTC is mixed later.
    seed_boot_entropy(boot, regions, None);

    // Build page tables, load `init` from the initramfs and prepare user pages.
    let (paging, free_before, free_after) = kernel_services::init::with_frames(|allocator| {
        let before = allocator.free_frames();
        let paging = build_page_tables(boot, regions, allocator, cpu::read_rsp(), initramfs);
        (paging, before, allocator.free_frames())
    });
    if let Some(setup) = paging {
        console.write_str("kernel: paging root=");
        console.write_hex(setup.root.start().get());
        console.write_str(" pages=");
        console.write_u64(free_before.saturating_sub(free_after) as u64);
        console.write_str(" user=");
        console.write_u64(setup.user.is_some() as u64);
        console.write_str("\n");
    } else {
        console.write_str("kernel: paging skipped\n");
    }

    let acpi_info = match boot.rsdp {
        Some(rsdp) => crate::acpi::probe(rsdp),
        None => {
            console.write_str("kernel: acpi none\n");
            console.write_str("kernel: iommu dmar none\n");
            None
        }
    };

    let mut timer_ok = false;
    if let Some(info) = acpi_info {
        if kernel_core::arch::init_timer(info.apic_base).is_ok() {
            console.write_str("kernel: apic ok\n");
            kernel_core::arch::wait_ticks(3);
            console.write_str("kernel: timer ok\n");
            timer_ok = true;
        } else {
            console.write_str("kernel: timer error\n");
        }
    } else {
        console.write_str("kernel: timer none\n");
    }

    // Mount the root tmpfs and its demo content before entering userland. A
    // failure is logged but never blocks the boot path.
    match crate::vfs::init() {
        Ok(()) => console.write_str("kernel: vfs ok\n"),
        Err(_) => console.write_str("kernel: vfs error\n"),
    }
    if let Some(setup) = paging {
        console.write_str("kernel: paging activating\n");
        // SAFETY: the root frame is a fully built 4-level table that maps the
        // current code, stack, framebuffer, ACPI memory and direct map. The
        // current stack and RIP are identity-mapped by `build_page_tables`.
        unsafe {
            cpu::write_cr3(setup.root.start().get());
        }
        console.write_str("kernel: paging active\n");
        if timer_ok {
            kernel_core::arch::wait_ticks(3);
            console.write_str("kernel: timer post-cr3\n");
        }
        crate::iommu::init(regions, console);
        // Park the firmware-started APs before any driver probe. The kernel is
        // still uniprocessor, but with every AP in `cli; hlt` it is safe to
        // boot with more than one vCPU. A missing MADT or timer leaves the
        // system in the documented UP/-smp 1 configuration.
        match (acpi_info, timer_ok) {
            (Some(info), true) => crate::smp::park(&info, regions, setup.root, console),
            _ => {
                console.write_str("kernel: ap parked=0\n");
                console.write_str("kernel: ap online=0\n");
            }
        }
        // TPM 2.0 CRB: probe, report capabilities, read/extend PCR 16 and
        // publish /dev/tpm0. Missing/failed hardware never blocks boot.
        let tpm2 = crate::acpi::platform().and_then(|platform| platform.tpm2);
        crate::tpm::init(console, tpm2);
        // KMA-M0: run the embedded demo module in a private W^X window. The
        // loader validates the ELF, rejects imports, applies local
        // relocations, calls init/exit and releases the window. A failure is
        // logged and never blocks the boot path.
        crate::kma::run_demo(console, setup.root);
        // Legacy virtio-blk: read-only probe and sector-0 self-test. A missing
        // or unsupported device never blocks the boot path.
        match crate::virtio_blk::init_all() {
            Ok(devices) => {
                for (_bus, _device, capacity) in &devices {
                    console.write_str("kernel: virtio-blk capacity=");
                    console.write_u64(*capacity);
                    console.write_str("\n");
                }
                match crate::virtio_blk::register_block_devices() {
                    Ok(names) => {
                        console.write_str("kernel: block devices");
                        for name in &names {
                            console.write_str(" ");
                            console.write_str(name.as_str());
                        }
                        console.write_str("\n");
                    }
                    Err(_) => console.write_str("kernel: block devices error\n"),
                }
            }
            Err(kernel_core::KernelError::NotFound) => {
                console.write_str("kernel: virtio-blk none\n");
            }
            Err(_) => console.write_str("kernel: virtio-blk error\n"),
        }
        // F5: NVMe controller over BAR0 MMIO. The probe logs its own
        // `kernel: nvme ...` details; a missing or failed device never blocks
        // the boot path. The namespace is published as /dev/nvme0n1.
        match crate::nvme::init() {
            Ok((_bus, _device, capacity)) => {
                console.write_str("kernel: nvme capacity=");
                console.write_u64(capacity);
                console.write_str("\n");
                match crate::nvme::register_block_devices(capacity) {
                    Ok(names) => {
                        console.write_str("kernel: nvme block devices");
                        for name in &names {
                            console.write_str(" ");
                            console.write_str(name.as_str());
                        }
                        console.write_str("\n");
                    }
                    Err(_) => console.write_str("kernel: nvme block devices error\n"),
                }
            }
            Err(kernel_core::KernelError::NotFound) => {
                console.write_str("kernel: nvme none\n");
            }
            Err(_) => console.write_str("kernel: nvme error\n"),
        }
        // AHCI/SATA: probe the first controller, map ABAR and publish
        // /dev/sda plus primary partitions. Missing hardware is logged and
        // never blocks the boot path.
        match crate::ahci::init() {
            Ok(capacity) => {
                console.write_str("kernel: ahci capacity=");
                console.write_u64(capacity);
                console.write_str("\n");
                match crate::ahci::register_block_devices(capacity) {
                    Ok(names) => {
                        console.write_str("kernel: ahci block devices");
                        for name in &names {
                            console.write_str(" ");
                            console.write_str(name.as_str());
                        }
                        console.write_str("\n");
                    }
                    Err(_) => console.write_str("kernel: ahci block devices error\n"),
                }
            }
            Err(kernel_core::KernelError::NotFound) => {
                console.write_str("kernel: ahci none\n");
            }
            Err(_) => console.write_str("kernel: ahci error\n"),
        }
        // Loop devices and /dev/loop-control for the live medium.
        match crate::loop_device::init() {
            Ok(()) => console.write_str("kernel: loop ok\n"),
            Err(_) => console.write_str("kernel: loop error\n"),
        }
        // AHCI ATAPI CD-ROM/DVD: publish /dev/sr0 for live media.
        match crate::ahci::init_cd() {
            Ok((blocks, block_size)) => {
                console.write_str("kernel: ahci cd blocks=");
                console.write_u64(blocks);
                console.write_str(" block=");
                console.write_u64(u64::from(block_size));
                console.write_str("\n");
                match crate::ahci::register_cd_device(blocks, block_size) {
                    Ok(names) => {
                        console.write_str("kernel: ahci cd devices");
                        for name in &names {
                            console.write_str(" ");
                            console.write_str(name.as_str());
                        }
                        console.write_str("\n");
                    }
                    Err(_) => console.write_str("kernel: ahci cd devices error\n"),
                }
            }
            Err(kernel_core::KernelError::NotFound) => {
                console.write_str("kernel: ahci cd none\n");
            }
            Err(_) => console.write_str("kernel: ahci cd error\n"),
        }
        // Read-only ext4 on the virtio-blk disk, mounted at /mnt. A missing
        // disk or a non-ext4 image is logged and never blocks the boot path.
        mount_ext4(console);
        // Legacy virtio-rng: feeds getrandom when present. A missing or failed
        // device is logged; getrandom then reports the DRBG credit honestly.
        match crate::virtio_rng::init() {
            Ok(()) => {
                console.write_str("kernel: virtio-rng ok\n");
                let mut seed = [0u8; 32];
                if crate::virtio_rng::fill_random(&mut seed).is_ok() {
                    crate::crypto::random::mix_entropy(&seed, kernel_core::rand::READY_BITS);
                }
                seed.fill(0);
            }
            Err(kernel_core::KernelError::NotFound) => {
                console.write_str("kernel: virtio-rng none\n");
            }
            Err(_) => console.write_str("kernel: virtio-rng error\n"),
        }
        // Legacy virtio-net: probe the NIC and log its MAC. The IPv4/UDP stack
        // is attached right below; a missing or failed device never blocks
        // boot.
        match crate::virtio_net::init() {
            Ok(Some(device)) => {
                console.write_str("kernel: virtio-net mac=");
                let mut mac = [0u8; 17];
                crate::virtio_net::format_mac(
                    crate::net_api::NetDevice::mac(device.as_ref()),
                    &mut mac,
                );
                if let Ok(text) = core::str::from_utf8(&mac) {
                    console.write_str(text);
                }
                console.write_str("\n");
            }
            Ok(None) => {
                console.write_str("kernel: virtio-net none\n");
                // F5 fallback: an image without virtio-net may still expose
                // the Intel 82574L. init() caches the result and writes
                // `kernel: e1000e mac=... link=...` or `none`/`error`.
                let _ = crate::e1000e::init();
            }
            Err(_) => console.write_str("kernel: virtio-net error\n"),
        }
        // Pila IPv4/UDP sobre el mismo dispositivo. No publica nada si el NIC
        // falta y nunca detiene el arranque: los fallos se registran y el
        // userland sigue sin red.
        match crate::net::init() {
            Ok(()) if crate::net::is_up() => {
                console.write_str("kernel: net device=");
                console.write_str(crate::net::device_kind().unwrap_or("unknown"));
                console.write_str("\n");
                console.write_str("kernel: net ok\n");
                if crate::net::device_kind() == Some("e1000e") {
                    console.write_str("kernel: e1000e irq=");
                    console.write_u64(crate::e1000e::irq_count());
                    console.write_str("\n");
                }
                write_resolv_conf(console);
            }
            Ok(()) => console.write_str("kernel: net none\n"),
            Err(_) => console.write_str("kernel: net error\n"),
        }
        // Legacy virtio-9p: mount the host share at /host when present and
        // stack the persistent overlay on it. A missing share or a failed
        // overlay mount is logged and never blocks the boot path.
        match crate::virtio_9p::init() {
            Ok(Some(device)) => {
                let tag = alloc::string::String::from(device.mount_tag());
                match crate::vfs::mount_9p(device, &tag) {
                    Ok(()) => {
                        console.write_str("kernel: 9p mounted rw tag=");
                        console.write_str(tag.as_str());
                        console.write_str("\n");
                        match crate::vfs::mount_persistent_overlay() {
                            Ok(()) => console.write_str("kernel: persist overlay ok\n"),
                            Err(_) => console.write_str("kernel: persist overlay error\n"),
                        }
                    }
                    Err(_) => {
                        console.write_str("kernel: 9p mount error\n");
                        console.write_str("kernel: persist overlay error\n");
                    }
                }
            }
            Ok(None) => {
                console.write_str("kernel: 9p none\n");
                console.write_str("kernel: persist overlay none\n");
            }
            Err(_) => {
                console.write_str("kernel: 9p error\n");
                console.write_str("kernel: persist overlay none\n");
            }
        }
        // F4.1b: /dev/dri/card0 is registered after the virtio subsystems and
        // the VFS are ready and after CR3 points at the kernel page tables.
        // The DRM layer probes 1af4:1050 and selects virtio-gpu when present;
        // otherwise the memory backend is used. A probe failure never blocks
        // the boot path.
        match crate::drm::init() {
            Ok(()) => console.write_str("kernel: drm ok\n"),
            Err(_) => console.write_str("kernel: drm error\n"),
        }
        // F4.2b/F5: the evdev keyboard node. virtio-input is probed first and
        // keeps /dev/input/event0 when present; otherwise the xHCI
        // boot-keyboard fallback (`qemu-xhci` + `usb-kbd` or real hardware)
        // publishes the same node. Each probe logs its own line and never
        // blocks the boot path when no keyboard exists.
        let _ = crate::input::init();
        // Civil time for CLOCK_REALTIME and TLS certificate validation. The
        // CMOS RTC is read once after the ACPI timer and virtio setup; a
        // missing or invalid clock keeps the documented fallback epoch from
        // `kernel_core::time`. Port I/O runs through the safe `X86PortIo`
        // contract in `kernel-core`.
        let mut rtc = crate::drivers::rtc::CmosRtc::new(crate::drivers::X86PortIo);
        let mut rtc_epoch: Option<u64> = None;
        match rtc.read_unix() {
            Ok(seconds) => {
                rtc_epoch = Some(seconds);
                kernel_core::time::set_realtime_epoch(seconds);
                console.write_str("kernel: rtc epoch=");
                console.write_u64(seconds);
                console.write_str("\n");
            }
            Err(_) => console.write_str("kernel: rtc error fallback epoch\n"),
        }
        // Weak boot metadata and RTC time are mixed with zero credit and never
        // mark the DRBG ready; report the real hardware/device credit.
        seed_boot_entropy(boot, regions, rtc_epoch);
        console.write_str("kernel: rng ready=");
        console.write_u64(kernel_core::rand::is_ready() as u64);
        console.write_str(" bits=");
        console.write_u64(kernel_core::rand::entropy_bits() as u64);
        console.write_str("\n");
        #[cfg(feature = "abi-linux")]
        if let Some(user) = setup.user {
            match crate::process::init(setup.root, kernel_core::arch::syscall_stack_top(), user.brk)
            {
                Ok(()) => console.write_str("kernel: processes ok\n"),
                Err(_) => console.write_str("kernel: processes error\n"),
            }
            // The Arch-compat profile explicitly selects the Linux personality
            // for PID 1; the kernel default remains KNA-1. Linux virtual views
            // were installed by the personality layer before VFS and driver
            // initialization.
            let _ = crate::process::set_current_abi_id(kavrion_abi::AbiId::LINUX);
            console.write_str("kernel: entering userland\n");
            // SAFETY: user pages, GDT selectors, TSS and the int 0x80 gate are
            // installed; the root tables are active.
            unsafe {
                kernel_core::arch::x86_64::user::enter(user.entry, user.stack_top);
            }
        }
        #[cfg(not(feature = "abi-linux"))]
        {
            let _ = &setup.user;
            crate::native::run(console);
        }
    }

    idle();
}

/// Mix weak boot metadata, RTC time and timing samples with zero credit.
///
/// Memory map, image, framebuffer, RTC and TSC/RSP values are not trusted
/// randomness: they only vary the per-boot DRBG stream and never mark it
/// ready. Hardware RNG and virtio-rng are the only credited sources.
fn seed_boot_entropy(boot: &BootInfo, regions: &[kernel_boot::MemoryRegion], rtc: Option<u64>) {
    let mut sample = [0u8; 128];
    let mut cursor = 0usize;
    let mut push_u64 = |value: u64| {
        if cursor + 8 <= sample.len() {
            sample[cursor..cursor + 8].copy_from_slice(&value.to_le_bytes());
            cursor += 8;
        }
    };
    push_u64(rtc.unwrap_or(0));
    push_u64(kernel_core::cpu::read_rsp());
    push_u64(kernel_core::cpu::rdtsc());
    push_u64(boot.memory_map.len as u64);
    if let Some(range) = boot.initrd {
        push_u64(range.start);
        push_u64(range.len);
    }
    if let Some(range) = boot.kernel_image {
        push_u64(range.start);
        push_u64(range.len);
    }
    if let Some(fb) = boot.framebuffer {
        push_u64(fb.base);
        push_u64(fb.size);
        push_u64(u64::from(fb.width) << 32 | u64::from(fb.height));
        push_u64(u64::from(fb.stride));
    }
    for region in regions.iter().take(4) {
        push_u64(region.start ^ region.len.rotate_left(17));
    }
    crate::crypto::random::mix_entropy(&sample[..cursor], 0);
    sample.fill(0);
    let mut timing = [0u8; 48];
    for chunk in timing.chunks_mut(8) {
        chunk.copy_from_slice(&kernel_core::cpu::rdtsc().to_le_bytes());
    }
    crate::crypto::random::mix_entropy(&timing, 0);
    timing.fill(0);
}

#[derive(Clone, Copy)]
struct PageSetup {
    root: Frame,
    user: Option<crate::user::LoadedUser>,
}

fn build_page_tables(
    boot: &BootInfo,
    regions: &[kernel_boot::MemoryRegion],
    allocator: &mut BitmapFrameAllocator,
    rsp: u64,
    initramfs: Option<&[u8]>,
) -> Option<PageSetup> {
    let image = boot.kernel_image?;

    let header_len = image.len.min(64 * 1024) as usize;
    let header_bytes = phys_slice(image.start, header_len)?;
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
    let max_phys = max_phys.clamp(0x1_0000_0000, 16 * 1024 * 1024 * 1024);
    let max_phys = (max_phys + HUGE_PAGE_SIZE - 1) & !(HUGE_PAGE_SIZE - 1);

    let mut builder = PageTableBuilder::new(IdentityPageMemory, allocator).ok()?;
    let user_window = PhysRange {
        start: USER_BASE,
        len: USER_LIMIT - USER_BASE,
    };

    // Identity map: huge pages except 2 MiB windows containing the image,
    // stack, framebuffer or user window, which use per-page permissions.
    let mut phys = 0;
    while phys < max_phys {
        let special = overlaps(phys, HUGE_PAGE_SIZE, image)
            || overlaps(phys, HUGE_PAGE_SIZE, stack)
            || overlaps(phys, HUGE_PAGE_SIZE, user_window)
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

    let user = initramfs.and_then(|bytes| crate::user::load(&mut builder, bytes));
    Some(PageSetup {
        root: builder.root(),
        user,
    })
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
    if (USER_BASE..USER_LIMIT).contains(&page) {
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

/// Try to mount the virtio-blk disk as ext4 at `/mnt`.
///
/// `kernel: ext4 none` covers both a missing device and a disk without a
/// valid ext4 superblock. I/O, timeout and memory failures are reported as
/// `kernel: ext4 error`; none of them stop the boot.
fn mount_ext4(console: &impl Console) {
    let Ok(capacity) = crate::virtio_blk::capacity_sectors(0) else {
        console.write_str("kernel: ext4 none\n");
        return;
    };
    let device: alloc::sync::Arc<dyn crate::fs::block::BlockDevice> =
        alloc::sync::Arc::new(crate::virtio_blk::VirtioBlockDevice::new(0));
    match crate::vfs::mount_ext4_disk(device, capacity) {
        Ok(()) => {}
        Err(
            kernel_core::KernelError::Corrupted
            | kernel_core::KernelError::NotSupported
            | kernel_core::KernelError::NotFound
            | kernel_core::KernelError::InvalidArgument,
        ) => console.write_str("kernel: ext4 none\n"),
        Err(_) => console.write_str("kernel: ext4 error\n"),
    }
}

/// Write `/etc/resolv.conf` on the tmpfs with the active boot DNS.
///
/// The DHCP probe in [`crate::net::init`] leaves the lease DNS (or the static
/// fallback DNS) in the network configuration; without DNS no file is created.
/// A VFS or write failure is only logged and never stops the boot.
fn write_resolv_conf(console: &impl Console) {
    let Some(contents) = crate::net::resolv_conf() else {
        return;
    };
    let flags = OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::TRUNC;
    let Ok(fd) = crate::vfs::open("/etc/resolv.conf", flags, Mode::new(0o644)) else {
        console.write_str("kernel: resolv.conf error\n");
        return;
    };
    let written = crate::vfs::write(fd, contents.as_bytes());
    let _ = crate::vfs::close(fd);
    if !written.is_ok_and(|bytes| bytes == contents.len()) {
        console.write_str("kernel: resolv.conf error\n");
    }
}

fn idle() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

fn clear_framebuffer(fb: &FramebufferInfo) {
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
    for y in 0..height {
        for x in 0..width {
            let offset = y * stride + x * 4;
            // SAFETY: `offset + 4 <= stride*height <= fb.size`, the framebuffer
            // is identity-mapped by the firmware, and writes are volatile.
            unsafe {
                core::ptr::write_volatile(base.add(offset as usize) as *mut u32, 0);
            }
        }
    }
}
