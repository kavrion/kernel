//! Modern virtio-gpu 2D transport glue.
//!
//! This module connects three pieces that already exist in `kernel-drivers`:
//!
//! - [`ModernVirtioPci`] maps the virtio modern capabilities over PCI and
//!   programs one split control queue;
//! - [`VirtioGpu2D`] drives the 2D command state machine through the
//!   [`GpuQueue`] trait;
//! - [`ActivePageTablesMapper`] installs the BAR windows in the active page
//!   tables.
//!
//! [`probe`] implements the device side: it finds `1af4:1050` on PCI bus 0,
//! validates the decoded BARs and capability windows, negotiates
//! `VIRTIO_F_VERSION_1` (the driver supports none of the optional 3D/EDID/blob
//! GPU features), allocates one contiguous DMA window for the split rings and
//! the command/response buffers, and returns a polling [`VirtioGpu2D`].
//!
//! [`GpuQueueAdapter`] is the reverse direction: it publishes one
//! command/response descriptor pair, writes the available ring, notifies the
//! device and polls the used ring. The response lives in DMA memory, so
//! [`GpuQueue::read_response`] copies it into the driver buffer after
//! completion.
//!
//! Limits: polling only (no MSI-X/IRQ), one command in flight, no IOMMU, no
//! packed rings, one control queue of at most 64 descriptors. The ring and
//! buffer DMA window is never freed (`DmaBuffer` has no release path yet), so
//! a failed probe or the live backend leaks those frames for the kernel
//! lifetime.

#![cfg_attr(not(all(target_arch = "x86_64", not(test))), allow(dead_code))]

use kernel_core::dma::DmaBuffer;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::pci::{Bar, LegacyPciConfig, MAX_DEVICE, PciAddress, PciConfig};
use kernel_drivers::virtio::feature as virtio_feature;
use kernel_drivers::virtio::{VirtioQueue, status};
use kernel_drivers::virtio_gpu::protocol::{self, MAX_SCANOUTS, config};
use kernel_drivers::virtio_gpu::{DisplayInfo, QUEUE_CONTROL, VirtioGpu2D};
use kernel_drivers::virtio_pci_modern::{
    ModernVirtioPci, VirtioPciCapability, VirtioPciCaps, common,
};

use crate::mmio_mapper::ActivePageTablesMapper;

mod queue;

pub(crate) use queue::ModernGpuQueue;
use queue::{GpuQueueAdapter, GpuRingLayout, ModernNotifier, choose_queue_size};

/// PCI bus scanned for the modern virtio-gpu function (q35 root bus).
const PCI_BUS: u8 = 0;
/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: respond to memory-space accesses.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: become a bus master (needed for DMA).
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// `0xffff` is the "no device" vendor ID.
const PCI_NO_VENDOR: u16 = 0xffff;

/// Used-ring polls before a command is declared timed out.
const GPU_POLL_LIMIT: u32 = 10_000_000;
/// Virtio feature bits the driver supports: modern transport only.
///
/// The supported virtio-gpu feature subset is intentionally empty: no
/// VIRGL, EDID, resource UUID, blob, context-init or blob-alignment support.
pub(crate) const GPU_DRIVER_FEATURES: u64 = virtio_feature::VERSION_1;

/// Fallback display mode when the device reports no enabled scanout.
const DEFAULT_WIDTH: u32 = 1024;
const DEFAULT_HEIGHT: u32 = 768;

/// Locate `1af4:1050` on bus 0.
fn find_modern_gpu(config: &LegacyPciConfig) -> KernelResult<PciAddress> {
    for device in 0..=MAX_DEVICE {
        let first = PciAddress::new(PCI_BUS, device, 0)?;
        if config.vendor_id(first)? == PCI_NO_VENDOR {
            continue;
        }
        let functions = if config.header_type(first)? & 0x80 != 0 {
            8
        } else {
            1
        };
        for function in 0..functions {
            let address = PciAddress::new(PCI_BUS, device, function)?;
            if config.vendor_id(address)? != protocol::PCI_VENDOR_ID {
                continue;
            }
            if config.device_id(address)? == protocol::PCI_DEVICE_ID_MODERN {
                return Ok(address);
            }
        }
    }
    Err(KernelError::NotFound)
}

/// Enable memory-space decoding and bus mastering.
fn enable_pci(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<()> {
    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER,
    )
}

/// Check one BAR decoded by `kernel-drivers::pci`.
///
/// `read_bars` already validates power-of-two sizing and base alignment,
/// including the upper dword of 64-bit memory BARs. This second pass rejects
/// zero, oversized/overflowing and non-memory windows and enforces the 52-bit
/// physical limit of the page tables.
fn validate_memory_bar(bar: Bar) -> KernelResult<u64> {
    let Bar::Memory { base, size, .. } = bar else {
        return Err(KernelError::Corrupted);
    };
    let start = base.get();
    if size < 16 || !size.is_power_of_two() || start == 0 || start & (size - 1) != 0 {
        return Err(KernelError::Corrupted);
    }
    let end = start.checked_add(size).ok_or(KernelError::Corrupted)?;
    if end > (1 << 52) {
        return Err(KernelError::Corrupted);
    }
    Ok(size)
}

/// Validate every capability window before mapping it.
fn validate_caps(caps: &VirtioPciCaps) -> KernelResult<()> {
    let bars = caps.bars();
    if u64::from(caps.common().length()) < u64::from(common::SIZE) {
        return Err(KernelError::Corrupted);
    }
    let check = |capability: &VirtioPciCapability| -> KernelResult<()> {
        let bar = bars
            .get(usize::from(capability.bar()))
            .copied()
            .ok_or(KernelError::Corrupted)?;
        validate_memory_bar(bar)?;
        let phys = capability.phys_addr(&bars)?;
        let end = phys
            .get()
            .checked_add(u64::from(capability.length()))
            .ok_or(KernelError::Corrupted)?;
        if end > (1 << 52) {
            return Err(KernelError::Corrupted);
        }
        Ok(())
    };
    check(&caps.common())?;
    check(&caps.notify())?;
    if let Some(isr) = caps.isr() {
        check(&isr)?;
    }
    if let Some(device) = caps.device() {
        check(&device)?;
    }
    Ok(())
}

fn map_capability(
    mapper: &mut ActivePageTablesMapper,
    bars: &[Bar; 6],
    capability: &VirtioPciCapability,
) -> KernelResult<MmioRegion> {
    let phys = capability.phys_addr(bars)?;
    MmioRegion::map(mapper, phys, u64::from(capability.length()))
}

fn read_num_scanouts(transport: &ModernVirtioPci<MmioRegion>) -> KernelResult<u32> {
    let count = transport.read_device_config_u32(usize::from(config::NUM_SCANOUTS))?;
    let count = count.min(MAX_SCANOUTS as u32);
    if count == 0 {
        return Err(KernelError::NotSupported);
    }
    Ok(count)
}

/// Display mode reported by the first enabled scanout, if any.
fn native_mode(display: &DisplayInfo) -> (u32, u32) {
    for scanout in &display.scanouts {
        if scanout.is_enabled() && scanout.rect.width > 0 && scanout.rect.height > 0 {
            return (scanout.rect.width, scanout.rect.height);
        }
    }
    (DEFAULT_WIDTH, DEFAULT_HEIGHT)
}

/// Probe and initialize the modern virtio-gpu device.
///
/// Returns the polling driver plus the native display geometry. `NotFound`
/// means no `1af4:1050` function is present; every other error means a device
/// was found but its transport, DMA window or first `GET_DISPLAY_INFO` failed.
pub(crate) fn probe() -> KernelResult<(VirtioGpu2D<ModernGpuQueue>, (u32, u32))> {
    let mut config = LegacyPciConfig;
    let address = find_modern_gpu(&config)?;

    // Capability discovery reads BARs through the standard write-all-ones
    // probe while memory decoding is still disabled, as the PCI layer expects.
    let caps = VirtioPciCaps::discover(&mut config, address)?;
    validate_caps(&caps)?;
    enable_pci(&mut config, address)?;

    let mut mapper = ActivePageTablesMapper::new()?;
    let bars = caps.bars();
    let common_region = map_capability(&mut mapper, &bars, &caps.common())?;
    let notify_region = map_capability(&mut mapper, &bars, &caps.notify())?;
    let isr_region = caps
        .isr()
        .map(|cap| map_capability(&mut mapper, &bars, &cap))
        .transpose()?;
    let device_region = caps
        .device()
        .map(|cap| map_capability(&mut mapper, &bars, &cap))
        .transpose()?;

    let mut transport = ModernVirtioPci::from_capabilities(
        common_region,
        notify_region,
        isr_region,
        device_region,
        caps.notify().notify_off_multiplier().unwrap_or(0),
    )?;

    transport.reset()?;
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER)?;
    transport.negotiate_features(GPU_DRIVER_FEATURES, true)?;
    let num_scanouts = read_num_scanouts(&transport)?;
    let max_size = transport.queue_max_size(QUEUE_CONTROL)?;
    let queue_size = choose_queue_size(max_size).ok_or(KernelError::NotSupported)?;
    let layout = GpuRingLayout::for_size(queue_size).ok_or(KernelError::NoMemory)?;
    let frames = layout.frames().ok_or(KernelError::NoMemory)?;

    // The DMA window outlives every probe failure and the backend; note the
    // leak in the module documentation.
    let dma = crate::init::with_frames(|allocator| DmaBuffer::alloc(allocator, frames))
        .ok_or(KernelError::NoMemory)?;
    let base = dma.phys().get();
    let queue = VirtioQueue::new(
        QUEUE_CONTROL,
        queue_size,
        kernel_core::mem::PhysAddr::new(layout.descriptor_phys(base)?),
        kernel_core::mem::PhysAddr::new(layout.available_phys(base)?),
        kernel_core::mem::PhysAddr::new(layout.used_phys(base)?),
    )
    .map_err(|_| KernelError::Corrupted)?;
    let split = transport.setup_queue(&queue)?;
    transport.set_status(
        status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
    )?;

    let notifier = ModernNotifier::new(transport, split);
    let queue = GpuQueueAdapter::new(notifier, dma, layout)?;
    let mut gpu = VirtioGpu2D::with_poll_limit(queue, num_scanouts, GPU_POLL_LIMIT)
        .map_err(KernelError::from)?;
    let display = gpu.get_display_info().map_err(KernelError::from)?;
    Ok((gpu, native_mode(&display)))
}

#[cfg(test)]
#[path = "virtio_gpu/tests.rs"]
mod tests;
