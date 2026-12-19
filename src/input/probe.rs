//! Modern virtio-input probe: PCI function, capabilities, queue and config.
//!
//! This module isolates the hardware-facing half of [`super::init`]:
//! [`probe`] locates `1af4:1052` on bus 0, validates the virtio capabilities,
//! maps the BAR windows with [`ActivePageTablesMapper`], negotiates
//! `VIRTIO_F_VERSION_1`, programs one event queue backed by a contiguous DMA
//! window, and reads the configuration selectors into [`InputInfo`].
//!
//! Limits: one queue per device, polling only, no packed rings, no IOMMU and
//! no MSI-X. The DMA window is never freed because `DmaBuffer` has no release
//! path yet; a failed probe leaks its frames for the kernel lifetime.

use alloc::vec::Vec;

use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::pci::{Bar, LegacyPciConfig, MAX_DEVICE, PciAddress, PciConfig};
use kernel_drivers::virtio::feature as virtio_feature;
use kernel_drivers::virtio::{VirtioQueue, status};
use kernel_drivers::virtio_input::{
    self, ConfigReader, VirtioInput, VirtioInputError, config, ev, read_abs_info, read_devids,
    read_ev_bits, read_id_name, read_id_serial, read_prop_bits, trim_name,
};
use kernel_drivers::virtio_pci_modern::{
    ModernVirtioPci, VirtioPciCapability, VirtioPciCaps, common,
};

use super::evdev::{ABS_CNT, EV_FF, EV_SND, InputAbsInfo, PROP_BITS_BYTES};
use super::queue::{ModernInputQueue, ModernNotifier, RingLayout, choose_queue_size};
use super::{InputDevice, InputInfo, MAX_NAME_BYTES};
use crate::mmio_mapper::ActivePageTablesMapper;

/// PCI bus scanned for the modern virtio-input function (q35 root bus).
const PCI_BUS: u8 = 0;
/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: respond to memory-space accesses.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: become a bus master (needed for DMA).
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// `0xffff` is the "no device" vendor id.
const PCI_NO_VENDOR: u16 = 0xffff;

/// Virtio feature bits requested by this driver: modern transport only.
const INPUT_DRIVER_FEATURES: u64 = virtio_feature::VERSION_1;

/// Locate every `1af4:1052` function on bus 0.
fn find_modern_inputs(config: &LegacyPciConfig) -> KernelResult<Vec<PciAddress>> {
    let mut addresses = Vec::new();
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
            if config.vendor_id(address)? != virtio_input::PCI_VENDOR_ID {
                continue;
            }
            if config.device_id(address)? == virtio_input::PCI_DEVICE_ID_MODERN {
                addresses.push(address);
            }
        }
    }
    if addresses.is_empty() {
        Err(KernelError::NotFound)
    } else {
        Ok(addresses)
    }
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

/// Configuration accessor over the modern device-config capability.
struct TransportConfig<'a> {
    transport: &'a mut ModernVirtioPci<MmioRegion>,
}

impl ConfigReader for TransportConfig<'_> {
    fn read_config(
        &mut self,
        select: u8,
        subsel: u8,
        out: &mut [u8],
    ) -> Result<u8, VirtioInputError> {
        let header = [select, subsel];
        self.transport
            .write_device_config_slice(0, &header)
            .map_err(|_| config_error())?;
        let size = self
            .transport
            .read_device_config_u8(2)
            .map_err(|_| config_error())?;
        let count = usize::from(size).min(out.len());
        if count != 0 {
            self.transport
                .read_device_config_slice(config::HEADER_BYTES, &mut out[..count])
                .map_err(|_| config_error())?;
        }
        Ok(size)
    }
}

fn config_error() -> VirtioInputError {
    VirtioInputError::NotReady
}

/// Read one `EV_BITS` selector into a fixed bitmap and record its length.
fn read_bits_into<R: ConfigReader + ?Sized>(
    reader: &mut R,
    event_type: u16,
    target: &mut [u8],
) -> usize {
    let mut scratch = [0u8; 128];
    match read_ev_bits(reader, event_type, &mut scratch) {
        Ok(size) => {
            let copy = size.min(target.len()).min(scratch.len());
            target[..copy].copy_from_slice(&scratch[..copy]);
            copy
        }
        Err(_) => 0,
    }
}

/// Read the supported configuration selectors into [`InputInfo`].
fn read_info(transport: &mut ModernVirtioPci<MmioRegion>) -> KernelResult<InputInfo> {
    if transport.device_config_len().is_none() {
        return Err(KernelError::NotSupported);
    }
    let mut reader = TransportConfig { transport };
    let mut info = InputInfo::new();

    let mut name = [0u8; MAX_NAME_BYTES];
    let name_len = read_id_name(&mut reader, &mut name).unwrap_or(0);
    let trimmed = trim_name(&name[..name_len.min(MAX_NAME_BYTES)]);
    let source: &[u8] = if trimmed.is_empty() {
        b"virtio-input"
    } else {
        trimmed
    };
    info.set_name(source);
    info.set_phys(b"virtio-input");

    let mut serial = [0u8; 64];
    if let Ok(size) = read_id_serial(&mut reader, &mut serial) {
        let serial = trim_name(&serial[..size.min(serial.len())]);
        if !serial.is_empty() {
            info.set_uniq(serial);
        }
    }
    let mut prop_scratch = [0u8; 128];
    if let Ok(size) = read_prop_bits(&mut reader, &mut prop_scratch) {
        let copy = size.min(PROP_BITS_BYTES).min(prop_scratch.len());
        info.prop_bits[..copy].copy_from_slice(&prop_scratch[..copy]);
        info.prop_bits_len = copy;
    }
    info.key_bits_len = read_bits_into(&mut reader, ev::KEY, &mut info.key_bits);
    info.rel_bits_len = read_bits_into(&mut reader, ev::REL, &mut info.rel_bits);
    info.abs_bits_len = read_bits_into(&mut reader, ev::ABS, &mut info.abs_bits);
    info.msc_bits_len = read_bits_into(&mut reader, ev::MSC, &mut info.msc_bits);
    info.sw_bits_len = read_bits_into(&mut reader, ev::SW, &mut info.sw_bits);
    info.led_bits_len = read_bits_into(&mut reader, ev::LED, &mut info.led_bits);
    info.snd_bits_len = read_bits_into(&mut reader, EV_SND, &mut info.snd_bits);
    info.ff_bits_len = read_bits_into(&mut reader, EV_FF, &mut info.ff_bits);
    if let Ok(ids) = read_devids(&mut reader) {
        info.ids = ids;
    }

    // QEMU does not publish an EV_BITS(EV_SYN) selector, so the type bitmap is
    // rebuilt from the per-type bitmaps this driver actually forwards.
    for axis in 0..ABS_CNT {
        if info.supports_abs(axis)
            && let Ok(abs) = read_abs_info(&mut reader, axis as u8)
        {
            info.abs_info[axis] = InputAbsInfo {
                value: 0,
                minimum: abs.min,
                maximum: abs.max,
                fuzz: abs.fuzz,
                flat: abs.flat,
                resolution: abs.res,
            };
        }
    }
    info.rebuild_ev_bits();
    Ok(info)
}

/// Probe one modern virtio-input function.
fn probe_at(address: PciAddress) -> KernelResult<(InputDevice, InputInfo)> {
    let mut config = LegacyPciConfig;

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
    if device_region.is_none() {
        return Err(KernelError::NotSupported);
    }

    let mut transport = ModernVirtioPci::from_capabilities(
        common_region,
        notify_region,
        isr_region,
        device_region,
        caps.notify().notify_off_multiplier().unwrap_or(0),
    )?;

    transport.reset()?;
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER)?;
    let offered = transport.negotiate_features(INPUT_DRIVER_FEATURES, true)?;
    let mut virtio = VirtioInput::new();
    virtio.acknowledge()?;
    // Repeat events need a repeat timer, which this phase does not have; the
    // driver therefore negotiates only the transport feature.
    virtio.negotiate_features(offered, 0)?;
    virtio.confirm_features(transport.read_status()?)?;

    let max_size = transport.queue_max_size(virtio_input::QUEUE_EVENT)?;
    let size = choose_queue_size(max_size).ok_or(KernelError::NotSupported)?;
    let layout = RingLayout::for_size(size).ok_or(KernelError::NoMemory)?;
    let frames = layout.frames().ok_or(KernelError::NoMemory)?;

    // The DMA window is retained for the kernel lifetime, like the virtio-gpu
    // rings: `DmaBuffer` has no release path yet.
    let dma = crate::init::with_frames(|allocator| DmaBuffer::alloc(allocator, frames))
        .ok_or(KernelError::NoMemory)?;
    let base = dma.phys().get();
    let split_queue = VirtioQueue::new(
        virtio_input::QUEUE_EVENT,
        size,
        PhysAddr::new(layout.descriptor_phys(base)?),
        PhysAddr::new(layout.available_phys(base)?),
        PhysAddr::new(layout.used_phys(base)?),
    )
    .map_err(|_| KernelError::Corrupted)?;
    let split = transport.setup_queue(&split_queue)?;

    let info = read_info(&mut transport)?;
    transport.set_status(virtio.driver_ok()?)?;

    let notifier = ModernNotifier::new(transport, split);
    let mut ring = ModernInputQueue::new(notifier, dma, layout)?;
    ring.publish_all()?;
    Ok((InputDevice { virtio, ring }, info))
}

/// Probe every modern virtio-input function on bus 0.
///
/// A single broken function does not hide the others; the first probe error
/// is returned only when no device could be initialized.
pub(super) fn probe_all() -> KernelResult<Vec<(InputDevice, InputInfo)>> {
    let config = LegacyPciConfig;
    let addresses = find_modern_inputs(&config)?;
    let mut devices = Vec::new();
    let mut first_error = None;
    for address in addresses {
        match probe_at(address) {
            Ok(device) => devices.push(device),
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if devices.is_empty() {
        Err(match first_error {
            Some(error) => error,
            None => KernelError::NotFound,
        })
    } else {
        Ok(devices)
    }
}
