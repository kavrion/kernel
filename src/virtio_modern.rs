//! Shared modern (virtio 1.0+) PCI transport discovery and mapping helpers.

use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::pci::{Bar, LegacyPciConfig, PciAddress, PciConfig};
use kernel_drivers::virtio_pci_modern::{
    ModernVirtioPci, VirtioPciCapability, VirtioPciCaps, common,
};

use crate::mmio_mapper::ActivePageTablesMapper;

fn validate_memory_bar(bar: Bar) -> KernelResult<()> {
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
    Ok(())
}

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

fn enable_device(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<()> {
    let command = config.read16(address, 0x04)?;
    config.write16(address, 0x04, command | (1 << 1) | (1 << 2))?;
    Ok(())
}

/// Discover and map one modern virtio PCI function.
pub(crate) fn open(address: PciAddress) -> KernelResult<ModernVirtioPci<MmioRegion>> {
    let mut config = LegacyPciConfig;
    let caps = VirtioPciCaps::discover(&mut config, address)?;
    validate_caps(&caps)?;
    enable_device(&mut config, address)?;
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
    ModernVirtioPci::from_capabilities(
        common_region,
        notify_region,
        isr_region,
        device_region,
        caps.notify().notify_off_multiplier().unwrap_or(0),
    )
}

/// Largest power-of-two queue size <= `max` and <= `cap`, at least 8.
pub(crate) fn pick_queue_size(max: u16, cap: u16) -> Option<u16> {
    let limit = max.min(cap);
    if limit < 8 {
        return None;
    }
    let mut size = 1u16;
    while size <= limit / 2 {
        size *= 2;
    }
    if size >= 8 { Some(size) } else { None }
}

/// Build a [`kernel_drivers::virtio::VirtioQueue`] over one DMA ring layout.
pub(crate) fn build_queue(
    index: u16,
    size: u16,
    base: u64,
    descriptors: usize,
    available: usize,
    used: usize,
) -> KernelResult<kernel_drivers::virtio::VirtioQueue> {
    kernel_drivers::virtio::VirtioQueue::new(
        index,
        size,
        PhysAddr::new(base + descriptors as u64),
        PhysAddr::new(base + available as u64),
        PhysAddr::new(base + used as u64),
    )
    .map_err(|_| KernelError::Corrupted)
}
