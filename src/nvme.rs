//! NVMe block device integration.
//!
//! The probe scans PCI bus 0 for the NVMe class code (`01:08:02`), maps BAR0
//! through [`ActivePageTablesMapper`] and hands four contiguous DMA regions to
//! [`NvmeController`]: admin SQ/CQ, I/O SQ/CQ and the data/PRP window. The
//! controller identifies namespace 1, creates the I/O queues and publishes
//! `/dev/nvme0n1` through the devfs block registry.
//!
//! Transfers are synchronous: one command in flight, polling completions with
//! the controller budget. The block adapter splits 512-byte requests into
//! chunks of at most [`MAX_IO_BYTES`]. There is no MSI-X, no IOMMU, no SGL and
//! no partition scan; the whole namespace is one block device. A missing or
//! failed device never blocks the boot path.
//!
//! The DMA windows are never freed: `kernel-core` has no frame free path yet.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::nvme::{DATA_PAGES, MAX_IO_BYTES, NvmeController, NvmeInfo};
use kernel_drivers::pci::{Bar, LegacyPciConfig, MAX_DEVICE, PciAddress, PciConfig, read_bars};
use kernel_fs::block::{BlockDevice, SECTOR_SIZE as BLOCK_SECTOR_SIZE};
use kernel_fs::devfs;

use crate::mmio_mapper::ActivePageTablesMapper;

/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: respond to memory-space accesses.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: become a bus master (needed for DMA).
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// `0xffff` is the "no device" vendor ID.
const PCI_NO_VENDOR: u16 = 0xffff;
/// The driver only scans bus 0 (q35 root bus).
const PCI_BUS: u8 = 0;
/// PCI class base: mass storage.
const PCI_CLASS_STORAGE: u8 = 0x01;
/// PCI subclass: NVM express.
const PCI_CLASS_NVM: u8 = 0x08;
/// PCI programming interface: NVMe.
const PCI_CLASS_NVME_INTERFACE: u8 = 0x02;
/// Largest physical address representable by four-level paging.
const MAX_PHYS_EXCLUSIVE: u64 = 1 << 52;
/// Number of frames for the admin SQ/CQ pair.
const ADMIN_FRAMES: usize = 2;
/// Number of frames for the I/O SQ/CQ pair.
const IO_FRAMES: usize = 2;
/// Number of frames for the payload window plus the PRP-list page.
const DATA_FRAMES: usize = DATA_PAGES + 1;

static NVME: SpinLock<Option<NvmeState>> = SpinLock::new(None);

/// A bound controller plus the geometry needed by the block adapter.
struct NvmeState {
    controller: NvmeController<MmioRegion, DmaBuffer>,
    info: NvmeInfo,
    bus: u8,
    device: u8,
}

/// Kernel block device backed by `/dev/nvme0n1`.
pub struct NvmeBlockDevice;

impl BlockDevice for NvmeBlockDevice {
    fn block_size(&self) -> u32 {
        BLOCK_SECTOR_SIZE as u32
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        let offset = validate_request(first, buf.len())?;
        let mut slot = NVME.lock();
        let state = slot.as_mut().ok_or(KernelError::NotFound)?;
        check_capacity(state.info.capacity_sectors(), offset, buf.len())?;
        let mut position = offset;
        for chunk in buf.chunks_mut(MAX_IO_BYTES) {
            state
                .controller
                .read(position, chunk)
                .map_err(KernelError::from)?;
            position += chunk.len() as u64;
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn write_blocks(&self, first: u64, buf: &[u8]) -> KernelResult<()> {
        let offset = validate_request(first, buf.len())?;
        let mut slot = NVME.lock();
        let state = slot.as_mut().ok_or(KernelError::NotFound)?;
        check_capacity(state.info.capacity_sectors(), offset, buf.len())?;
        let mut position = offset;
        for chunk in buf.chunks(MAX_IO_BYTES) {
            state
                .controller
                .write(position, chunk)
                .map_err(KernelError::from)?;
            position += chunk.len() as u64;
        }
        Ok(())
    }

    fn flush(&self) -> KernelResult<()> {
        let mut slot = NVME.lock();
        let state = slot.as_mut().ok_or(KernelError::NotFound)?;
        state.controller.flush().map_err(KernelError::from)
    }
}

/// Validate the 512-byte alignment and translate blocks to a byte offset.
fn validate_request(first: u64, len: usize) -> KernelResult<u64> {
    if len == 0 || !len.is_multiple_of(BLOCK_SECTOR_SIZE as usize) {
        return Err(KernelError::InvalidArgument);
    }
    let offset = first
        .checked_mul(BLOCK_SECTOR_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    offset
        .checked_add(len as u64)
        .ok_or(KernelError::InvalidArgument)?;
    Ok(offset)
}

/// Reject ranges past the namespace capacity before touching the device.
fn check_capacity(capacity_sectors: u64, offset: u64, len: usize) -> KernelResult<()> {
    let capacity = capacity_sectors
        .checked_mul(BLOCK_SECTOR_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let end = offset
        .checked_add(len as u64)
        .ok_or(KernelError::InvalidArgument)?;
    if end > capacity {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Locate the NVMe function on bus 0 by class code.
fn find_nvme(config: &LegacyPciConfig) -> KernelResult<PciAddress> {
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
            if config.vendor_id(address)? == PCI_NO_VENDOR {
                continue;
            }
            let class = config.class(address)?;
            if class.base == PCI_CLASS_STORAGE
                && class.subclass == PCI_CLASS_NVM
                && class.interface == PCI_CLASS_NVME_INTERFACE
            {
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

/// Decode and validate BAR0 before mapping it.
fn bar0(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<(PhysAddr, u64)> {
    let bars = read_bars(config, address)?;
    let Bar::Memory { base, size, .. } = bars[0] else {
        return Err(KernelError::NotSupported);
    };
    let start = base.get();
    if size < 0x1000
        || start == 0
        || !start.is_multiple_of(0x1000)
        || start
            .checked_add(size)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
    {
        return Err(KernelError::Corrupted);
    }
    Ok((base, size))
}

fn log(text: &str) {
    crate::console::EARLY_CONSOLE.write_str(text);
}

fn log_u64(value: u64) {
    crate::console::write_u64(value);
}

fn log_hex(value: u64) {
    crate::console::write_hex(value);
}

/// Probe and initialize the NVMe controller once.
///
/// Returns `(bus, device, capacity_sectors)`. Repeated calls return the
/// already initialized controller without rescanning PCI. `NotFound` means no
/// NVMe function is present; every other error means a device was found but
/// its BAR, queues or namespace could not be used.
pub fn init() -> KernelResult<(u16, u16, u64)> {
    let mut slot = NVME.lock();
    if let Some(state) = slot.as_ref() {
        return Ok((
            u16::from(state.bus),
            u16::from(state.device),
            state.info.capacity_sectors(),
        ));
    }

    let mut config = LegacyPciConfig;
    let address = find_nvme(&config)?;
    let (bar, bar_size) = bar0(&mut config, address)?;
    enable_pci(&mut config, address)?;

    let mut mapper = ActivePageTablesMapper::new()?;
    let region = MmioRegion::map(&mut mapper, bar, bar_size)?;

    let admin = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, ADMIN_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let io = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, IO_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let data = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DATA_FRAMES))
        .ok_or(KernelError::NoMemory)?;

    let controller = NvmeController::start(region, admin, io, data).map_err(KernelError::from)?;
    let info = *controller.info();

    log("kernel: nvme bus=");
    log_u64(u64::from(address.bus()));
    log(" device=");
    log_u64(u64::from(address.device()));
    log(" function=");
    log_u64(u64::from(address.function()));
    log(" bar=");
    log_hex(bar.get());
    if let Some(serial) = info.serial_str() {
        log(" serial=");
        log(serial);
    }
    if let Some(model) = info.model_str() {
        log(" model=");
        log(model);
    }
    log("\n");

    log("kernel: nvme namespace nsid=");
    log_u64(u64::from(info.nsid));
    log(" blocks=");
    log_u64(info.blocks);
    log(" block_size=");
    log_u64(u64::from(info.block_size));
    log(" sectors=");
    log_u64(info.capacity_sectors());
    log("\n");

    *slot = Some(NvmeState {
        controller,
        info,
        bus: address.bus(),
        device: address.device(),
    });
    log("kernel: nvme ready\n");
    Ok((
        u16::from(address.bus()),
        u16::from(address.device()),
        info.capacity_sectors(),
    ))
}

/// Register `/dev/nvme0n1` in devfs.
///
/// The whole namespace is one block device; partitions are not scanned in
/// this phase. Returns the registered names for the boot log.
pub fn register_block_devices(capacity_sectors: u64) -> KernelResult<Vec<String>> {
    if capacity_sectors == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let size = capacity_sectors
        .checked_mul(BLOCK_SECTOR_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    devfs::register_block_device("nvme0n1", Arc::new(NvmeBlockDevice), size, false)?;
    Ok(alloc::vec![String::from("nvme0n1")])
}

/// Capacity of the initialized namespace in 512-byte sectors.
pub fn capacity_sectors() -> KernelResult<u64> {
    let slot = NVME.lock();
    match slot.as_ref() {
        Some(state) => Ok(state.info.capacity_sectors()),
        None => Err(KernelError::NotFound),
    }
}

#[cfg(test)]
mod tests;
