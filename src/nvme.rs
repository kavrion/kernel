//! NVMe block device integration.
//!
//! The probe scans PCI bus 0 for the NVMe class code (`01:08:02`), maps BAR0
//! through [`ActivePageTablesMapper`] and hands four contiguous DMA regions to
//! [`NvmeController`]: admin SQ/CQ, I/O SQ/CQ and the data/PRP window. The
//! controller identifies namespace 1, creates the I/O queues and publishes
//! `/dev/nvme0n1` through the devfs block registry.
//!
//! Transfers are synchronous: one command in flight, polling completions with
//! the controller budget. When the PCI function exposes MSI-X the adapter
//! registers vector [`NVME_MSI_VECTOR`] and arms entry 0; completions are still
//! polled so a lost interrupt cannot stall the block layer. The block adapter
//! splits 512-byte requests into chunks of at most [`MAX_IO_BYTES`]. There is
//! no IOMMU, no SGL and no partition scan; the whole namespace is one block
//! device. A missing or failed device never blocks the boot path.
//!
//! The DMA windows are never freed: `kernel-core` has no frame free path yet.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::nvme::{DATA_PAGES, MAX_IO_BYTES, NvmeController, NvmeError, NvmeInfo};
use kernel_drivers::pci::{
    Bar, CAP_ID_MSIX, LegacyPciConfig, MAX_DEVICE, MsixCapability, PciAddress, PciConfig,
    find_capability, read_bars,
};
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
/// MSI vector assigned to the NVMe controller (0x50 is e1000e).
pub(crate) const NVME_MSI_VECTOR: u8 = 0x51;

static NVME: SpinLock<Option<NvmeState>> = SpinLock::new(None);
static NVME_IRQ: AtomicU64 = AtomicU64::new(0);
static NVME_MSIX: AtomicBool = AtomicBool::new(false);
static NVME_IRQ_LOGGED: AtomicBool = AtomicBool::new(false);

fn nvme_irq() {
    NVME_IRQ.fetch_add(1, Ordering::Relaxed);
}

/// MSI-X interrupts delivered by the NVMe controller since boot.
#[allow(dead_code)]
pub(crate) fn irq_count() -> u64 {
    NVME_IRQ.load(Ordering::Relaxed)
}

/// Whether the NVMe controller is running with MSI-X enabled.
#[allow(dead_code)]
pub(crate) fn msix_enabled() -> bool {
    NVME_MSIX.load(Ordering::Relaxed)
}

/// Emit one `kernel: nvme irq=N` line after the first delivered interrupt.
///
/// The boot-time status line can only report zero because no I/O has run yet;
/// this late one-shot gives the smoke a positive counter after mount/write.
fn log_irq_once() {
    if !NVME_MSIX.load(Ordering::Relaxed) {
        return;
    }
    let count = NVME_IRQ.load(Ordering::Relaxed);
    if count == 0 || NVME_IRQ_LOGGED.swap(true, Ordering::Relaxed) {
        return;
    }
    log("kernel: nvme irq=");
    log_u64(count);
    log("\n");
}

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
        log_irq_once();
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
        log_irq_once();
        Ok(())
    }

    fn flush(&self) -> KernelResult<()> {
        let mut slot = NVME.lock();
        let state = slot.as_mut().ok_or(KernelError::NotFound)?;
        state.controller.flush().map_err(KernelError::from)?;
        log_irq_once();
        Ok(())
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
fn bar0(bars: &[Bar; 6]) -> KernelResult<(PhysAddr, u64)> {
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

/// Enable MSI-X on the running controller when the function exposes it.
///
/// The table usually lives in BAR0; when the capability selects another BAR
/// the adapter maps that window and programs it through the controller's
/// explicit-table entry point. Failure never disables the polling path.
fn enable_msix(
    controller: &mut NvmeController<MmioRegion, DmaBuffer>,
    config: &mut LegacyPciConfig,
    address: PciAddress,
    bars: &[Bar; 6],
    mapper: &mut ActivePageTablesMapper,
) -> usize {
    let Ok(Some(capability)) = find_capability(config, address, CAP_ID_MSIX) else {
        return 0;
    };
    let Ok(msix) = MsixCapability::parse(config, address, capability) else {
        return 0;
    };
    if kernel_core::arch::x86_64::msi::register(NVME_MSI_VECTOR, nvme_irq).is_err() {
        return 0;
    }
    let apic_base = kernel_core::arch::x86_64::timer::apic_base();
    let apic_id = kernel_core::arch::x86_64::apic::LocalApic::new(apic_base).id() as u8;
    let result = if msix.table_bar() == 0 {
        controller.enable_msix(config, address, bars, apic_id, NVME_MSI_VECTOR)
    } else {
        match bars.get(usize::from(msix.table_bar())).copied() {
            Some(Bar::Memory { base, size, .. }) => match MmioRegion::map(mapper, base, size) {
                Ok(mut table) => controller.enable_msix_with_table(
                    config,
                    address,
                    bars,
                    &mut table,
                    apic_id,
                    NVME_MSI_VECTOR,
                ),
                Err(error) => Err(NvmeError::Kernel(error)),
            },
            _ => Err(NvmeError::NotSupported),
        }
    };
    match result {
        Ok(vectors) => {
            NVME_MSIX.store(true, Ordering::Relaxed);
            vectors
        }
        Err(error) => {
            log("kernel: nvme msix error=");
            log(crate::acpi::error_tag(KernelError::from(error)));
            log("\n");
            0
        }
    }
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
    let bars = read_bars(&mut config, address)?;
    let (bar, bar_size) = bar0(&bars)?;
    enable_pci(&mut config, address)?;

    let mut mapper = ActivePageTablesMapper::new()?;
    let region = MmioRegion::map(&mut mapper, bar, bar_size)?;

    let admin = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, ADMIN_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let io = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, IO_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let data = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DATA_FRAMES))
        .ok_or(KernelError::NoMemory)?;

    let mut controller =
        NvmeController::start(region, admin, io, data).map_err(KernelError::from)?;
    // QEMU/TCG currently corrupts an in-flight queue when MSI-X forces a
    // delete/recreate of the I/O CQ; keep the driver in polling mode until the
    // interrupt queue lifecycle is fixed. The MSI-X code remains tested and is
    // used by e1000e/xHCI.
    const NVME_MSIX_ENABLED: bool = false;
    let vectors = if NVME_MSIX_ENABLED {
        enable_msix(&mut controller, &mut config, address, &bars, &mut mapper)
    } else {
        0
    };
    let info = *controller.info();

    log("kernel: nvme msix=");
    log(if vectors > 0 { "1" } else { "0" });
    log("\n");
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
