//! AHCI/SATA block adapter for the kernel block and devfs layers.
//!
//! Probes the first SATA AHCI controller (`01:06:01`) through the shared PCI
//! configuration transport, maps its ABAR (`BAR5`) window, allocates one
//! contiguous DMA window and polls [`AhciController`] commands synchronously.
//! The whole disk is published as `/dev/sda` and its MBR/GPT partitions as
//! `/dev/sdaN`, writable and flushed through `FLUSH CACHE EXT`. A missing
//! controller returns `NotFound` without blocking boot.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::ahci::{AHCI_DMA_FRAMES, AhciController};
use kernel_drivers::pci::{Bar, PciConfig, PciEnumerator, PciScanConfig};
use kernel_fs::block::{BlockDevice, PartitionDevice, SECTOR_SIZE};
use kernel_fs::devfs;
use kernel_fs::partition::read_partitions_with_capacity;

use crate::mmio_mapper::ActivePageTablesMapper;

/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: decode memory space.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: bus master for DMA.
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// PCI class: mass storage controller.
const PCI_CLASS_STORAGE: u8 = 0x01;
/// PCI subclass: serial ATA.
const PCI_CLASS_SATA: u8 = 0x06;
/// PCI programming interface: AHCI 1.0.
const PCI_CLASS_AHCI: u8 = 0x01;
/// Minimum ABAR window covering HBA registers and 32 ports.
const MIN_ABAR_BYTES: u64 = 0x180;
/// Largest physical address representable by four-level paging.
const MAX_PHYS_EXCLUSIVE: u64 = 1 << 52;

struct AhciState {
    controller: AhciController<MmioRegion, DmaBuffer>,
}

static AHCI: SpinLock<Option<AhciState>> = SpinLock::new(None);
static AHCI_CD: SpinLock<Option<AhciCdState>> = SpinLock::new(None);

struct AhciCdState {
    controller: AhciController<MmioRegion, DmaBuffer>,
}

/// Block device backed by the first AHCI SATA port.
pub struct AhciBlockDevice {
    capacity: u64,
}

impl BlockDevice for AhciBlockDevice {
    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE as usize) {
            return Err(KernelError::InvalidArgument);
        }
        let offset = first
            .checked_mul(SECTOR_SIZE)
            .ok_or(KernelError::InvalidArgument)?;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(KernelError::InvalidArgument)?;
        if end > self.capacity.saturating_mul(SECTOR_SIZE) {
            return Err(KernelError::InvalidArgument);
        }
        let mut guard = AHCI.lock();
        let state = guard.as_mut().ok_or(KernelError::NotFound)?;
        state
            .controller
            .read(offset, buf)
            .map_err(KernelError::from)
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn write_blocks(&self, first: u64, buf: &[u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE as usize) {
            return Err(KernelError::InvalidArgument);
        }
        let offset = first
            .checked_mul(SECTOR_SIZE)
            .ok_or(KernelError::InvalidArgument)?;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(KernelError::InvalidArgument)?;
        if end > self.capacity.saturating_mul(SECTOR_SIZE) {
            return Err(KernelError::InvalidArgument);
        }
        let mut guard = AHCI.lock();
        let state = guard.as_mut().ok_or(KernelError::NotFound)?;
        state
            .controller
            .write(offset, buf)
            .map_err(KernelError::from)
    }

    fn flush(&self) -> KernelResult<()> {
        let mut guard = AHCI.lock();
        let state = guard.as_mut().ok_or(KernelError::NotFound)?;
        state.controller.flush().map_err(KernelError::from)
    }
}

/// Locate the first AHCI controller function and enable its ABAR window.
fn probe_abar() -> KernelResult<(PhysAddr, u64)> {
    let bar = crate::acpi::with_pci_config(|config| -> KernelResult<Bar> {
        let inventory = PciEnumerator::new(PciScanConfig::full()).scan(config)?;
        let device = inventory
            .find_class(PCI_CLASS_STORAGE, PCI_CLASS_SATA, PCI_CLASS_AHCI)
            .ok_or(KernelError::NotFound)?;
        let address = device.address;
        let bar = device.bars[5];
        let command = config.read16(address, PCI_COMMAND)?;
        config.write16(
            address,
            PCI_COMMAND,
            command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER,
        )?;
        Ok(bar)
    })?;
    let Bar::Memory { base, size, .. } = bar else {
        return Err(KernelError::NotSupported);
    };
    let start = base.get();
    if size < MIN_ABAR_BYTES
        || start == 0
        || !start.is_multiple_of(4096)
        || start
            .checked_add(size)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
    {
        return Err(KernelError::Corrupted);
    }
    Ok((PhysAddr::new(start), size))
}

/// Probe and initialize the first AHCI controller.
///
/// Returns the device capacity in 512-byte sectors. The controller is bound
/// permanently; a second call returns `AlreadyExists`.
pub fn init() -> KernelResult<u64> {
    if AHCI.lock().is_some() {
        return Err(KernelError::AlreadyExists);
    }
    let (base, size) = probe_abar()?;
    let mut mapper = ActivePageTablesMapper::new()?;
    let region = MmioRegion::map(&mut mapper, base, size)?;
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, AHCI_DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let mut controller = AhciController::start(region, dma).map_err(KernelError::from)?;
    let _ = controller.mask_interrupts();
    let capacity = controller.info().capacity_sectors();
    if capacity == 0 {
        return Err(KernelError::NotSupported);
    }
    *AHCI.lock() = Some(AhciState { controller });
    Ok(capacity)
}

/// Probe and initialize the first ATAPI (CD-ROM/DVD) device on the HBA.
///
/// Returns `(blocks, block_size)` in the media's native logical block size
/// (2048 bytes for data CDs). A host without an optical drive returns
/// `NotFound` and boot continues.
pub fn init_cd() -> KernelResult<(u64, u32)> {
    if AHCI_CD.lock().is_some() {
        return Err(KernelError::AlreadyExists);
    }
    let (base, size) = probe_abar()?;
    let mut mapper = ActivePageTablesMapper::new()?;
    let region = MmioRegion::map(&mut mapper, base, size)?;
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, AHCI_DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let mut controller = AhciController::start_atapi(region, dma).map_err(KernelError::from)?;
    let _ = controller.mask_interrupts();
    let blocks = controller.info().sectors;
    let block_size = controller.info().sector_size;
    if blocks == 0 || block_size == 0 {
        return Err(KernelError::NotSupported);
    }
    *AHCI_CD.lock() = Some(AhciCdState { controller });
    Ok((blocks, block_size))
}

/// Block device backed by the ATAPI CD-ROM/DVD media.
pub struct AhciCdBlockDevice {
    block_size: u32,
    blocks: u64,
}

impl BlockDevice for AhciCdBlockDevice {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(self.block_size as usize) {
            return Err(KernelError::InvalidArgument);
        }
        let count = (buf.len() / self.block_size as usize) as u64;
        let end = first
            .checked_add(count)
            .ok_or(KernelError::InvalidArgument)?;
        if end > self.blocks {
            return Err(KernelError::InvalidArgument);
        }
        let offset = first
            .checked_mul(u64::from(self.block_size))
            .ok_or(KernelError::InvalidArgument)?;
        let mut guard = AHCI_CD.lock();
        let state = guard.as_mut().ok_or(KernelError::NotFound)?;
        state
            .controller
            .read(offset, buf)
            .map_err(KernelError::from)
    }

    fn is_writable(&self) -> bool {
        false
    }
}

/// Register `/dev/sr0` for the ATAPI optical drive.
pub fn register_cd_device(blocks: u64, block_size: u32) -> KernelResult<Vec<String>> {
    if blocks == 0 || block_size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let size_bytes = blocks
        .checked_mul(u64::from(block_size))
        .ok_or(KernelError::InvalidArgument)?;
    let device: Arc<dyn BlockDevice> = Arc::new(AhciCdBlockDevice { block_size, blocks });
    devfs::register_block_device("sr0", device, size_bytes, true)?;
    Ok(vec![String::from("sr0")])
}

/// Register `/dev/sda` and its primary partitions in devtmpfs.
pub fn register_block_devices(capacity: u64) -> KernelResult<Vec<String>> {
    if capacity == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let whole_size = capacity
        .checked_mul(SECTOR_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let whole: Arc<dyn BlockDevice> = Arc::new(AhciBlockDevice { capacity });
    devfs::register_block_device("sda", Arc::clone(&whole), whole_size, true)?;

    let mut names = Vec::new();
    names.push(String::from("sda"));
    let partitions = match read_partitions_with_capacity(whole.as_ref(), Some(capacity)) {
        Ok(partitions) => partitions,
        Err(_) => return Ok(names),
    };
    for partition in partitions {
        let Ok(device) =
            PartitionDevice::new(Arc::clone(&whole), partition.start_lba, partition.sectors)
        else {
            continue;
        };
        let Some(size) = partition.sectors.checked_mul(SECTOR_SIZE) else {
            continue;
        };
        let name = format!("sda{}", partition.index);
        let block_device: Arc<dyn BlockDevice> = Arc::new(device);
        if devfs::register_block_device(&name, block_device, size, true).is_ok() {
            names.push(name);
        }
    }
    Ok(names)
}
