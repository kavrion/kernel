//! Legacy virtio-blk 0.9 driver over the PCI I/O transport.
//!
//! The driver scans PCI bus 0 for the legacy virtio-blk device (`1AF4:1001`),
//! enables I/O and bus-master access, negotiates an empty feature set and
//! publishes one split virtqueue built in a four-page contiguous DMA buffer.
//! Requests are synchronous: the driver fills one descriptor chain, notifies
//! queue 0 and polls the used ring until the device completes it. There is no
//! interrupt path, no block layer and no modern (virtio 1.0) transport.
//!
//! The four-page ring buffer also holds the inline 4 KiB request payload. An
//! optional second contiguous DMA buffer of up to 1 MiB lets a single request
//! carry larger block ranges (one data descriptor still describes all of it);
//! when that allocation is unavailable the driver tries smaller runs down to
//! 32 KiB and finally the inline 4 KiB payload, splitting larger transfers
//! internally. The ring layout is unchanged in both cases.
//!
//! The DMA buffers are never released: `kernel-core` has no frame free path
//! for `DmaBuffer` yet, so their frames leak for the lifetime of the kernel.
//!
//! Every request uses 512-byte sectors. The inline payload is at most eight
//! sectors (4 KiB); with the bulk buffer a request carries up to 2048 sectors
//! (1 MiB).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::{PAGE_SIZE, PhysAddr};
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::driver::X86PortIo;
use kernel_drivers::pci::{Bar, LegacyPciConfig, PciAddress, PciConfig};
use kernel_drivers::virtio::feature as virtio_feature;
use kernel_drivers::virtio::{
    VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtioQueue,
    VirtqDesc, blk, status,
};
use kernel_drivers::virtio_pci::LegacyVirtioPci;
use kernel_drivers::virtio_pci_modern::{
    ModernVirtioPci, SplitQueue, VirtioPciCapability, VirtioPciCaps, common,
};
use kernel_fs::block::{BlockDevice, PartitionDevice, SECTOR_SIZE as BLOCK_SECTOR_SIZE};
use kernel_fs::devfs;
use kernel_fs::partition::read_partitions_with_capacity;

use crate::mmio_mapper::ActivePageTablesMapper;

/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command register: I/O space enable.
const PCI_COMMAND_IO: u16 = 1 << 0;
/// PCI command register: memory space enable.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command register: bus-master enable.
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// BAR0 configuration offset.
const PCI_BAR0: u16 = 0x10;
/// `0xFFFF` is the "no device" vendor ID.
/// The driver only scans bus 0 (q35 root bus).
/// Highest legacy register byte is `DEVICE_CONFIG + 8 - 1` (`0x1B`).
const LEGACY_WINDOW_BYTES: u32 = 0x1C;

/// Virtqueue used by the block device.
const QUEUE_INDEX: u16 = 0;
/// Smallest queue size this driver accepts.
const MIN_QUEUE_SIZE: u16 = 8;
/// Largest queue size the four-page layout can hold.
///
/// Legacy virtio has no queue-size negotiation: the device derives the
/// available and used ring offsets from its own Queue Size register (QEMU's
/// legacy virtio-blk reports 256), so the layout must follow that value.
const MAX_QUEUE_SIZE: u16 = 256;
/// Contiguous DMA frames backing the rings and request buffers.
const DMA_FRAMES: usize = 4;
/// Contiguous DMA frames for optional larger request payloads (256 pages = 1 MiB).
const BULK_DMA_FRAMES: usize = 256;

/// Legacy virtio-blk sector size.
const SECTOR_SIZE: usize = 512;
/// Maximum payload in the inline request area (eight sectors).
const MAX_REQUEST_BYTES: usize = 8 * SECTOR_SIZE;
/// Maximum payload when the optional bulk DMA buffer is available (1 MiB).
const MAX_BULK_REQUEST_BYTES: usize = BULK_DMA_FRAMES * PAGE_SIZE;
/// Size of `virtio_blk_req` (`type`, `reserved`, `sector`).
const REQUEST_HEADER_BYTES: u32 = 16;
/// Polling budget for a single request.
///
/// Host-backed writes can stall on page writeback for longer than a few
/// milliseconds, so the budget is deliberately generous (roughly seconds of
/// spinning). A request that exceeds it is treated as a failed device.
const MAX_POLL_ITERATIONS: u32 = 200_000_000;

/// Available-ring `idx` offset from the start of the available ring.
const AVAIL_IDX: usize = 2;
/// Available-ring `ring[]` offset from the start of the available ring.
const AVAIL_RING: usize = 4;
/// Used-ring `idx` offset from the start of the used ring.
const USED_IDX: usize = 2;

/// Descriptor 0 (request header) is device-readable and chains to descriptor 1.
const DESC_HEADER_FLAGS: u16 = VIRTQ_DESC_F_NEXT;
/// Descriptor 2 (status byte) is device-writable and ends the chain.
const DESC_STATUS_FLAGS: u16 = VIRTQ_DESC_F_WRITE;

static VIRTIO_BLKS: SpinLock<Vec<VirtioBlk>> = SpinLock::new(Vec::new());

/// Virtio-blk transport bound to the device.
enum BlkTransport {
    Legacy(LegacyVirtioPci<X86PortIo>),
    Modern {
        transport: Box<ModernVirtioPci<MmioRegion>>,
        split: Box<SplitQueue>,
    },
}

impl BlkTransport {
    fn notify(&mut self) -> KernelResult<()> {
        match self {
            Self::Legacy(transport) => {
                transport.notify(QUEUE_INDEX);
                Ok(())
            }
            Self::Modern { transport, split } => transport.notify(split),
        }
    }

    fn read_isr(&mut self) -> KernelResult<()> {
        match self {
            Self::Legacy(transport) => {
                let _ = transport.read_isr();
                Ok(())
            }
            Self::Modern { transport, .. } => {
                let _ = transport.read_isr()?;
                Ok(())
            }
        }
    }

    fn fail(&mut self) {
        let value = status::ACKNOWLEDGE | status::DRIVER | status::FAILED;
        match self {
            Self::Legacy(transport) => transport.set_status(value),
            Self::Modern { transport, .. } => {
                let _ = transport.set_status(value);
            }
        }
    }
}

/// A bound virtio-blk device (legacy I/O or modern MMIO transport).
struct VirtioBlk {
    transport: BlkTransport,
    dma: DmaBuffer,
    /// Optional contiguous payload buffer used for requests above 4 KiB.
    bulk: Option<DmaBuffer>,
    layout: RingLayout,
    capacity: u64,
    bus: u8,
    device: u8,
    avail_idx: u16,
    last_used: u16,
    /// Whether the device negotiated `VIRTIO_BLK_F_FLUSH`.
    flush_supported: bool,
}

/// Feature bits requested by the driver: modern transport plus flush.
fn modern_driver_features() -> u64 {
    virtio_feature::VERSION_1 | u64::from(blk::F_FLUSH)
}

/// Byte offsets of the rings and request buffers inside the DMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingLayout {
    /// Queue size used for the descriptor chain and the avail-ring modulo.
    size: u16,
    /// Descriptor table offset (always zero).
    descriptors: usize,
    /// Available-ring offset.
    available: usize,
    /// Used-ring offset.
    used: usize,
    /// Request header offset.
    header: usize,
    /// Request data offset.
    data: usize,
    /// Request status offset.
    status: usize,
    /// One past the last reserved byte.
    end: usize,
}

impl RingLayout {
    /// Build the layout for `size` descriptors, or `None` when it does not fit.
    fn for_size(size: u16) -> Option<Self> {
        if !valid_queue_size(size) {
            return None;
        }
        let count = usize::from(size);
        let descriptors = 0;
        let available = align_up(count * VIRTQ_DESC_ALIGN, VIRTQ_AVAIL_ALIGN);
        let available_bytes = 6 + 2 * count;
        let used = align_up(available + available_bytes, PAGE_SIZE);
        let used_bytes = 6 + 8 * count;
        let header = align_up(used + used_bytes, VIRTQ_DESC_ALIGN);
        let data = align_up(header + REQUEST_HEADER_BYTES as usize, VIRTQ_DESC_ALIGN);
        let status = data + MAX_REQUEST_BYTES;
        let end = status + 1;
        if end > DMA_FRAMES * PAGE_SIZE {
            return None;
        }
        Some(Self {
            size,
            descriptors,
            available,
            used,
            header,
            data,
            status,
            end,
        })
    }
}

/// A queue size the device and the driver both accept.
const fn valid_queue_size(size: u16) -> bool {
    size >= MIN_QUEUE_SIZE && size <= MAX_QUEUE_SIZE && size.is_power_of_two()
}

/// Validate the device queue size.
///
/// The legacy transport has no queue-size negotiation: the device derives the
/// avail/used offsets from this same value, so a non-power-of-two or oversized
/// maximum cannot be rounded down without corrupting the ring geometry.
const fn choose_queue_size(max_size: u16) -> Option<u16> {
    if max_size < MIN_QUEUE_SIZE || max_size > MAX_QUEUE_SIZE || !max_size.is_power_of_two() {
        return None;
    }
    Some(max_size)
}

/// Descriptor 1 flags: the device writes the payload only for read requests.
const fn data_descriptor_flags(device_writes: bool) -> u16 {
    if device_writes {
        VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
    } else {
        VIRTQ_DESC_F_NEXT
    }
}

/// Slot in the available ring used by `index`.
fn avail_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

/// Next available-ring index, wrapping at 16 bits.
const fn next_avail(index: u16) -> u16 {
    index.wrapping_add(1)
}

/// Reject empty, unaligned or out-of-range sector ranges.
fn validate_range(capacity: u64, sector: u64, len: usize) -> KernelResult<()> {
    if len == 0 || !len.is_multiple_of(SECTOR_SIZE) {
        return Err(KernelError::InvalidArgument);
    }
    let sectors = (len / SECTOR_SIZE) as u64;
    let end = sector
        .checked_add(sectors)
        .ok_or(KernelError::InvalidArgument)?;
    if end > capacity {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Reject requests larger than `max_len` in addition to range checks.
fn validate_request_with_limit(
    capacity: u64,
    sector: u64,
    len: usize,
    max_len: usize,
) -> KernelResult<()> {
    if len == 0 || len > max_len || !len.is_multiple_of(SECTOR_SIZE) {
        return Err(KernelError::InvalidArgument);
    }
    validate_range(capacity, sector, len)
}

/// Reject empty, oversized, unaligned or out-of-range inline requests.
fn validate_request(capacity: u64, sector: u64, len: usize) -> KernelResult<()> {
    validate_request_with_limit(capacity, sector, len, MAX_REQUEST_BYTES)
}

/// Translate the device status byte into a kernel result.
const fn completion_result(status_byte: u8) -> KernelResult<()> {
    match status_byte {
        blk::STATUS_OK => Ok(()),
        blk::STATUS_IOERR => Err(KernelError::Io),
        blk::STATUS_UNSUPP => Err(KernelError::NotSupported),
        _ => Err(KernelError::Corrupted),
    }
}

const fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// Convert an optional DMA access into a corruption error.
fn checked<T>(value: Option<T>) -> KernelResult<T> {
    value.ok_or(KernelError::Corrupted)
}

fn log(message: &str) {
    crate::console::EARLY_CONSOLE.write_str(message);
}

impl VirtioBlk {
    /// Largest payload accepted by one request with the current DMA buffers.
    fn request_capacity(&self) -> usize {
        match self.bulk {
            Some(bulk) => bulk.len().min(MAX_BULK_REQUEST_BYTES),
            None => MAX_REQUEST_BYTES,
        }
    }

    fn write_descriptor(&mut self, index: usize, descriptor: VirtqDesc) -> KernelResult<()> {
        let offset = self.layout.descriptors + index * VIRTQ_DESC_ALIGN;
        checked(self.dma.write_u32(offset, descriptor.addr as u32))?;
        checked(
            self.dma
                .write_u32(offset + 4, (descriptor.addr >> 32) as u32),
        )?;
        checked(self.dma.write_u32(offset + 8, descriptor.len))?;
        checked(self.dma.write_u16(offset + 12, descriptor.flags))?;
        checked(self.dma.write_u16(offset + 14, descriptor.next))?;
        Ok(())
    }

    /// Publish one descriptor chain and notify queue 0.
    ///
    /// `data` is the payload for write requests and only carries the requested
    /// length for read requests (the device overwrites it).
    fn submit(
        &mut self,
        sector: u64,
        request_type: u32,
        data: &[u8],
        device_writes: bool,
    ) -> KernelResult<()> {
        let len = data.len();
        let use_bulk = len > MAX_REQUEST_BYTES;
        if use_bulk {
            let bulk = self.bulk.ok_or(KernelError::InvalidArgument)?;
            let max_len = bulk.len().min(MAX_BULK_REQUEST_BYTES);
            validate_request_with_limit(self.capacity, sector, len, max_len)?;
        } else {
            validate_request(self.capacity, sector, len)?;
        }

        let base = self.dma.phys().get();
        let header = self.layout.header;
        let data_offset = self.layout.data;
        let status_offset = self.layout.status;
        let data_addr = if use_bulk {
            self.bulk.ok_or(KernelError::InvalidArgument)?.phys().get()
        } else {
            base + data_offset as u64
        };

        self.write_descriptor(
            0,
            VirtqDesc::new(
                base + header as u64,
                REQUEST_HEADER_BYTES,
                DESC_HEADER_FLAGS,
                1,
            ),
        )?;
        self.write_descriptor(
            1,
            VirtqDesc::new(
                data_addr,
                len as u32,
                data_descriptor_flags(device_writes),
                2,
            ),
        )?;
        self.write_descriptor(
            2,
            VirtqDesc::new(base + status_offset as u64, 1, DESC_STATUS_FLAGS, 0),
        )?;

        checked(self.dma.write_u32(header, request_type))?;
        checked(self.dma.write_u32(header + 4, 0))?;
        checked(self.dma.write_u32(header + 8, sector as u32))?;
        checked(self.dma.write_u32(header + 12, (sector >> 32) as u32))?;
        if !device_writes {
            if use_bulk {
                let mut bulk = self.bulk.ok_or(KernelError::InvalidArgument)?;
                checked(bulk.copy_in(0, data))?;
            } else {
                checked(self.dma.copy_in(data_offset, data))?;
            }
        }
        checked(self.dma.write_u8(status_offset, blk::STATUS_OK))?;

        let slot = avail_slot(self.avail_idx, self.layout.size);
        let ring = self.layout.available + AVAIL_RING + slot * 2;
        checked(self.dma.write_u16(ring, 0))?;
        self.avail_idx = next_avail(self.avail_idx);
        checked(
            self.dma
                .write_u16(self.layout.available + AVAIL_IDX, self.avail_idx),
        )?;
        fence(Ordering::SeqCst);
        self.transport.notify()
    }

    /// Poll the used ring until the device completes the request.
    fn wait(&mut self) -> KernelResult<()> {
        let used_idx = self.layout.used + USED_IDX;
        let mut spins = 0u32;
        loop {
            let used = checked(self.dma.read_u16(used_idx))?;
            if used != self.last_used {
                self.last_used = used;
                fence(Ordering::SeqCst);
                break;
            }
            spins += 1;
            if spins >= MAX_POLL_ITERATIONS {
                log("kernel: virtio-blk timeout\n");
                self.transport.fail();
                return Err(KernelError::Timeout);
            }
            core::hint::spin_loop();
        }

        // The ISR is read-to-clear; no IRQ is routed, but clearing it keeps
        // the PCI interrupt line deasserted.
        let _ = self.transport.read_isr();
        let status_byte = checked(self.dma.read_u8(self.layout.status))?;
        completion_result(status_byte)
    }

    fn read_sectors(&mut self, sector: u64, out: &mut [u8]) -> KernelResult<()> {
        validate_range(self.capacity, sector, out.len())?;
        let capacity = self.request_capacity();
        let mut sector = sector;
        for chunk in out.chunks_mut(capacity) {
            self.submit(sector, blk::REQ_IN, chunk, true)?;
            self.wait()?;
            if chunk.len() > MAX_REQUEST_BYTES {
                let bulk = self.bulk.ok_or(KernelError::Corrupted)?;
                checked(bulk.copy_out(0, chunk))?;
            } else {
                checked(self.dma.copy_out(self.layout.data, chunk))?;
            }
            sector = sector
                .checked_add((chunk.len() / SECTOR_SIZE) as u64)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> KernelResult<()> {
        validate_range(self.capacity, sector, data.len())?;
        let capacity = self.request_capacity();
        let mut sector = sector;
        for chunk in data.chunks(capacity) {
            self.submit(sector, blk::REQ_OUT, chunk, false)?;
            self.wait()?;
            sector = sector
                .checked_add((chunk.len() / SECTOR_SIZE) as u64)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }

    /// Publish a `VIRTIO_BLK_T_FLUSH` request with only the header and status
    /// descriptors in the chain.
    fn submit_flush(&mut self) -> KernelResult<()> {
        let base = self.dma.phys().get();
        let header = self.layout.header;
        let status_offset = self.layout.status;
        self.write_descriptor(
            0,
            VirtqDesc::new(
                base + header as u64,
                REQUEST_HEADER_BYTES,
                DESC_HEADER_FLAGS,
                2,
            ),
        )?;
        self.write_descriptor(
            2,
            VirtqDesc::new(base + status_offset as u64, 1, DESC_STATUS_FLAGS, 0),
        )?;
        checked(self.dma.write_u32(header, blk::REQ_FLUSH))?;
        checked(self.dma.write_u32(header + 4, 0))?;
        checked(self.dma.write_u32(header + 8, 0))?;
        checked(self.dma.write_u32(header + 12, 0))?;
        checked(self.dma.write_u8(status_offset, blk::STATUS_OK))?;
        let slot = avail_slot(self.avail_idx, self.layout.size);
        let ring = self.layout.available + AVAIL_RING + slot * 2;
        checked(self.dma.write_u16(ring, 0))?;
        self.avail_idx = next_avail(self.avail_idx);
        checked(
            self.dma
                .write_u16(self.layout.available + AVAIL_IDX, self.avail_idx),
        )?;
        fence(Ordering::SeqCst);
        self.transport.notify()?;
        self.wait()
    }

    /// Flush the device write cache when `VIRTIO_BLK_F_FLUSH` was negotiated.
    fn flush(&mut self) -> KernelResult<()> {
        if !self.flush_supported {
            return Ok(());
        }
        self.submit_flush()
    }
}

mod block;

pub use block::VirtioBlockDevice;

/// Transport kind of a discovered virtio-blk function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlkDeviceKind {
    Legacy,
    Modern,
}

/// Locate every virtio-blk function anywhere in the PCI hierarchy.
fn find_devices() -> KernelResult<Vec<(PciAddress, BlkDeviceKind)>> {
    let devices = crate::pci::find_all(|device| {
        device.vendor == blk::PCI_VENDOR_ID
            && (device.device == blk::PCI_DEVICE_ID_LEGACY
                || device.device == blk::PCI_DEVICE_ID_MODERN)
    })?;
    Ok(devices
        .into_iter()
        .map(|device| {
            let kind = if device.device == blk::PCI_DEVICE_ID_LEGACY {
                BlkDeviceKind::Legacy
            } else {
                BlkDeviceKind::Modern
            };
            (device.address, kind)
        })
        .collect())
}

/// Allocate the ring DMA window and the optional bulk payload buffer.
fn allocate_dma() -> KernelResult<(DmaBuffer, Option<DmaBuffer>)> {
    crate::init::with_frames(|frames| {
        let dma = DmaBuffer::alloc(frames, DMA_FRAMES)?;
        let mut bulk = None;
        for frames_count in [BULK_DMA_FRAMES, 128, 64, 32, 16, 8] {
            if let Some(buffer) = DmaBuffer::alloc(frames, frames_count) {
                bulk = Some(buffer);
                break;
            }
        }
        Some((dma, bulk))
    })
    .ok_or(KernelError::NoMemory)
}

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

fn validate_modern_caps(caps: &VirtioPciCaps) -> KernelResult<()> {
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

/// Probe and initialize one legacy or modern virtio-blk device.
fn probe_at(address: PciAddress, kind: BlkDeviceKind) -> KernelResult<VirtioBlk> {
    let mut config = LegacyPciConfig;

    let (dma, bulk) = allocate_dma()?;
    let (transport, layout, capacity, flush_supported) = match kind {
        BlkDeviceKind::Legacy => {
            let bar = config.read32(address, PCI_BAR0)?;
            if bar & 1 == 0 {
                log("kernel: virtio-blk io bar required\n");
                return Err(KernelError::NotSupported);
            }
            let base = bar & !3;
            if base == 0 || base > 0x1_0000 - LEGACY_WINDOW_BYTES {
                log("kernel: virtio-blk invalid bar\n");
                return Err(KernelError::NotSupported);
            }
            let command = config.read16(address, PCI_COMMAND)?;
            config.write16(
                address,
                PCI_COMMAND,
                command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER,
            )?;
            let mut legacy = LegacyVirtioPci::new(base as u16, X86PortIo);
            legacy.set_status(0);
            legacy.set_status(status::ACKNOWLEDGE | status::DRIVER);
            let device_features = legacy.device_features();
            let flush_supported = device_features & blk::F_FLUSH != 0;
            legacy.set_driver_features(if flush_supported { blk::F_FLUSH } else { 0 });
            let max_size = legacy.queue_max_size(QUEUE_INDEX);
            let size = match choose_queue_size(max_size) {
                Some(size) => size,
                None => {
                    legacy.set_status(0);
                    return Err(KernelError::NotSupported);
                }
            };
            let layout = match RingLayout::for_size(size) {
                Some(layout) if layout.end <= dma.len() => layout,
                _ => {
                    legacy.set_status(0);
                    return Err(KernelError::NoMemory);
                }
            };
            legacy.set_queue_pfn(QUEUE_INDEX, (dma.phys().get() >> 12) as u32);
            let capacity = legacy.read_capacity_sectors();
            if capacity == 0 {
                legacy.set_status(0);
                return Err(KernelError::NotSupported);
            }
            legacy.set_status(status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK);
            (
                BlkTransport::Legacy(legacy),
                layout,
                capacity,
                flush_supported,
            )
        }
        BlkDeviceKind::Modern => {
            let caps = VirtioPciCaps::discover(&mut config, address)?;
            validate_modern_caps(&caps)?;
            let command = config.read16(address, PCI_COMMAND)?;
            config.write16(
                address,
                PCI_COMMAND,
                command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER,
            )?;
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
            let mut modern = ModernVirtioPci::from_capabilities(
                common_region,
                notify_region,
                isr_region,
                device_region,
                caps.notify().notify_off_multiplier().unwrap_or(0),
            )?;
            modern.reset()?;
            modern.set_status(status::ACKNOWLEDGE | status::DRIVER)?;
            let negotiated = modern.negotiate_features(modern_driver_features(), true)?;
            let flush_supported = negotiated & u64::from(blk::F_FLUSH) != 0;
            let max_size = modern.queue_max_size(QUEUE_INDEX)?;
            let size = match choose_queue_size(max_size) {
                Some(size) => size,
                None => {
                    let _ = modern.reset();
                    return Err(KernelError::NotSupported);
                }
            };
            let layout = match RingLayout::for_size(size) {
                Some(layout) if layout.end <= dma.len() => layout,
                _ => {
                    let _ = modern.reset();
                    return Err(KernelError::NoMemory);
                }
            };
            let base = dma.phys().get();
            let queue = VirtioQueue::new(
                QUEUE_INDEX,
                size,
                PhysAddr::new(base + layout.descriptors as u64),
                PhysAddr::new(base + layout.available as u64),
                PhysAddr::new(base + layout.used as u64),
            )
            .map_err(|_| KernelError::Corrupted)?;
            let split = modern.setup_queue(&queue)?;
            modern.set_status(
                status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
            )?;
            let capacity = modern.read_device_config_u64(usize::from(blk::CAPACITY_LOW))?;
            if capacity == 0 {
                let _ = modern.reset();
                return Err(KernelError::NotSupported);
            }
            (
                BlkTransport::Modern {
                    transport: Box::new(modern),
                    split: Box::new(split),
                },
                layout,
                capacity,
                flush_supported,
            )
        }
    };

    Ok(VirtioBlk {
        transport,
        dma,
        bulk,
        layout,
        capacity,
        bus: address.bus(),
        device: address.device(),
        avail_idx: 0,
        last_used: 0,
        flush_supported,
    })
}

/// Read sector 0 and log its first dword. Read-only: boot never writes.
fn self_test(device: &mut VirtioBlk) {
    let mut sector = [0u8; SECTOR_SIZE];
    match device.read_sectors(0, &mut sector) {
        Ok(()) => {
            let magic = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
            log("kernel: virtio-blk sector0=");
            crate::console::write_hex(u64::from(magic));
            log("\n");
        }
        Err(_) => log("kernel: virtio-blk read error\n"),
    }
}

/// Initialize every virtio-blk device found in the PCI hierarchy.
///
/// Returns `(bus, device, capacity_sectors)` for each bound disk in PCI scan
/// order (`vda`, `vdb`, ...). Repeated calls return the already initialized
/// devices without rescanning PCI or re-running the self-test. `NotFound`
/// means no usable virtio-blk device is present.
pub fn init_all() -> KernelResult<Vec<(u16, u16, u64)>> {
    let mut slot = VIRTIO_BLKS.lock();
    if !slot.is_empty() {
        return Ok(slot
            .iter()
            .map(|device| {
                (
                    u16::from(device.bus),
                    u16::from(device.device),
                    device.capacity,
                )
            })
            .collect());
    }
    let targets = find_devices()?;
    let mut probed = Vec::new();
    let mut last_error = KernelError::NotFound;
    for (address, kind) in targets {
        match probe_at(address, kind) {
            Ok(mut device) => {
                self_test(&mut device);
                probed.push(device);
            }
            Err(error) => {
                last_error = error;
                log("kernel: virtio-blk error\n");
            }
        }
    }
    if probed.is_empty() {
        return Err(last_error);
    }
    *slot = probed;
    Ok(slot
        .iter()
        .map(|device| {
            (
                u16::from(device.bus),
                u16::from(device.device),
                device.capacity,
            )
        })
        .collect())
}

/// Read `out.len()` bytes starting at `sector` on disk `index`.
pub fn read_sectors(index: usize, sector: u64, out: &mut [u8]) -> KernelResult<()> {
    let mut slot = VIRTIO_BLKS.lock();
    let device = slot.get_mut(index).ok_or(KernelError::NotFound)?;
    device.read_sectors(sector, out)
}

/// Write `data` starting at `sector` on disk `index`.
pub fn write_sectors(index: usize, sector: u64, data: &[u8]) -> KernelResult<()> {
    let mut slot = VIRTIO_BLKS.lock();
    let device = slot.get_mut(index).ok_or(KernelError::NotFound)?;
    device.write_sectors(sector, data)
}

/// Flush the write cache of disk `index`.
pub fn flush(index: usize) -> KernelResult<()> {
    let mut slot = VIRTIO_BLKS.lock();
    let device = slot.get_mut(index).ok_or(KernelError::NotFound)?;
    device.flush()
}

/// Device capacity in 512-byte sectors for disk `index`.
pub fn capacity_sectors(index: usize) -> KernelResult<u64> {
    let slot = VIRTIO_BLKS.lock();
    slot.get(index)
        .map(|device| device.capacity)
        .ok_or(KernelError::NotFound)
}

fn is_partition_of(name: &str, disk: &str) -> bool {
    name.strip_prefix(disk)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Re-read the partition table of disk `index`, replacing its `/dev/<disk>N`
/// nodes. Called from `BLKRRPART` (`partprobe`/`blockdev --rereadpt`).
pub fn reread_partitions(index: usize) -> KernelResult<()> {
    let capacity = capacity_sectors(index)?;
    let Some(disk) = disk_name(index) else {
        return Err(KernelError::InvalidArgument);
    };
    let stale: Vec<String> = devfs::block_device_names()
        .into_iter()
        .filter(|name| is_partition_of(name, &disk))
        .collect();
    for name in stale {
        let _ = devfs::unregister_block_device(&name);
    }
    let whole: Arc<dyn BlockDevice> = Arc::new(VirtioBlockDevice::new(index));
    let partitions = read_partitions_with_capacity(whole.as_ref(), Some(capacity))?;
    for partition in partitions {
        let Ok(device) =
            PartitionDevice::new(Arc::clone(&whole), partition.start_lba, partition.sectors)
        else {
            continue;
        };
        let Some(size) = partition.sectors.checked_mul(BLOCK_SECTOR_SIZE) else {
            continue;
        };
        let name = format!("{}{}", disk, partition.index);
        let block_device: Arc<dyn BlockDevice> = Arc::new(device);
        let _ = devfs::register_block_device(&name, block_device, size, false);
    }
    Ok(())
}

/// Linux-style virtio-blk disk name for `index` (`vda`, `vdb`, ...).
fn disk_name(index: usize) -> Option<String> {
    let letter = u8::try_from(index).ok()?.checked_add(b'a')?;
    if letter > b'z' {
        return None;
    }
    Some(format!("vd{}", letter as char))
}

/// Register every initialized virtio-blk disk and its primary partitions in
/// devfs as `vda`, `vda1`, ..., `vdb`, ... in PCI scan order.
pub fn register_block_devices() -> KernelResult<Vec<String>> {
    let capacities: Vec<u64> = {
        let slot = VIRTIO_BLKS.lock();
        slot.iter().map(|device| device.capacity).collect()
    };
    if capacities.is_empty() {
        return Err(KernelError::NotFound);
    }
    let mut names = Vec::new();
    for (index, &capacity) in capacities.iter().enumerate() {
        let Some(name) = disk_name(index) else {
            continue;
        };
        if capacity == 0 {
            continue;
        }
        let whole_size = capacity
            .checked_mul(BLOCK_SECTOR_SIZE)
            .ok_or(KernelError::InvalidArgument)?;
        let whole: Arc<dyn BlockDevice> = Arc::new(VirtioBlockDevice::new(index));
        if devfs::register_block_device(&name, Arc::clone(&whole), whole_size, false).is_err() {
            continue;
        }
        names.push(name.clone());
        let partitions = match read_partitions_with_capacity(whole.as_ref(), Some(capacity)) {
            Ok(partitions) => partitions,
            Err(_) => {
                log("kernel: block partition table error\n");
                continue;
            }
        };
        for partition in partitions {
            let Ok(device) =
                PartitionDevice::new(Arc::clone(&whole), partition.start_lba, partition.sectors)
            else {
                continue;
            };
            let Some(size) = partition.sectors.checked_mul(BLOCK_SECTOR_SIZE) else {
                continue;
            };
            let partition_name = format!("{}{}", name, partition.index);
            let block_device: Arc<dyn BlockDevice> = Arc::new(device);
            if devfs::register_block_device(&partition_name, block_device, size, false).is_ok() {
                names.push(partition_name);
            }
        }
    }
    if names.is_empty() {
        return Err(KernelError::NotFound);
    }
    Ok(names)
}

#[cfg(test)]
mod tests;
