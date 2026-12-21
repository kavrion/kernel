//! Legacy virtio-rng 0.9 driver over the PCI I/O transport.
//!
//! The driver scans PCI bus 0 for the legacy virtio-rng device (`1AF4:1005`),
//! enables I/O and bus-master access, negotiates an empty feature set and
//! publishes one split virtqueue in a two-page contiguous DMA buffer. Requests
//! are synchronous: the driver publishes one device-writable descriptor of up
//! to 256 bytes, notifies queue 0 and polls the used ring. There is no
//! interrupt path and no modern (virtio 1.0) transport.
//!
//! `fill_random` is called by `getrandom`; when the device is missing every
//! call returns `NotFound` and the syscall falls back to the in-kernel PRNG.
//!
//! The DMA buffer is never released: `kernel-core` has no frame free path for
//! `DmaBuffer` yet, so its two frames leak for the lifetime of the kernel.
//! Every request is serialized by the global spin lock, so only one descriptor
//! chain is in flight at a time.

use alloc::boxed::Box;
use core::sync::atomic::{Ordering, fence};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::driver::X86PortIo;
use kernel_drivers::pci::{LegacyPciConfig, PciAddress, PciConfig};
use kernel_drivers::virtio::{
    VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_WRITE, VirtqDesc, feature, status,
};
use kernel_drivers::virtio_pci::LegacyVirtioPci;
use kernel_drivers::virtio_pci_modern::{ModernVirtioPci, SplitQueue};
use kernel_core::mmio::MmioRegion;

/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command register: I/O space enable.
const PCI_COMMAND_IO: u16 = 1 << 0;
/// PCI command register: bus-master enable.
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// BAR0 configuration offset.
const PCI_BAR0: u16 = 0x10;
/// `0xFFFF` is the "no device" vendor ID.
/// PCI vendor ID for virtio devices.
const PCI_VENDOR_ID: u16 = 0x1af4;
/// Legacy PCI device ID for virtio-rng (`0x1000 + type - 1`).
const PCI_DEVICE_ID_LEGACY: u16 = 0x1005;
/// Modern PCI device ID for virtio-rng (`0x1040 + type`).
const PCI_DEVICE_ID_MODERN: u16 = 0x1044;
/// The driver only scans bus 0 (q35 root bus).
/// The legacy window ends after `DEVICE_CONFIG + 8 - 1` (`0x1B`).
const LEGACY_WINDOW_BYTES: u32 = 0x1c;

/// Virtqueue used by the random device.
const QUEUE_INDEX: u16 = 0;
/// Largest queue size the two-page layout can hold.
///
/// Legacy virtio has no queue-size negotiation: the device derives the
/// avail/used ring offsets from its own Queue Size register, so the layout must
/// follow that value. With the used ring aligned to one page, 128 descriptors
/// leave room for the 256-byte data area in the second page; 256 descriptors
/// would push the used ring past the buffer.
const MAX_QUEUE_SIZE: u16 = 128;
/// Contiguous DMA frames backing the rings and the data buffer.
const DMA_FRAMES: usize = 2;
/// Maximum number of random bytes returned by one device request.
const MAX_REQUEST_BYTES: usize = 256;
/// Polling budget for a single request.
const MAX_POLL_ITERATIONS: u32 = 10_000_000;

/// Available-ring `idx` offset from the start of the available ring.
const AVAIL_IDX: usize = 2;
/// Available-ring `ring[]` offset from the start of the available ring.
const AVAIL_RING: usize = 4;
/// Used-ring `idx` offset from the start of the used ring.
const USED_IDX: usize = 2;
/// Used-ring `ring[]` offset from the start of the used ring.
const USED_RING: usize = 4;
/// One used-ring element is `{ id: u32, len: u32 }`.
const USED_ELEM_BYTES: usize = 8;

/// Descriptor 0 points at the data buffer and is written by the device.
const DESC_DATA_FLAGS: u16 = VIRTQ_DESC_F_WRITE;

static VIRTIO_RNG: SpinLock<Option<VirtioRng>> = SpinLock::new(None);

enum RngTransport {
    Legacy(LegacyVirtioPci<X86PortIo>),
    Modern {
        transport: Box<ModernVirtioPci<MmioRegion>>,
        split: Box<SplitQueue>,
    },
}

impl RngTransport {
    fn notify(&mut self, queue: u16) -> KernelResult<()> {
        match self {
            Self::Legacy(transport) => {
                transport.notify(queue);
                Ok(())
            }
            Self::Modern { transport, split } => transport.notify(split),
        }
    }

    fn read_isr(&mut self) {
        match self {
            Self::Legacy(transport) => {
                let _ = transport.read_isr();
            }
            Self::Modern { transport, .. } => {
                let _ = transport.read_isr();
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

/// A bound virtio-rng device.
struct VirtioRng {
    transport: RngTransport,
    dma: DmaBuffer,
    layout: RingLayout,
    avail_idx: u16,
    last_used: u16,
}

/// Byte offsets of the rings and the random-data buffer in the DMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingLayout {
    /// Queue size used for the avail/used ring modulo.
    size: u16,
    /// Descriptor table offset (always zero).
    descriptors: usize,
    /// Available-ring offset.
    available: usize,
    /// Used-ring offset.
    used: usize,
    /// Random-data buffer offset.
    data: usize,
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
        let used_bytes = 6 + USED_ELEM_BYTES * count;
        let data = align_up(used + used_bytes, VIRTQ_DESC_ALIGN);
        let end = data + MAX_REQUEST_BYTES;
        if end > DMA_FRAMES * PAGE_SIZE {
            return None;
        }
        Some(Self {
            size,
            descriptors,
            available,
            used,
            data,
            end,
        })
    }
}

/// A queue size the device and the driver both accept.
const fn valid_queue_size(size: u16) -> bool {
    size != 0 && size <= MAX_QUEUE_SIZE && size.is_power_of_two()
}

/// Validate the device queue size.
///
/// The legacy transport has no queue-size negotiation: the device derives the
/// avail/used offsets from the value read here, so a non-power-of-two or
/// oversized maximum cannot be rounded down without corrupting the geometry.
const fn choose_queue_size(max_size: u16) -> Option<u16> {
    if valid_queue_size(max_size) {
        Some(max_size)
    } else {
        None
    }
}

/// Reject empty or oversized device requests.
const fn valid_request_len(len: usize) -> bool {
    len != 0 && len <= MAX_REQUEST_BYTES
}

/// Slot in the available ring used by `index`.
fn avail_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

/// Slot in the used ring used by `index`.
fn used_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

/// Next ring index, wrapping at 16 bits.
const fn next_index(index: u16) -> u16 {
    index.wrapping_add(1)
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

impl VirtioRng {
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

    /// Publish one writable descriptor and notify queue 0.
    fn submit(&mut self, len: usize) -> KernelResult<()> {
        if !valid_request_len(len) {
            return Err(KernelError::InvalidArgument);
        }

        let base = self.dma.phys().get();
        let data_offset = self.layout.data;
        self.write_descriptor(
            0,
            VirtqDesc::new(base + data_offset as u64, len as u32, DESC_DATA_FLAGS, 0),
        )?;

        let slot = avail_slot(self.avail_idx, self.layout.size);
        let ring = self.layout.available + AVAIL_RING + slot * 2;
        checked(self.dma.write_u16(ring, 0))?;
        self.avail_idx = next_index(self.avail_idx);
        checked(
            self.dma
                .write_u16(self.layout.available + AVAIL_IDX, self.avail_idx),
        )?;
        fence(Ordering::SeqCst);
        self.transport.notify(QUEUE_INDEX)
    }

    /// Poll the used ring until the device completes the request and copy the
    /// random bytes into `out`.
    fn wait(&mut self, out: &mut [u8]) -> KernelResult<()> {
        if !valid_request_len(out.len()) {
            return Err(KernelError::InvalidArgument);
        }

        let used_idx_offset = self.layout.used + USED_IDX;
        let mut spins = 0u32;
        let mut used = checked(self.dma.read_u16(used_idx_offset))?;
        while used == self.last_used {
            spins += 1;
            if spins >= MAX_POLL_ITERATIONS {
                self.transport.fail();
                return Err(KernelError::Timeout);
            }
            core::hint::spin_loop();
            used = checked(self.dma.read_u16(used_idx_offset))?;
        }
        fence(Ordering::SeqCst);

        let completed = self.last_used;
        if used != completed.wrapping_add(1) {
            self.last_used = used;
            return Err(KernelError::Corrupted);
        }
        let slot = used_slot(completed, self.layout.size);
        let element = self.layout.used + USED_RING + slot * USED_ELEM_BYTES;
        let id = checked(self.dma.read_u32(element))?;
        let len = checked(self.dma.read_u32(element + 4))?;
        self.last_used = used;

        // The ISR is read-to-clear; no IRQ is routed, but clearing it keeps
        // the PCI interrupt line deasserted.
        self.transport.read_isr();

        if id != 0 || len != out.len() as u32 {
            return Err(KernelError::Corrupted);
        }
        checked(self.dma.copy_out(self.layout.data, out))
    }

    fn fill_random(&mut self, buffer: &mut [u8]) -> KernelResult<()> {
        for chunk in buffer.chunks_mut(MAX_REQUEST_BYTES) {
            self.submit(chunk.len())?;
            self.wait(chunk)?;
        }
        Ok(())
    }
}

enum RngDeviceKind {
    Legacy,
    Modern,
}

/// Locate the first virtio-rng function anywhere in the PCI hierarchy.
fn find_device() -> KernelResult<(PciAddress, RngDeviceKind)> {
    let device = crate::pci::find_first(|device| {
        device.vendor == PCI_VENDOR_ID
            && (device.device == PCI_DEVICE_ID_LEGACY
                || device.device == PCI_DEVICE_ID_MODERN)
    })?;
    let kind = if device.device == PCI_DEVICE_ID_MODERN {
        RngDeviceKind::Modern
    } else {
        RngDeviceKind::Legacy
    };
    Ok((device.address, kind))
}

fn probe_legacy(address: PciAddress) -> KernelResult<VirtioRng> {
    let mut config = LegacyPciConfig;
    let bar = config.read32(address, PCI_BAR0)?;
    if bar & 1 == 0 {
        log("kernel: virtio-rng io bar required\n");
        return Err(KernelError::NotSupported);
    }
    let base = bar & !3;
    if base == 0 || base > 0x1_0000 - LEGACY_WINDOW_BYTES {
        log("kernel: virtio-rng invalid bar\n");
        return Err(KernelError::NotSupported);
    }

    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER,
    )?;

    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;

    let mut transport = LegacyVirtioPci::new(base as u16, X86PortIo);
    transport.set_status(0);
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER);

    let _device_features = transport.device_features();
    transport.set_driver_features(0);

    let max_size = transport.queue_max_size(QUEUE_INDEX);
    let size = match choose_queue_size(max_size) {
        Some(size) => size,
        None => {
            transport.set_status(0);
            return Err(KernelError::NotSupported);
        }
    };
    let layout = match RingLayout::for_size(size) {
        Some(layout) if layout.end <= dma.len() => layout,
        _ => {
            transport.set_status(0);
            return Err(KernelError::NoMemory);
        }
    };

    transport.set_queue_pfn(QUEUE_INDEX, (dma.phys().get() >> 12) as u32);
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK);

    Ok(VirtioRng {
        transport: RngTransport::Legacy(transport),
        dma,
        layout,
        avail_idx: 0,
        last_used: 0,
    })
}

fn probe_modern(address: PciAddress) -> KernelResult<VirtioRng> {
    let mut modern = crate::virtio_modern::open(address)?;
    modern.reset()?;
    modern.set_status(status::ACKNOWLEDGE | status::DRIVER)?;
    let _ = modern.negotiate_features(feature::VERSION_1, true)?;
    let max_size = modern.queue_max_size(QUEUE_INDEX)?;
    let size = crate::virtio_modern::pick_queue_size(max_size, MAX_QUEUE_SIZE)
        .ok_or(KernelError::NotSupported)?;
    let layout = RingLayout::for_size(size).ok_or(KernelError::NoMemory)?;
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    if layout.end > dma.len() {
        let _ = modern.reset();
        return Err(KernelError::NoMemory);
    }
    let base = dma.phys().get();
    let queue = crate::virtio_modern::build_queue(
        QUEUE_INDEX,
        size,
        base,
        layout.descriptors,
        layout.available,
        layout.used,
    )?;
    let split = modern.setup_queue(&queue)?;
    modern.set_status(
        status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
    )?;
    Ok(VirtioRng {
        transport: RngTransport::Modern {
            transport: Box::new(modern),
            split: Box::new(split),
        },
        dma,
        layout,
        avail_idx: 0,
        last_used: 0,
    })
}

/// Probe, initialize and publish a legacy or modern virtio-rng device.
fn probe() -> KernelResult<VirtioRng> {
    let (address, kind) = find_device()?;
    match kind {
        RngDeviceKind::Legacy => probe_legacy(address),
        RngDeviceKind::Modern => probe_modern(address),
    }
}

/// Initialize the legacy virtio-rng driver once.
///
/// Repeated calls succeed without rescanning PCI. `NotFound` means no legacy
/// device is present; `NotSupported` means a modern device was found or the
/// legacy BAR/queue is unusable.
pub fn init() -> KernelResult<()> {
    let mut slot = VIRTIO_RNG.lock();
    if slot.is_some() {
        return Ok(());
    }
    *slot = Some(probe()?);
    Ok(())
}

/// Fill `buffer` from the hardware RNG.
///
/// The buffer is split into 256-byte requests. Every request reuses descriptor
/// 0 and polls the used ring; the returned bytes are copied out of the DMA
/// window. Without an initialized device this returns `NotFound`.
pub fn fill_random(buffer: &mut [u8]) -> KernelResult<()> {
    if buffer.is_empty() {
        return Ok(());
    }
    let mut slot = VIRTIO_RNG.lock();
    match slot.as_mut() {
        Some(device) => device.fill_random(buffer),
        None => Err(KernelError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_layout_is_aligned_and_never_overlaps() {
        for size in [1u16, 2, 4, 8, 16, 32, 64, 128] {
            let layout = RingLayout::for_size(size).unwrap();
            let count = usize::from(size);
            let avail_bytes = 6 + 2 * count;
            let used_bytes = 6 + USED_ELEM_BYTES * count;

            assert_eq!(layout.descriptors, 0);
            assert_eq!(layout.available % VIRTQ_AVAIL_ALIGN, 0);
            assert_eq!(layout.used % PAGE_SIZE, 0);
            assert_eq!(layout.data % VIRTQ_DESC_ALIGN, 0);

            assert!(layout.descriptors + count * VIRTQ_DESC_ALIGN <= layout.available);
            assert!(layout.available + avail_bytes <= layout.used);
            assert!(layout.used + used_bytes <= layout.data);
            assert_eq!(layout.end, layout.data + MAX_REQUEST_BYTES);
            assert!(layout.end <= DMA_FRAMES * PAGE_SIZE);
        }
    }

    #[test]
    fn ring_layout_matches_the_fixed_offsets() {
        let small = RingLayout::for_size(8).unwrap();
        assert_eq!(small.available, 128);
        assert_eq!(small.used, 4096);
        assert_eq!(small.data, 4176);
        assert_eq!(small.end, 4432);

        let medium = RingLayout::for_size(64).unwrap();
        assert_eq!(medium.available, 1024);
        assert_eq!(medium.used, 4096);
        assert_eq!(medium.data, 4624);
        assert_eq!(medium.end, 4880);

        let large = RingLayout::for_size(128).unwrap();
        assert_eq!(large.available, 2048);
        assert_eq!(large.used, 4096);
        assert_eq!(large.data, 5136);
        assert_eq!(large.end, 5392);
    }

    #[test]
    fn ring_layout_rejects_invalid_sizes() {
        for size in [0u16, 3, 5, 7, 9, 127, 129, 256, 1024] {
            assert!(RingLayout::for_size(size).is_none(), "size {size}");
        }
    }

    #[test]
    fn queue_size_selection_requires_a_supported_power_of_two() {
        assert_eq!(choose_queue_size(0), None);
        assert_eq!(choose_queue_size(3), None);
        assert_eq!(choose_queue_size(1), Some(1));
        assert_eq!(choose_queue_size(2), Some(2));
        assert_eq!(choose_queue_size(8), Some(8));
        assert_eq!(choose_queue_size(128), Some(128));
        assert_eq!(choose_queue_size(129), None);
        assert_eq!(choose_queue_size(256), None);
        assert_eq!(choose_queue_size(32_768), None);
    }

    #[test]
    fn descriptor_is_write_only_and_does_not_chain() {
        assert_eq!(DESC_DATA_FLAGS, VIRTQ_DESC_F_WRITE);
        assert_eq!(
            DESC_DATA_FLAGS & kernel_drivers::virtio::VIRTQ_DESC_F_NEXT,
            0
        );

        let descriptor = VirtqDesc::new(0x2000, 256, DESC_DATA_FLAGS, 0);
        assert!(descriptor.is_write());
        assert!(!descriptor.has_next());
        assert_eq!(descriptor.next, 0);
    }

    #[test]
    fn avail_and_used_indices_wrap_and_index_the_rings() {
        assert_eq!(avail_slot(0, 8), 0);
        assert_eq!(avail_slot(7, 8), 7);
        assert_eq!(avail_slot(8, 8), 0);
        assert_eq!(avail_slot(0xffff, 128), 127);
        assert_eq!(next_index(0), 1);
        assert_eq!(next_index(41), 42);
        assert_eq!(next_index(0xffff), 0);

        assert_eq!(used_slot(0, 8), 0);
        assert_eq!(used_slot(7, 8), 7);
        assert_eq!(used_slot(8, 8), 0);
        assert_eq!(used_slot(0xffff, 128), 127);
    }

    #[test]
    fn request_lengths_and_chunks_are_bounded_by_256_bytes() {
        assert!(!valid_request_len(0));
        assert!(valid_request_len(1));
        assert!(valid_request_len(MAX_REQUEST_BYTES));
        assert!(!valid_request_len(MAX_REQUEST_BYTES + 1));

        assert_eq!([0u8; 0].chunks(MAX_REQUEST_BYTES).count(), 0);
        assert_eq!([0u8; 1].chunks(MAX_REQUEST_BYTES).count(), 1);
        assert_eq!([0u8; 256].chunks(MAX_REQUEST_BYTES).count(), 1);
        assert_eq!([0u8; 257].chunks(MAX_REQUEST_BYTES).count(), 2);
        assert_eq!([0u8; 512].chunks(MAX_REQUEST_BYTES).count(), 2);
        assert_eq!([0u8; 513].chunks(MAX_REQUEST_BYTES).count(), 3);
        assert_eq!([0u8; 1000].chunks(MAX_REQUEST_BYTES).count(), 4);
    }

    #[test]
    fn fill_random_without_a_device_is_not_found() {
        let mut buffer = [0u8; 16];
        assert_eq!(fill_random(&mut buffer), Err(KernelError::NotFound));
        assert_eq!(fill_random(&mut []), Ok(()));
    }
}
