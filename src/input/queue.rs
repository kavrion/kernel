//! Split-ring DMA adapter for the virtio-input event queue.
//!
//! The adapter owns one contiguous DMA window with the descriptor table, the
//! available/used rings and a fixed set of device-writable event buffers. Each
//! buffer is described by one descriptor and re-published after the driver has
//! copied its used bytes, which is the standard virtio-input receive pattern.
//!
//! The device is polled from [`crate::input::poll`]: no IRQ, MSI-X or event
//! index is used. `recycle` only records the completed descriptor in the
//! available ring; [`InputQueue::flush`] sends one notification after every
//! completed buffer has been returned, keeping the MMIO traffic bounded.

use core::sync::atomic::{Ordering, fence};

use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio::{
    QueueLayout, VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_WRITE, VIRTQ_USED_ALIGN,
};
use kernel_drivers::virtio_input::{EventQueue, MAX_EVENT_BUFFER, VirtioInputError};
use kernel_drivers::virtio_pci_modern::{ModernVirtioPci, SplitQueue};

/// Descriptor ring size used by the event queue.
pub(crate) const MAX_QUEUE_SIZE: u16 = 16;
/// Smallest accepted descriptor ring.
pub(crate) const MIN_QUEUE_SIZE: u16 = 8;
/// Bytes per device-writable event buffer (eight wire events).
pub(crate) const EVENT_BUFFER_BYTES: usize = 64;
/// Upper bound on the contiguous DMA window (four frames).
const MAX_DMA_FRAMES: usize = 4;

/// Available-ring `idx` offset.
const AVAIL_IDX: usize = 2;
/// Available-ring `ring[]` offset.
const AVAIL_RING: usize = 4;
/// Used-ring `idx` offset.
const USED_IDX: usize = 2;
/// Used-ring `ring[]` offset.
const USED_RING: usize = 4;

const fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// DMA access surface required by the event-ring adapter.
///
/// `DmaBuffer` implements it on bare metal; host tests use an in-memory
/// implementation so descriptor, available and used traffic can be asserted
/// without physical frames.
pub(crate) trait EventDma {
    fn len(&self) -> usize;
    fn phys(&self) -> u64;
    fn read_u16(&self, offset: usize) -> Option<u16>;
    fn read_u32(&self, offset: usize) -> Option<u32>;
    fn write_u16(&mut self, offset: usize, value: u16) -> Option<()>;
    fn write_u32(&mut self, offset: usize, value: u32) -> Option<()>;
    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()>;
}

impl EventDma for DmaBuffer {
    fn len(&self) -> usize {
        DmaBuffer::len(self)
    }

    fn phys(&self) -> u64 {
        DmaBuffer::phys(self).get()
    }

    fn read_u16(&self, offset: usize) -> Option<u16> {
        DmaBuffer::read_u16(self, offset)
    }

    fn read_u32(&self, offset: usize) -> Option<u32> {
        DmaBuffer::read_u32(self, offset)
    }

    fn write_u16(&mut self, offset: usize, value: u16) -> Option<()> {
        DmaBuffer::write_u16(self, offset, value)
    }

    fn write_u32(&mut self, offset: usize, value: u32) -> Option<()> {
        DmaBuffer::write_u32(self, offset, value)
    }

    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()> {
        DmaBuffer::copy_out(self, offset, data)
    }
}

/// Notification hook for the event queue.
pub(crate) trait QueueNotify {
    fn notify(&mut self) -> KernelResult<()>;
}

/// Bare-metal notifier over the modern PCI transport.
pub(crate) struct ModernNotifier {
    transport: ModernVirtioPci<MmioRegion>,
    split: SplitQueue,
}

impl ModernNotifier {
    pub(crate) const fn new(transport: ModernVirtioPci<MmioRegion>, split: SplitQueue) -> Self {
        Self { transport, split }
    }
}

impl QueueNotify for ModernNotifier {
    fn notify(&mut self) -> KernelResult<()> {
        self.transport.notify(&self.split)
    }
}

/// Byte offsets of the rings and event buffers in the DMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingLayout {
    pub(crate) size: u16,
    descriptor: usize,
    available: usize,
    used: usize,
    buffers: usize,
    end: usize,
}

impl RingLayout {
    /// Build the layout for `size` descriptors.
    ///
    /// The descriptor table is 16-byte aligned, the available ring 2-byte
    /// aligned, the used ring 4-byte aligned and the event buffers 16-byte
    /// aligned. One descriptor maps exactly one fixed-size buffer.
    pub(crate) fn for_size(size: u16) -> Option<Self> {
        let rings = QueueLayout::for_size(size).ok()?;
        let descriptor = 0;
        let available = align_up(descriptor + rings.descriptor_bytes, VIRTQ_AVAIL_ALIGN);
        let used = align_up(available + rings.avail_bytes, VIRTQ_USED_ALIGN);
        let buffers = align_up(used + rings.used_bytes, VIRTQ_DESC_ALIGN);
        let end = buffers.checked_add(usize::from(size) * EVENT_BUFFER_BYTES)?;
        Some(Self {
            size,
            descriptor,
            available,
            used,
            buffers,
            end,
        })
    }

    /// Number of 4 KiB frames needed for this layout.
    pub(crate) fn frames(&self) -> Option<usize> {
        if self.end == 0 {
            return None;
        }
        let frames = self.end.div_ceil(PAGE_SIZE);
        if frames > MAX_DMA_FRAMES {
            None
        } else {
            Some(frames)
        }
    }

    /// Physical descriptor-table base for a DMA window at `base`.
    pub(crate) fn descriptor_phys(&self, base: u64) -> KernelResult<u64> {
        self.phys_at(base, self.descriptor)
    }

    /// Physical available-ring base for a DMA window at `base`.
    pub(crate) fn available_phys(&self, base: u64) -> KernelResult<u64> {
        self.phys_at(base, self.available)
    }

    /// Physical used-ring base for a DMA window at `base`.
    pub(crate) fn used_phys(&self, base: u64) -> KernelResult<u64> {
        self.phys_at(base, self.used)
    }

    /// Byte offset of event buffer `index`.
    fn buffer(&self, index: u16) -> Option<usize> {
        if index >= self.size {
            return None;
        }
        self.buffers
            .checked_add(usize::from(index) * EVENT_BUFFER_BYTES)
    }

    fn phys_at(&self, base: u64, offset: usize) -> KernelResult<u64> {
        let offset = u64::try_from(offset).map_err(|_| KernelError::InvalidArgument)?;
        base.checked_add(offset).ok_or(KernelError::InvalidArgument)
    }

    #[cfg(test)]
    pub(crate) fn offsets(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.descriptor,
            self.available,
            self.used,
            self.buffers,
            self.end,
        )
    }
}

/// Pick a power-of-two event-ring size no larger than `max`.
pub(crate) fn choose_queue_size(max: u16) -> Option<u16> {
    if max < MIN_QUEUE_SIZE {
        return None;
    }
    let mut size = MAX_QUEUE_SIZE.min(max);
    while size > MIN_QUEUE_SIZE && !size.is_power_of_two() {
        size &= size - 1;
    }
    if size.is_power_of_two() {
        Some(size)
    } else {
        None
    }
}

/// Split-ring adapter implementing [`EventQueue`] over DMA memory.
///
/// `next_buffer` follows the used ring one entry at a time and copies the
/// device-written bytes into the caller buffer; `recycle` re-publishes the
/// same descriptor. The DMA window is retained for the kernel lifetime, so a
/// late device write after a timeout still targets owned memory.
pub(crate) struct InputQueue<D: EventDma, N: QueueNotify> {
    notify: N,
    dma: D,
    layout: RingLayout,
    avail_index: u16,
    used_index: u16,
    current: Option<u16>,
    dirty: bool,
}

impl<D: EventDma, N: QueueNotify> InputQueue<D, N> {
    /// Build an adapter after checking that the DMA window covers the layout.
    pub(crate) fn new(notify: N, dma: D, layout: RingLayout) -> KernelResult<Self> {
        if layout.end == 0 || dma.len() < layout.end || dma.phys() == 0 {
            return Err(KernelError::NoMemory);
        }
        Ok(Self {
            notify,
            dma,
            layout,
            avail_index: 0,
            used_index: 0,
            current: None,
            dirty: false,
        })
    }

    /// Publish every event buffer once and notify the device.
    pub(crate) fn publish_all(&mut self) -> KernelResult<()> {
        for index in 0..self.layout.size {
            self.write_descriptor(index)?;
        }
        self.dma
            .write_u16(self.layout.available, 0)
            .ok_or(KernelError::Corrupted)?;
        for index in 0..self.layout.size {
            self.add_available(index)?;
        }
        self.dirty = false;
        self.notify.notify()
    }

    /// Send one notification for the descriptors recycled since the last call.
    pub(crate) fn flush(&mut self) -> KernelResult<()> {
        if !self.dirty {
            return Ok(());
        }
        self.dirty = false;
        fence(Ordering::SeqCst);
        self.notify.notify()
    }

    fn write_descriptor(&mut self, index: u16) -> KernelResult<()> {
        let base = self.dma.phys();
        let offset = self.layout.buffer(index).ok_or(KernelError::Corrupted)?;
        let addr = self.layout.phys_at(base, offset)?;
        let descriptor = self
            .layout
            .descriptor
            .checked_add(usize::from(index) * VIRTQ_DESC_ALIGN)
            .ok_or(KernelError::Corrupted)?;
        self.dma
            .write_u32(descriptor, addr as u32)
            .ok_or(KernelError::Corrupted)?;
        self.dma
            .write_u32(descriptor + 4, (addr >> 32) as u32)
            .ok_or(KernelError::Corrupted)?;
        let len = u32::try_from(EVENT_BUFFER_BYTES).map_err(|_| KernelError::Corrupted)?;
        self.dma
            .write_u32(descriptor + 8, len)
            .ok_or(KernelError::Corrupted)?;
        self.dma
            .write_u16(descriptor + 12, VIRTQ_DESC_F_WRITE)
            .ok_or(KernelError::Corrupted)?;
        self.dma
            .write_u16(descriptor + 14, 0)
            .ok_or(KernelError::Corrupted)
    }

    fn add_available(&mut self, index: u16) -> KernelResult<()> {
        let slot = usize::from(self.avail_index % self.layout.size);
        let ring = self
            .layout
            .available
            .checked_add(AVAIL_RING)
            .and_then(|offset| offset.checked_add(slot * 2))
            .ok_or(KernelError::Corrupted)?;
        self.dma
            .write_u16(ring, index)
            .ok_or(KernelError::Corrupted)?;
        fence(Ordering::SeqCst);
        self.avail_index = self.avail_index.wrapping_add(1);
        self.dma
            .write_u16(self.layout.available + AVAIL_IDX, self.avail_index)
            .ok_or(KernelError::Corrupted)
    }
}

impl<D: EventDma, N: QueueNotify> EventQueue for InputQueue<D, N> {
    fn next_buffer(&mut self, out: &mut [u8]) -> Result<Option<usize>, VirtioInputError> {
        let device_index = self
            .dma
            .read_u16(self.layout.used + USED_IDX)
            .ok_or_else(queue_error)?;
        if device_index == self.used_index {
            return Ok(None);
        }
        // Order the used-index observation before the element reads; on x86
        // loads are ordered already, this is the virtio compiler barrier.
        fence(Ordering::SeqCst);
        let slot = usize::from(self.used_index % self.layout.size);
        let element = self
            .layout
            .used
            .checked_add(USED_RING)
            .and_then(|offset| offset.checked_add(slot * 8))
            .ok_or_else(queue_error)?;
        let id = self.dma.read_u32(element).ok_or_else(queue_error)?;
        let used_len = self.dma.read_u32(element + 4).ok_or_else(queue_error)?;
        let id = u16::try_from(id).map_err(|_| queue_error())?;
        let used_len = usize::try_from(used_len).map_err(|_| queue_error())?;
        if id >= self.layout.size || used_len > EVENT_BUFFER_BYTES {
            return Err(queue_error());
        }
        let offset = self.layout.buffer(id).ok_or_else(queue_error)?;
        let copy = used_len.min(out.len()).min(MAX_EVENT_BUFFER);
        self.dma
            .copy_out(offset, &mut out[..copy])
            .ok_or_else(queue_error)?;
        self.used_index = self.used_index.wrapping_add(1);
        self.current = Some(id);
        Ok(Some(used_len))
    }

    fn recycle(&mut self) {
        let Some(index) = self.current.take() else {
            return;
        };
        if self.add_available(index).is_ok() {
            self.dirty = true;
        }
    }
}

/// Concrete kernel queue type.
pub(crate) type ModernInputQueue = InputQueue<DmaBuffer, ModernNotifier>;

fn queue_error() -> VirtioInputError {
    // The input error vocabulary has no transport variant; `NotReady` maps to
    // `WouldBlock` and is retried by the polling timer.
    VirtioInputError::NotReady
}

#[cfg(test)]
#[path = "queue/tests.rs"]
mod tests;
