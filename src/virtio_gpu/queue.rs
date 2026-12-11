//! Split-ring DMA adapter for the virtio-gpu control queue.
//!
//! The adapter owns one contiguous DMA window with the descriptor table, the
//! available/used rings and the command/response buffers. It publishes exactly
//! two descriptors per command and polls the used ring; no IRQ is involved.

#![cfg_attr(not(all(target_arch = "x86_64", not(test))), allow(dead_code))]

use core::sync::atomic::{Ordering, fence};

use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio::{
    QueueLayout, VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    VIRTQ_USED_ALIGN,
};
use kernel_drivers::virtio_gpu::protocol::CTRL_HDR_SIZE;
use kernel_drivers::virtio_gpu::{
    GpuError, GpuQueue, MAX_COMMAND_BYTES, MAX_RESPONSE_BYTES, ResponseError,
};
use kernel_drivers::virtio_pci_modern::{ModernVirtioPci, SplitQueue};

/// Descriptor ring size used by the control queue.
const MAX_QUEUE_SIZE: u16 = 64;
/// Smallest descriptor ring this driver accepts.
const MIN_QUEUE_SIZE: u16 = 8;
/// Upper bound on the contiguous DMA window (16 pages = 64 KiB).
const MAX_DMA_FRAMES: usize = 16;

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

/// DMA access surface required by the control-queue adapter.
///
/// `DmaBuffer` implements it on bare metal. Host tests use an in-memory
/// implementation so the descriptor/available/used traffic can be asserted
/// without physical frames.
pub(crate) trait GpuDma {
    fn len(&self) -> usize;
    fn phys(&self) -> u64;
    fn read_u16(&self, offset: usize) -> Option<u16>;
    fn read_u32(&self, offset: usize) -> Option<u32>;
    fn write_u16(&mut self, offset: usize, value: u16) -> Option<()>;
    fn write_u32(&mut self, offset: usize, value: u32) -> Option<()>;
    fn copy_in(&mut self, offset: usize, data: &[u8]) -> Option<()>;
    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()>;
}

impl GpuDma for DmaBuffer {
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

    fn copy_in(&mut self, offset: usize, data: &[u8]) -> Option<()> {
        DmaBuffer::copy_in(self, offset, data)
    }

    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()> {
        DmaBuffer::copy_out(self, offset, data)
    }
}

/// Notification hook for the control queue.
pub(crate) trait ControlQueueNotify {
    fn notify(&mut self) -> Result<(), GpuError>;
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

impl ControlQueueNotify for ModernNotifier {
    fn notify(&mut self) -> Result<(), GpuError> {
        self.transport
            .notify(&self.split)
            .map_err(|_| transport_error())
    }
}

/// Byte offsets of the rings and command/response buffers in the DMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GpuRingLayout {
    pub(crate) size: u16,
    descriptor: usize,
    available: usize,
    used: usize,
    command: usize,
    command_len: usize,
    response: usize,
    response_len: usize,
    end: usize,
}

impl GpuRingLayout {
    /// Build the layout for `size` descriptors.
    ///
    /// The descriptor table is 16-byte aligned, the available ring 2-byte
    /// aligned and the used ring 4-byte aligned. Command and response buffers
    /// follow at 16-byte boundaries.
    pub(crate) fn for_size(size: u16) -> Option<Self> {
        let rings = QueueLayout::for_size(size).ok()?;
        let descriptor = 0;
        let available = align_up(descriptor + rings.descriptor_bytes, VIRTQ_AVAIL_ALIGN);
        let used = align_up(available + rings.avail_bytes, VIRTQ_USED_ALIGN);
        let command = align_up(used + rings.used_bytes, VIRTQ_DESC_ALIGN);
        let response = align_up(command + MAX_COMMAND_BYTES, VIRTQ_DESC_ALIGN);
        let end = response.checked_add(MAX_RESPONSE_BYTES)?;
        Some(Self {
            size,
            descriptor,
            available,
            used,
            command,
            command_len: MAX_COMMAND_BYTES,
            response,
            response_len: MAX_RESPONSE_BYTES,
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

    fn phys_at(&self, base: u64, offset: usize) -> KernelResult<u64> {
        let offset = u64::try_from(offset).map_err(|_| KernelError::InvalidArgument)?;
        base.checked_add(offset).ok_or(KernelError::InvalidArgument)
    }

    #[cfg(test)]
    fn offsets(&self) -> (usize, usize, usize, usize, usize, usize, usize) {
        (
            self.descriptor,
            self.available,
            self.used,
            self.command,
            self.response,
            self.end,
            self.size as usize,
        )
    }
}

/// Pick a power-of-two control-queue size no larger than `max`.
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

/// Split-ring adapter implementing [`GpuQueue`] over DMA memory.
///
/// The adapter owns the rings and both buffers. For the kernel lifetime it
/// holds the only copy of the DMA window, so a device that times out can still
/// safely write into a live buffer; the driver marks itself busy on timeout
/// instead of reusing the queue.
pub(crate) struct GpuQueueAdapter<D: GpuDma, N: ControlQueueNotify> {
    notify: N,
    dma: D,
    layout: GpuRingLayout,
    avail_index: u16,
    used_index: u16,
    pending: bool,
    completed: Option<u32>,
}

impl<D: GpuDma, N: ControlQueueNotify> GpuQueueAdapter<D, N> {
    /// Build an adapter after checking that the DMA window covers the layout.
    pub(crate) fn new(notify: N, dma: D, layout: GpuRingLayout) -> KernelResult<Self> {
        if layout.end == 0 || dma.len() < layout.end {
            return Err(KernelError::NoMemory);
        }
        let base = dma.phys();
        if base == 0 || base.checked_add(layout.end as u64).is_none() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            notify,
            dma,
            layout,
            avail_index: 0,
            used_index: 0,
            pending: false,
            completed: None,
        })
    }

    fn write_descriptor(
        &mut self,
        index: usize,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), GpuError> {
        let offset = index
            .checked_mul(VIRTQ_DESC_ALIGN)
            .and_then(|offset| self.layout.descriptor.checked_add(offset))
            .ok_or_else(dma_error)?;
        self.dma
            .write_u32(offset, addr as u32)
            .ok_or_else(dma_error)?;
        self.dma
            .write_u32(offset + 4, (addr >> 32) as u32)
            .ok_or_else(dma_error)?;
        self.dma.write_u32(offset + 8, len).ok_or_else(dma_error)?;
        self.dma
            .write_u16(offset + 12, flags)
            .ok_or_else(dma_error)?;
        self.dma.write_u16(offset + 14, next).ok_or_else(dma_error)
    }

    fn publish_descriptors(
        &mut self,
        command_len: usize,
        response_len: usize,
    ) -> Result<(), GpuError> {
        let base = self.dma.phys();
        let command_addr = self
            .layout
            .phys_at(base, self.layout.command)
            .map_err(|_| dma_error())?;
        let response_addr = self
            .layout
            .phys_at(base, self.layout.response)
            .map_err(|_| dma_error())?;
        let command_len = u32::try_from(command_len).map_err(|_| dma_error())?;
        let response_len = u32::try_from(response_len).map_err(|_| dma_error())?;
        self.write_descriptor(0, command_addr, command_len, VIRTQ_DESC_F_NEXT, 1)?;
        self.write_descriptor(1, response_addr, response_len, VIRTQ_DESC_F_WRITE, 0)
    }

    fn push_available(&mut self) -> Result<(), GpuError> {
        let slot = usize::from(self.avail_index % self.layout.size);
        let ring = self
            .layout
            .available
            .checked_add(AVAIL_RING)
            .and_then(|offset| offset.checked_add(slot * 2))
            .ok_or_else(dma_error)?;
        self.dma.write_u16(ring, 0).ok_or_else(dma_error)?;
        self.avail_index = self.avail_index.wrapping_add(1);
        self.dma
            .write_u16(self.layout.available + AVAIL_IDX, self.avail_index)
            .ok_or_else(dma_error)?;
        fence(Ordering::SeqCst);
        self.notify.notify()
    }
}

impl<D: GpuDma, N: ControlQueueNotify> GpuQueue for GpuQueueAdapter<D, N> {
    fn submit(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), GpuError> {
        if self.pending {
            return Err(GpuError::Busy);
        }
        if command.len() < CTRL_HDR_SIZE {
            return Err(GpuError::TruncatedCommand {
                length: command.len(),
                minimum: CTRL_HDR_SIZE,
            });
        }
        if command.len() > self.layout.command_len {
            return Err(GpuError::BufferTooSmall {
                needed: command.len(),
                provided: self.layout.command_len,
            });
        }
        if response.len() > self.layout.response_len {
            return Err(GpuError::BufferTooSmall {
                needed: response.len(),
                provided: self.layout.response_len,
            });
        }

        self.dma
            .copy_in(self.layout.command, command)
            .ok_or_else(dma_error)?;
        self.publish_descriptors(command.len(), response.len())?;
        self.push_available()?;
        self.pending = true;
        self.completed = None;
        Ok(())
    }

    fn poll_used(&mut self) -> Result<Option<u32>, GpuError> {
        if !self.pending {
            return Ok(None);
        }
        let used_index = self
            .dma
            .read_u16(self.layout.used + USED_IDX)
            .ok_or_else(dma_error)?;
        if used_index == self.used_index {
            return Ok(None);
        }
        // Order the used-index observation before the element reads; on x86
        // loads are already ordered, this is the virtio compiler barrier.
        fence(Ordering::SeqCst);
        let slot = usize::from(self.used_index % self.layout.size);
        let elem = self
            .layout
            .used
            .checked_add(USED_RING)
            .and_then(|offset| offset.checked_add(slot * 8))
            .ok_or_else(dma_error)?;
        let id = self.dma.read_u32(elem).ok_or_else(dma_error)?;
        let used_len = self.dma.read_u32(elem + 4).ok_or_else(dma_error)?;
        self.used_index = used_index;
        self.pending = false;
        if id != 0 {
            return Err(dma_error());
        }
        fence(Ordering::SeqCst);
        self.completed = Some(used_len);
        Ok(Some(used_len))
    }

    fn read_response(&mut self, out: &mut [u8]) -> Result<(), GpuError> {
        let Some(used_len) = self.completed.take() else {
            return Ok(());
        };
        let used_len = used_len as usize;
        if used_len > out.len() {
            return Err(GpuError::OversizedResponse {
                used: used_len,
                capacity: out.len(),
            });
        }
        self.dma
            .copy_out(self.layout.response, &mut out[..used_len])
            .ok_or_else(dma_error)
    }
}

/// Concrete kernel queue type.
pub(crate) type ModernGpuQueue = GpuQueueAdapter<DmaBuffer, ModernNotifier>;

fn dma_error() -> GpuError {
    transport_error()
}

fn transport_error() -> GpuError {
    GpuError::Device(ResponseError::Unspecified)
}

#[cfg(test)]
#[path = "queue/tests.rs"]
mod tests;
