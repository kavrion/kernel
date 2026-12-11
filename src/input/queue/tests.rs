//! Host tests for the virtio-input event-ring DMA adapter.

use super::*;
use kernel_drivers::virtio::{VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_WRITE};

const DMA_BASE: u64 = 0x20_0000;

/// In-memory DMA window with the same accessors as `DmaBuffer`.
struct MockDma {
    data: [u8; 4096],
    len: usize,
}

impl MockDma {
    fn new(len: usize) -> Self {
        Self {
            data: [0; 4096],
            len,
        }
    }

    fn write_bytes(&mut self, offset: usize, bytes: &[u8]) {
        self.data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn read_bytes(&self, offset: usize, bytes: &mut [u8]) {
        bytes.copy_from_slice(&self.data[offset..offset + bytes.len()]);
    }
}

impl EventDma for MockDma {
    fn len(&self) -> usize {
        self.len
    }

    fn phys(&self) -> u64 {
        DMA_BASE
    }

    fn read_u16(&self, offset: usize) -> Option<u16> {
        let end = offset.checked_add(2)?;
        if end > self.len {
            return None;
        }
        Some(u16::from_le_bytes([
            self.data[offset],
            self.data[offset + 1],
        ]))
    }

    fn read_u32(&self, offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        if end > self.len {
            return None;
        }
        Some(u32::from_le_bytes([
            self.data[offset],
            self.data[offset + 1],
            self.data[offset + 2],
            self.data[offset + 3],
        ]))
    }

    fn write_u16(&mut self, offset: usize, value: u16) -> Option<()> {
        let end = offset.checked_add(2)?;
        if end > self.len {
            return None;
        }
        self.data[offset..end].copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    fn write_u32(&mut self, offset: usize, value: u32) -> Option<()> {
        let end = offset.checked_add(4)?;
        if end > self.len {
            return None;
        }
        self.data[offset..end].copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()> {
        let end = offset.checked_add(data.len())?;
        if end > self.len {
            return None;
        }
        data.copy_from_slice(&self.data[offset..end]);
        Some(())
    }
}

#[derive(Default)]
struct MockNotify {
    count: u32,
}

impl QueueNotify for MockNotify {
    fn notify(&mut self) -> KernelResult<()> {
        self.count = self.count.saturating_add(1);
        Ok(())
    }
}

fn layout() -> RingLayout {
    RingLayout::for_size(8).expect("ring layout")
}

fn queue() -> InputQueue<MockDma, MockNotify> {
    let layout = layout();
    let dma = MockDma::new(layout.end);
    InputQueue::new(MockNotify::default(), dma, layout).expect("queue")
}

/// Publish one used-ring element the way a device would after filling a buffer.
fn complete_buffer(
    queue: &mut InputQueue<MockDma, MockNotify>,
    slot: usize,
    id: u16,
    len: u32,
    bytes: &[u8],
) {
    let layout = queue.layout;
    let buffer = layout.buffer(id).expect("buffer offset");
    queue.dma.write_bytes(buffer, bytes);
    let element = layout.used + USED_RING + slot * 8;
    queue.dma.write_u32(element, u32::from(id)).unwrap();
    queue.dma.write_u32(element + 4, len).unwrap();
    let idx = (slot + 1) as u16;
    queue.dma.write_u16(layout.used + USED_IDX, idx).unwrap();
}

#[test]
fn layout_is_aligned_and_fits_one_frame() {
    let layout = layout();
    let (descriptor, available, used, buffers, end) = layout.offsets();
    assert_eq!(descriptor, 0);
    assert!(available.is_multiple_of(VIRTQ_AVAIL_ALIGN));
    assert!(used.is_multiple_of(VIRTQ_USED_ALIGN));
    assert!(buffers.is_multiple_of(VIRTQ_DESC_ALIGN));
    assert_eq!(end, buffers + 8 * EVENT_BUFFER_BYTES);
    assert_eq!(layout.frames(), Some(1));
    assert_eq!(layout.descriptor_phys(DMA_BASE).unwrap(), DMA_BASE);
    assert!(layout.available_phys(DMA_BASE).unwrap() > DMA_BASE);
    assert!(layout.used_phys(DMA_BASE).unwrap() > DMA_BASE);
    assert_eq!(layout.buffer(8), None);
}

#[test]
fn queue_size_selection_is_power_of_two_and_bounded() {
    assert_eq!(choose_queue_size(0), None);
    assert_eq!(choose_queue_size(4), None);
    assert_eq!(choose_queue_size(8), Some(8));
    assert_eq!(choose_queue_size(12), Some(8));
    assert_eq!(choose_queue_size(16), Some(16));
    assert_eq!(choose_queue_size(4096), Some(16));
}

#[test]
fn publish_writes_descriptors_and_available_entries() {
    let layout = layout();
    let mut queue = queue();
    queue.publish_all().expect("publish");
    assert_eq!(queue.notify.count, 1);
    assert_eq!(queue.dma.read_u16(layout.available + AVAIL_IDX), Some(8));
    for index in 0..8u16 {
        let descriptor = layout.descriptor + usize::from(index) * VIRTQ_DESC_ALIGN;
        let addr = DMA_BASE + layout.buffer(index).unwrap() as u64;
        assert_eq!(queue.dma.read_u32(descriptor), Some(addr as u32));
        assert_eq!(
            queue.dma.read_u32(descriptor + 8),
            Some(EVENT_BUFFER_BYTES as u32)
        );
        assert_eq!(
            queue.dma.read_u16(descriptor + 12),
            Some(VIRTQ_DESC_F_WRITE)
        );
        let ring = layout.available + AVAIL_RING + usize::from(index) * 2;
        assert_eq!(queue.dma.read_u16(ring), Some(index));
    }
}

#[test]
fn completed_buffers_are_drained_in_order_and_recycled_once() {
    let mut queue = queue();
    queue.publish_all().expect("publish");

    let first = [1u8; 8];
    let second = [2u8; 16];
    complete_buffer(&mut queue, 0, 0, 8, &first);
    complete_buffer(&mut queue, 1, 1, 16, &second);

    let mut out = [0u8; 32];
    assert_eq!(queue.next_buffer(&mut out).unwrap(), Some(8));
    assert_eq!(&out[..8], &first);
    queue.recycle();
    assert_eq!(queue.next_buffer(&mut out).unwrap(), Some(16));
    assert_eq!(&out[..16], &second);
    queue.recycle();
    assert_eq!(queue.next_buffer(&mut out).unwrap(), None);

    // Recycling only marks the descriptors dirty; one flush notifies once.
    assert_eq!(queue.notify.count, 1);
    queue.flush().expect("flush");
    assert_eq!(queue.notify.count, 2);
    queue.flush().expect("idempotent flush");
    assert_eq!(queue.notify.count, 2);
    assert_eq!(
        queue.dma.read_u16(queue.layout.available + AVAIL_IDX),
        Some(10)
    );
}

#[test]
fn malformed_used_elements_are_rejected() {
    let mut queue = queue();
    queue.publish_all().expect("publish");

    // Descriptor id outside the ring.
    complete_buffer(&mut queue, 0, 0, 8, &[0u8; 8]);
    let element = queue.layout.used + USED_RING;
    queue.dma.write_u32(element, 99).unwrap();
    let mut out = [0u8; 32];
    assert_eq!(queue.next_buffer(&mut out), Err(VirtioInputError::NotReady));

    // Used length above the fixed buffer size.
    let mut queue = super::super::queue::InputQueue::new(
        MockNotify::default(),
        MockDma::new(layout().end),
        layout(),
    )
    .unwrap();
    queue.publish_all().expect("publish");
    complete_buffer(&mut queue, 0, 0, 128, &[0u8; 8]);
    assert_eq!(queue.next_buffer(&mut out), Err(VirtioInputError::NotReady));
}

#[test]
fn queue_rejects_short_dma_windows() {
    let layout = layout();
    let dma = MockDma::new(layout.end - 1);
    assert!(matches!(
        InputQueue::new(MockNotify::default(), dma, layout),
        Err(KernelError::NoMemory)
    ));
}
