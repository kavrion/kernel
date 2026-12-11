//! Host tests for the virtio-gpu control-queue DMA adapter.

use super::*;
use alloc::vec;
use alloc::vec::Vec;

struct MockDma {
    bytes: Vec<u8>,
    base: u64,
}

impl MockDma {
    fn new(len: usize) -> Self {
        Self {
            bytes: vec![0u8; len],
            base: 0x0000_0001_0000_0000,
        }
    }
}

impl GpuDma for MockDma {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn phys(&self) -> u64 {
        self.base
    }

    fn read_u16(&self, offset: usize) -> Option<u16> {
        let bytes = self.bytes.get(offset..offset + 2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn write_u16(&mut self, offset: usize, value: u16) -> Option<()> {
        let bytes = self.bytes.get_mut(offset..offset + 2)?;
        bytes.copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    fn write_u32(&mut self, offset: usize, value: u32) -> Option<()> {
        let bytes = self.bytes.get_mut(offset..offset + 4)?;
        bytes.copy_from_slice(&value.to_le_bytes());
        Some(())
    }

    fn read_u32(&self, offset: usize) -> Option<u32> {
        let bytes = self.bytes.get(offset..offset + 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn copy_in(&mut self, offset: usize, data: &[u8]) -> Option<()> {
        let end = offset.checked_add(data.len())?;
        self.bytes.get_mut(offset..end)?.copy_from_slice(data);
        Some(())
    }

    fn copy_out(&self, offset: usize, data: &mut [u8]) -> Option<()> {
        let end = offset.checked_add(data.len())?;
        data.copy_from_slice(self.bytes.get(offset..end)?);
        Some(())
    }
}

struct MockNotify {
    count: u32,
}

impl ControlQueueNotify for MockNotify {
    fn notify(&mut self) -> Result<(), GpuError> {
        self.count = self.count.saturating_add(1);
        Ok(())
    }
}

fn queue() -> GpuQueueAdapter<MockDma, MockNotify> {
    let layout = GpuRingLayout::for_size(8).unwrap();
    let frames = layout.frames().unwrap();
    GpuQueueAdapter::new(
        MockNotify { count: 0 },
        MockDma::new(frames * PAGE_SIZE),
        layout,
    )
    .unwrap()
}

fn complete(queue: &mut GpuQueueAdapter<MockDma, MockNotify>, used_len: u32) {
    let used = queue.layout.used;
    queue.dma.write_u16(used + USED_IDX, 1).unwrap();
    queue.dma.write_u32(used + USED_RING, 0).unwrap();
    queue.dma.write_u32(used + USED_RING + 4, used_len).unwrap();
}

#[test]
fn ring_layout_aligns_every_region() {
    for size in [8u16, 16, 64, 256, 1024] {
        let layout = GpuRingLayout::for_size(size).unwrap();
        let (descriptor, available, used, command, response, end, _) = layout.offsets();
        assert_eq!(descriptor % VIRTQ_DESC_ALIGN, 0);
        assert_eq!(available % VIRTQ_AVAIL_ALIGN, 0);
        assert_eq!(used % VIRTQ_USED_ALIGN, 0);
        assert_eq!(command % VIRTQ_DESC_ALIGN, 0);
        assert_eq!(response % VIRTQ_DESC_ALIGN, 0);
        assert!(descriptor < available);
        assert!(available < used);
        assert!(used < command);
        assert!(command < response);
        assert!(response < end);
        let frames = layout.frames().unwrap();
        assert!(end <= frames * PAGE_SIZE);
    }
    assert!(GpuRingLayout::for_size(0).is_none());
    assert!(GpuRingLayout::for_size(3).is_none());
}

#[test]
fn queue_size_selection_rounds_down() {
    assert_eq!(choose_queue_size(0), None);
    assert_eq!(choose_queue_size(4), None);
    assert_eq!(choose_queue_size(8), Some(8));
    assert_eq!(choose_queue_size(16), Some(16));
    assert_eq!(choose_queue_size(100), Some(64));
    assert_eq!(choose_queue_size(1024), Some(64));
}

#[test]
fn submit_publishes_descriptors_and_available_ring() {
    let mut queue = queue();
    let command = [0xab_u8; CTRL_HDR_SIZE];
    let mut response = [0u8; MAX_RESPONSE_BYTES];
    GpuQueue::submit(&mut queue, &command, &mut response).unwrap();
    assert_eq!(queue.notify.count, 1);
    assert!(queue.pending);

    let layout = queue.layout;
    let base = queue.dma.base;
    let desc0 = layout.descriptor;
    let desc1 = desc0 + VIRTQ_DESC_ALIGN;
    assert_eq!(
        queue.dma.read_u32(desc0).unwrap(),
        (base + layout.command as u64) as u32
    );
    assert_eq!(
        queue.dma.read_u32(desc0 + 8).unwrap() as usize,
        CTRL_HDR_SIZE
    );
    assert_eq!(queue.dma.read_u16(desc0 + 12).unwrap(), VIRTQ_DESC_F_NEXT);
    assert_eq!(queue.dma.read_u16(desc0 + 14).unwrap(), 1);

    assert_eq!(
        queue.dma.read_u32(desc1).unwrap(),
        (base + layout.response as u64) as u32
    );
    assert_eq!(
        queue.dma.read_u32(desc1 + 8).unwrap() as usize,
        MAX_RESPONSE_BYTES
    );
    assert_eq!(queue.dma.read_u16(desc1 + 12).unwrap(), VIRTQ_DESC_F_WRITE);
    assert_eq!(queue.dma.read_u16(desc1 + 14).unwrap(), 0);

    assert_eq!(queue.dma.read_u16(layout.available + AVAIL_IDX).unwrap(), 1);
    assert_eq!(
        queue.dma.read_u16(layout.available + AVAIL_RING).unwrap(),
        0
    );
    assert_eq!(queue.dma.bytes[layout.command], 0xab);
}

#[test]
fn busy_until_used_and_response_copy() {
    let mut queue = queue();
    let command = [0u8; CTRL_HDR_SIZE];
    let mut response = [0u8; MAX_RESPONSE_BYTES];
    GpuQueue::submit(&mut queue, &command, &mut response).unwrap();
    assert_eq!(
        GpuQueue::submit(&mut queue, &command, &mut response),
        Err(GpuError::Busy)
    );
    assert_eq!(GpuQueue::poll_used(&mut queue), Ok(None));

    complete(&mut queue, 24);
    assert_eq!(GpuQueue::poll_used(&mut queue), Ok(Some(24)));
    for index in 0..24usize {
        if let Some(byte) = queue.dma.bytes.get_mut(queue.layout.response + index) {
            *byte = index as u8;
        }
    }
    GpuQueue::read_response(&mut queue, &mut response).unwrap();
    assert_eq!(&response[..4], &[0, 1, 2, 3]);
    assert_eq!(GpuQueue::poll_used(&mut queue), Ok(None));
}

#[test]
fn oversized_response_is_rejected() {
    let mut queue = queue();
    let command = [0u8; CTRL_HDR_SIZE];
    let mut small = [0u8; 4];
    GpuQueue::submit(&mut queue, &command, &mut small).unwrap();
    complete(&mut queue, 24);
    assert_eq!(GpuQueue::poll_used(&mut queue), Ok(Some(24)));
    assert_eq!(
        GpuQueue::read_response(&mut queue, &mut small),
        Err(GpuError::OversizedResponse {
            used: 24,
            capacity: 4
        })
    );
}

#[test]
fn short_command_and_small_window_are_rejected() {
    let mut queue = queue();
    let mut response = [0u8; MAX_RESPONSE_BYTES];
    assert_eq!(
        GpuQueue::submit(&mut queue, &[0u8; 4], &mut response),
        Err(GpuError::TruncatedCommand {
            length: 4,
            minimum: CTRL_HDR_SIZE
        })
    );

    let layout = GpuRingLayout::for_size(8).unwrap();
    let short = GpuQueueAdapter::new(MockNotify { count: 0 }, MockDma::new(64), layout).err();
    assert_eq!(short, Some(KernelError::NoMemory));
}
