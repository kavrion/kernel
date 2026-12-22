use super::*;
use kernel_core::KernelError;
use kernel_core::mem::PAGE_SIZE;
use kernel_drivers::driver::PortIo;
use kernel_drivers::virtio::{
    VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtqDesc, blk,
};
use kernel_drivers::virtio_pci::{LegacyVirtioPci, legacy};

#[test]
fn ring_layout_is_aligned_and_never_overlaps() {
    for size in [8u16, 16, 32, 64, 128, 256] {
        let layout = RingLayout::for_size(size).unwrap();
        let count = usize::from(size);

        assert_eq!(layout.descriptors, 0);
        assert_eq!(layout.available % VIRTQ_AVAIL_ALIGN, 0);
        assert_eq!(layout.used % PAGE_SIZE, 0);
        assert_eq!(layout.header % VIRTQ_DESC_ALIGN, 0);
        assert_eq!(layout.data % VIRTQ_DESC_ALIGN, 0);

        assert!(layout.available >= count * VIRTQ_DESC_ALIGN);
        assert!(layout.used >= layout.available + 6 + 2 * count);
        assert!(layout.header >= layout.used + 6 + 8 * count);
        assert!(layout.data >= layout.header + REQUEST_HEADER_BYTES as usize);
        assert!(layout.status >= layout.data + MAX_REQUEST_BYTES);
        assert_eq!(layout.end, layout.status + 1);
        assert!(layout.end <= DMA_FRAMES * PAGE_SIZE);
    }
}

#[test]
fn ring_layout_matches_the_fixed_offsets() {
    let small = RingLayout::for_size(8).unwrap();
    assert_eq!(small.available, 128);
    assert_eq!(small.used, 4096);
    assert_eq!(small.header, 4176);
    assert_eq!(small.data, 4192);
    assert_eq!(small.status, 8288);
    assert_eq!(small.end, 8289);

    let medium = RingLayout::for_size(128).unwrap();
    assert_eq!(medium.available, 2048);
    assert_eq!(medium.used, 4096);
    assert_eq!(medium.header, 5136);
    assert_eq!(medium.data, 5152);
    assert_eq!(medium.status, 9248);
    assert_eq!(medium.end, 9249);

    let large = RingLayout::for_size(256).unwrap();
    assert_eq!(large.available, 4096);
    assert_eq!(large.used, 8192);
    assert_eq!(large.header, 10256);
    assert_eq!(large.data, 10272);
    assert_eq!(large.status, 14368);
    assert_eq!(large.end, 14369);
}

#[test]
fn ring_layout_rejects_invalid_sizes() {
    for size in [0u16, 1, 2, 4, 7, 9, 127, 512, 1024] {
        assert!(RingLayout::for_size(size).is_none(), "size {size}");
    }
}

#[test]
fn queue_size_selection_requires_a_supported_power_of_two() {
    assert_eq!(choose_queue_size(0), None);
    assert_eq!(choose_queue_size(7), None);
    assert_eq!(choose_queue_size(8), Some(8));
    assert_eq!(choose_queue_size(15), None);
    assert_eq!(choose_queue_size(16), Some(16));
    assert_eq!(choose_queue_size(100), None);
    assert_eq!(choose_queue_size(127), None);
    assert_eq!(choose_queue_size(128), Some(128));
    assert_eq!(choose_queue_size(256), Some(256));
    assert_eq!(choose_queue_size(512), None);
    assert_eq!(choose_queue_size(32_768), None);
}

#[test]
fn descriptor_chain_flags_follow_the_request_direction() {
    assert_eq!(DESC_HEADER_FLAGS, VIRTQ_DESC_F_NEXT);
    assert_eq!(DESC_STATUS_FLAGS, VIRTQ_DESC_F_WRITE);
    assert_eq!(
        data_descriptor_flags(true),
        VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
    );
    assert_eq!(data_descriptor_flags(false), VIRTQ_DESC_F_NEXT);

    let header = VirtqDesc::new(0x1000, REQUEST_HEADER_BYTES, DESC_HEADER_FLAGS, 1);
    let data = VirtqDesc::new(0x2000, 512, data_descriptor_flags(true), 2);
    let status = VirtqDesc::new(0x3000, 1, DESC_STATUS_FLAGS, 0);

    assert!(header.has_next());
    assert_eq!(header.next, 1);
    assert!(data.has_next() && data.is_write());
    assert_eq!(data.next, 2);
    assert!(!status.has_next() && status.is_write());
    assert_eq!(status.next, 0);
}

#[test]
fn avail_index_wraps_and_indexes_the_ring() {
    assert_eq!(avail_slot(0, 8), 0);
    assert_eq!(avail_slot(7, 8), 7);
    assert_eq!(avail_slot(8, 8), 0);
    assert_eq!(avail_slot(0xffff, 128), 127);
    assert_eq!(avail_slot(0xffff, 256), 255);
    assert_eq!(next_avail(0), 1);
    assert_eq!(next_avail(41), 42);
    assert_eq!(next_avail(0xffff), 0);
}

#[test]
fn request_size_and_range_are_validated() {
    assert_eq!(validate_request(2048, 0, 512), Ok(()));
    assert_eq!(validate_request(2048, 2047, 512), Ok(()));
    assert_eq!(validate_request(2048, 0, 4096), Ok(()));
    assert_eq!(
        validate_request(2048, 0, 0),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, 0, 500),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, 0, 512 + 1),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, 0, MAX_REQUEST_BYTES + SECTOR_SIZE),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, 2048, 512),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, 2041, 4096),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        validate_request(2048, u64::MAX, 512),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn completion_status_maps_to_kernel_errors() {
    assert_eq!(completion_result(blk::STATUS_OK), Ok(()));
    assert_eq!(completion_result(blk::STATUS_IOERR), Err(KernelError::Io));
    assert_eq!(
        completion_result(blk::STATUS_UNSUPP),
        Err(KernelError::NotSupported)
    );
    assert_eq!(completion_result(0xff), Err(KernelError::Corrupted));
}

/// Port backend that only serves the two capacity dwords.
struct CapacityPorts {
    low: u32,
    high: u32,
}

impl PortIo for CapacityPorts {
    fn inb(&mut self, _port: u16) -> u8 {
        0
    }

    fn inw(&mut self, _port: u16) -> u16 {
        0
    }

    fn inl(&mut self, port: u16) -> u32 {
        if port == 0x1000 + legacy::DEVICE_CONFIG {
            self.low
        } else if port == 0x1000 + legacy::DEVICE_CONFIG + 4 {
            self.high
        } else {
            0
        }
    }

    fn outb(&mut self, _port: u16, _value: u8) {}

    fn outw(&mut self, _port: u16, _value: u16) {}

    fn outl(&mut self, _port: u16, _value: u32) {}
}

#[test]
fn capacity_is_parsed_as_a_little_endian_u64() {
    let ports = CapacityPorts {
        low: 0x1234_5678,
        high: 0x0000_0001,
    };
    let mut transport = LegacyVirtioPci::new(0x1000, ports);
    let capacity = transport.read_capacity_sectors();
    assert_eq!(capacity, 0x0000_0001_1234_5678);
    assert_eq!(validate_request(capacity, capacity - 1, 512), Ok(()));
}

#[test]
fn driver_requests_flush_and_modern_version() {
    let features = modern_driver_features();
    assert_eq!(
        features & virtio_feature::VERSION_1,
        virtio_feature::VERSION_1
    );
    assert_eq!(features & u64::from(blk::F_FLUSH), u64::from(blk::F_FLUSH));
}

#[test]
fn flush_without_a_device_is_not_found() {
    assert_eq!(flush(0), Err(KernelError::NotFound));
}

#[test]
fn flush_request_frame_has_no_data_descriptor() {
    // Header chains directly to the status byte at descriptor 2.
    let header = VirtqDesc::new(0x1000, REQUEST_HEADER_BYTES, DESC_HEADER_FLAGS, 2);
    let status = VirtqDesc::new(0x3000, 1, DESC_STATUS_FLAGS, 0);
    assert!(header.has_next());
    assert_eq!(header.next, 2);
    assert!(!status.has_next());
    assert!(status.is_write());
    assert_eq!(blk::REQ_FLUSH, 4);
}
