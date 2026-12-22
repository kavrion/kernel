use super::*;
use core::mem::{offset_of, size_of};

#[test]
fn net_protocol_constants_match_the_legacy_contract() {
    assert_eq!(net::PCI_VENDOR_ID, 0x1af4);
    assert_eq!(net::PCI_DEVICE_ID_LEGACY, 0x1000);
    assert_eq!(net::PCI_DEVICE_ID_MODERN, 0x1041);
    assert_eq!(net::PCI_SUBSYSTEM_ID, 1);
    assert_eq!(net::VIRTIO_NET_HDR_SIZE, 10);
    assert_eq!(net::MTU, 1500);
    assert_eq!(net::ETHERNET_HEADER_SIZE, 14);
    assert_eq!(net::MAX_FRAME_SIZE, 1514);
    assert_eq!(net::MAC_OFFSET, 0);
    assert_eq!(net::MAC_SIZE, 6);
    assert_eq!(net::F_MAC, 1 << 5);
}

#[test]
fn net_header_is_ten_little_endian_bytes() {
    assert_eq!(size_of::<NetHeader>(), net::VIRTIO_NET_HDR_SIZE);
    assert_eq!(offset_of!(NetHeader, flags), 0);
    assert_eq!(offset_of!(NetHeader, gso_type), 1);
    assert_eq!(offset_of!(NetHeader, hdr_len), 2);
    assert_eq!(offset_of!(NetHeader, gso_size), 4);
    assert_eq!(offset_of!(NetHeader, csum_start), 6);
    assert_eq!(offset_of!(NetHeader, csum_offset), 8);
    assert_eq!(NetHeader::ZERO.to_bytes(), [0u8; 10]);

    let header = NetHeader {
        flags: 0x11,
        gso_type: 0x22,
        hdr_len: 0x3344,
        gso_size: 0x5566,
        csum_start: 0x7788,
        csum_offset: 0x99aa,
    };
    assert_eq!(
        header.to_bytes(),
        [0x11, 0x22, 0x44, 0x33, 0x66, 0x55, 0x88, 0x77, 0xaa, 0x99]
    );
}

#[test]
fn mac_is_assembled_from_the_low_config_dwords() {
    let low = u32::from_le_bytes([0x02, 0x00, 0x5e, 0x10]);
    let high = u32::from_le_bytes([0x00, 0x01, 0xaa, 0xbb]);
    let mac = mac_from_config(low, high);
    assert_eq!(mac.octets(), [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);

    let mut out = [0u8; 17];
    format_mac(mac, &mut out);
    assert_eq!(out, *b"02:00:5e:10:00:01");

    format_mac(MacAddr::ZERO, &mut out);
    assert_eq!(out, *b"00:00:00:00:00:00");

    format_mac(MacAddr::BROADCAST, &mut out);
    assert_eq!(out, *b"ff:ff:ff:ff:ff:ff");
}

#[test]
fn ring_layout_is_aligned_and_never_overlaps() {
    for size in [8u16, 16, 32, 64, 128, 256] {
        let layout = RingLayout::for_size(size).unwrap();
        let count = usize::from(size);
        let avail_bytes = 6 + 2 * count;
        let used_bytes = 6 + USED_ELEM_BYTES * count;

        assert_eq!(layout.descriptors, 0);
        assert_eq!(layout.available % VIRTQ_AVAIL_ALIGN, 0);
        assert_eq!(layout.used % PAGE_SIZE, 0);
        assert_eq!(layout.data % VIRTQ_DESC_ALIGN, 0);

        assert!(layout.available >= count * VIRTQ_DESC_ALIGN);
        assert!(layout.used >= layout.available + avail_bytes);
        assert!(layout.data >= layout.used + used_bytes);
        assert_eq!(layout.end, layout.data + DATA_BUFFER_BYTES);
        assert!(layout.end <= DMA_FRAMES * PAGE_SIZE);
    }
}

#[test]
fn ring_layout_matches_the_fixed_offsets() {
    let small = RingLayout::for_size(8).unwrap();
    assert_eq!(small.available, 128);
    assert_eq!(small.used, 4096);
    assert_eq!(small.data, 4176);
    assert_eq!(small.end, 6224);

    let medium = RingLayout::for_size(128).unwrap();
    assert_eq!(medium.available, 2048);
    assert_eq!(medium.used, 4096);
    assert_eq!(medium.data, 5136);
    assert_eq!(medium.end, 7184);

    let large = RingLayout::for_size(256).unwrap();
    assert_eq!(large.available, 4096);
    assert_eq!(large.used, 8192);
    assert_eq!(large.data, 10256);
    assert_eq!(large.end, 12304);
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
fn frame_lengths_are_bounded_by_the_mtu() {
    assert!(!valid_frame_len(0));
    assert!(valid_frame_len(1));
    assert!(valid_frame_len(net::MTU));
    assert!(valid_frame_len(net::MAX_FRAME_SIZE));
    assert!(!valid_frame_len(net::MAX_FRAME_SIZE + 1));
    assert!(!valid_frame_len(DATA_BUFFER_BYTES));

    assert_eq!(tx_descriptor_len(0, net::VIRTIO_NET_HDR_SIZE), None);
    assert_eq!(
        tx_descriptor_len(net::MAX_FRAME_SIZE + 1, net::VIRTIO_NET_HDR_SIZE),
        None
    );
    assert_eq!(
        tx_descriptor_len(net::MAX_FRAME_SIZE, net::VIRTIO_NET_HDR_SIZE),
        Some(1524)
    );
    assert_eq!(
        tx_descriptor_len(net::MAX_FRAME_SIZE, net::VIRTIO_NET_HDR_SIZE),
        Some((net::VIRTIO_NET_HDR_SIZE + net::MAX_FRAME_SIZE) as u32)
    );
}

#[test]
fn used_lengths_are_validated_before_copying_the_frame() {
    assert_eq!(frame_len_from_used(0, net::VIRTIO_NET_HDR_SIZE), None);
    assert_eq!(frame_len_from_used(9, net::VIRTIO_NET_HDR_SIZE), None);
    assert_eq!(frame_len_from_used(10, net::VIRTIO_NET_HDR_SIZE), Some(0));
    assert_eq!(
        frame_len_from_used(1524, net::VIRTIO_NET_HDR_SIZE),
        Some(1514)
    );
    assert_eq!(
        frame_len_from_used(2048, net::VIRTIO_NET_HDR_SIZE),
        Some(2038)
    );
    assert_eq!(frame_len_from_used(2049, net::VIRTIO_NET_HDR_SIZE), None);
    assert_eq!(
        frame_len_from_used(u32::MAX, net::VIRTIO_NET_HDR_SIZE),
        None
    );
}

#[test]
fn ring_slots_wrap_with_the_queue_size() {
    assert_eq!(avail_slot(0, 8), 0);
    assert_eq!(avail_slot(7, 8), 7);
    assert_eq!(avail_slot(8, 8), 0);
    assert_eq!(avail_slot(0xffff, 256), 255);
    assert_eq!(used_slot(0, 8), 0);
    assert_eq!(used_slot(7, 8), 7);
    assert_eq!(used_slot(8, 8), 0);
    assert_eq!(used_slot(0xffff, 256), 255);
}

#[test]
fn descriptor_flags_follow_the_queue_direction() {
    assert_eq!(RX_DESC_FLAGS, VIRTQ_DESC_F_WRITE);
    assert_eq!(TX_DESC_FLAGS & VIRTQ_DESC_F_WRITE, 0);
    assert!(!VirtqDesc::new(0, 1, TX_DESC_FLAGS, 0).is_write());
    assert!(VirtqDesc::new(0, 1, RX_DESC_FLAGS, 0).is_write());
}
