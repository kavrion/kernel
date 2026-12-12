//! Host tests for the NVMe block adapter.
//!
//! The global controller slot stays empty in the host test binary, so valid
//! requests reach `NotFound` only after the adapter's alignment and range
//! validation has run.

use super::*;

fn block_device() -> NvmeBlockDevice {
    NvmeBlockDevice
}

#[test]
fn block_size_is_512_and_the_device_is_writable() {
    let device = block_device();
    assert_eq!(device.block_size(), 512);
    assert!(device.is_writable());
}

#[test]
fn empty_and_unaligned_requests_are_rejected_before_the_device() {
    let device = block_device();
    assert_eq!(
        device.read_blocks(0, &mut []),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        device.read_blocks(0, &mut [0u8; 513]),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        device.write_blocks(0, &[]),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        device.write_blocks(0, &[0u8; 1000]),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn overflowing_block_offsets_are_rejected() {
    let device = block_device();
    assert_eq!(
        device.read_blocks(u64::MAX, &mut [0u8; 512]),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        device.write_blocks(u64::MAX, &[0u8; 512]),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn valid_requests_report_missing_hardware() {
    let device = block_device();
    assert_eq!(
        device.read_blocks(0, &mut [0u8; 512]),
        Err(KernelError::NotFound)
    );
    assert_eq!(
        device.write_blocks(0, &[0u8; 512]),
        Err(KernelError::NotFound)
    );
    assert_eq!(device.flush(), Err(KernelError::NotFound));
}

#[test]
fn capacity_check_rejects_ranges_past_the_namespace() {
    assert_eq!(check_capacity(8, 0, 4096), Ok(()));
    assert_eq!(check_capacity(8, 512, 3584), Ok(()));
    assert_eq!(
        check_capacity(8, 512, 4096),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        check_capacity(8, 7 * 512, 1024),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        check_capacity(8, u64::MAX, 512),
        Err(KernelError::InvalidArgument)
    );
}
