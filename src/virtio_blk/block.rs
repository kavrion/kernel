//! Kernel block-layer adapter for the global virtio-blk driver.
//!
//! Both directions translate whole blocks into sector requests and split them
//! into chunks of at most [`MAX_BULK_REQUEST_BYTES`] (2048 sectors, 1 MiB).
//! The driver itself lowers the chunk size to the largest bulk DMA buffer it
//! could allocate (1 MiB down to 32 KiB) or 4 KiB as a last resort. The legacy device has no negotiated flush
//! feature, so the default no-op `flush` is used: requests complete
//! synchronously through the used ring and the host persists the image when
//! QEMU exits.

use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::BlockDevice;

use super::{MAX_BULK_REQUEST_BYTES, SECTOR_SIZE, flush, read_sectors, write_sectors};

/// Kernel block device backed by one initialized virtio-blk queue.
pub struct VirtioBlockDevice {
    index: usize,
}

impl VirtioBlockDevice {
    /// Bind to the `index`-th initialized virtio-blk disk.
    pub(crate) const fn new(index: usize) -> Self {
        Self { index }
    }
}

impl BlockDevice for VirtioBlockDevice {
    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(KernelError::InvalidArgument);
        }
        first
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(KernelError::InvalidArgument)?;

        let mut sector = first;
        for chunk in buf.chunks_mut(MAX_BULK_REQUEST_BYTES) {
            read_sectors(self.index, sector, chunk)?;
            let sectors = chunk.len() / SECTOR_SIZE;
            sector = sector
                .checked_add(sectors as u64)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn write_blocks(&self, first: u64, buf: &[u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(KernelError::InvalidArgument);
        }
        first
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(KernelError::InvalidArgument)?;

        let mut sector = first;
        for chunk in buf.chunks(MAX_BULK_REQUEST_BYTES) {
            write_sectors(self.index, sector, chunk)?;
            let sectors = chunk.len() / SECTOR_SIZE;
            sector = sector
                .checked_add(sectors as u64)
                .ok_or(KernelError::InvalidArgument)?;
        }
        Ok(())
    }

    fn flush(&self) -> KernelResult<()> {
        flush(self.index)
    }

    fn ioctl(&self, request: u32, _arg: u64) -> KernelResult<i64> {
        const BLKRRPART: u32 = 0x125f;
        match request {
            BLKRRPART => {
                super::reread_partitions(self.index)?;
                Ok(0)
            }
            _ => Err(KernelError::Abi(kernel_abi::Errno::ENOTTY)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_adapter_rejects_unaligned_and_overflowing_requests() {
        let device = VirtioBlockDevice::new(0);
        assert_eq!(
            device.read_blocks(0, &mut []),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            device.read_blocks(0, &mut [0u8; 513]),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            device.read_blocks(u64::MAX, &mut [0u8; 512]),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(device.block_size(), kernel_fs::block::BLOCK_SIZE);
    }

    #[test]
    fn block_adapter_is_writable_and_validates_before_the_device() {
        let device = VirtioBlockDevice::new(0);
        assert!(device.is_writable());
        assert_eq!(
            device.write_blocks(0, &[]),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            device.write_blocks(0, &[0u8; 513]),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            device.write_blocks(u64::MAX, &[0u8; 512]),
            Err(KernelError::InvalidArgument)
        );
        // No device was initialized in the host test binary.
        assert_eq!(
            device.write_blocks(0, &[0u8; 512]),
            Err(KernelError::NotFound)
        );
    }

    #[test]
    fn bulk_request_limit_is_larger_but_bounded() {
        use super::super::{MAX_REQUEST_BYTES, validate_request, validate_request_with_limit};

        let bulk = MAX_BULK_REQUEST_BYTES;
        assert_eq!(bulk, 2048 * SECTOR_SIZE);
        assert_eq!(
            validate_request(1024, 0, MAX_REQUEST_BYTES + SECTOR_SIZE),
            Err(KernelError::InvalidArgument)
        );
        let bulk_sectors = (MAX_BULK_REQUEST_BYTES / SECTOR_SIZE) as u64;
        assert_eq!(
            validate_request_with_limit(
                bulk_sectors,
                0,
                MAX_BULK_REQUEST_BYTES,
                MAX_BULK_REQUEST_BYTES
            ),
            Ok(())
        );
        assert_eq!(
            validate_request_with_limit(
                bulk_sectors,
                0,
                MAX_BULK_REQUEST_BYTES + SECTOR_SIZE,
                MAX_BULK_REQUEST_BYTES
            ),
            Err(KernelError::InvalidArgument)
        );
    }
}
