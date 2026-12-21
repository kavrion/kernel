//! Dynamic character-device descriptor helpers.
//!
//! The descriptor layer stores the per-open driver object returned by
//! [`kernel_fs::char::CharDevice::open`]. For `/dev/dri/card0` that object is
//! `crate::drm::file::DrmFile`, which owns the GEM/framebuffer handle tables;
//! these helpers only route `ioctl` and `mmap` without knowing the driver.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;

use super::table::{FdObject, fd_object};

/// Route an ioctl to a block device descriptor (for example loop devices).
///
/// Returns `Ok(None)` for non-block descriptors so the caller can continue
/// with the terminal paths.
pub fn fd_block_ioctl(
    slot: usize,
    fd: u64,
    request: u32,
    arg: u64,
) -> KernelResult<Option<i64>> {
    const BLKROSET: u32 = 0x125d;
    const BLKROGET: u32 = 0x125e;
    const BLKRRPART: u32 = 0x125f;
    const BLKGETSIZE: u32 = 0x1260;
    const BLKFLSBUF: u32 = 0x1261;
    const BLKSSZGET: u32 = 0x1268;
    const BLKGETSIZE64: u32 = 0x8008_1272;
    const BLKPBSZGET: u32 = 0x127b;

    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let (device, size) = match &*entry {
        FdObject::File(file) => match file.inode().block_device() {
            Some(device) => (device, file.inode().size()),
            None => return Ok(None),
        },
        _ => return Ok(None),
    };
    drop(entry);
    let result = match request {
        BLKGETSIZE64 => match crate::syscall::user::write_user::<u64>(arg, size) {
            0 => Ok(0),
            _ => Err(KernelError::Abi(Errno::EFAULT)),
        },
        BLKGETSIZE => {
            let sectors = size / u64::from(kernel_fs::block::BLOCK_SIZE);
            match crate::syscall::user::write_user::<u64>(arg, sectors) {
                0 => Ok(0),
                _ => Err(KernelError::Abi(Errno::EFAULT)),
            }
        }
        BLKSSZGET | BLKPBSZGET => {
            match crate::syscall::user::write_user::<u32>(arg, device.block_size()) {
                0 => Ok(0),
                _ => Err(KernelError::Abi(Errno::EFAULT)),
            }
        }
        BLKROGET => {
            let read_only = i32::from(!device.is_writable());
            match crate::syscall::user::write_user::<i32>(arg, read_only) {
                0 => Ok(0),
                _ => Err(KernelError::Abi(Errno::EFAULT)),
            }
        }
        BLKROSET => Ok(0),
        BLKFLSBUF => device.flush().map(|()| 0),
        BLKRRPART => device.ioctl(request, arg),
        _ => device.ioctl(request, arg),
    };
    result.map(Some)
}

/// Route an ioctl to a dynamic character device.
///
/// Returns `Ok(None)` when `fd` is not a character descriptor, so the caller
/// can continue with the terminal paths. The descriptor object lock is
/// released before the driver runs; the driver validates `arg` as a user
/// pointer with the syscall copy helpers.
pub fn fd_char_ioctl(slot: usize, fd: u64, request: u32, arg: u64) -> KernelResult<Option<i64>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let device = match &*entry {
        FdObject::CharDevice(object) => Arc::clone(&object.device),
        _ => return Ok(None),
    };
    drop(entry);
    device.ioctl(request, arg).map(Some)
}

/// Ask a dynamic character device for a mapping behind `fd`.
///
/// Returns `Ok(None)` for descriptors that are not character devices and
/// `ENODEV` when the device exists but does not implement `mmap`. The caller
/// registers the mapping and builds the device VMA.
pub fn fd_char_mmap(
    slot: usize,
    fd: u64,
    offset: u64,
    length: u64,
) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    enum Target {
        Device(Arc<dyn kernel_fs::char::CharDevice>),
        DmaBuf(Arc<dyn super::dma_buf::DmaBufObject>),
    }
    let target = match &*entry {
        FdObject::CharDevice(object) => Target::Device(Arc::clone(&object.device)),
        FdObject::DmaBuf(dma_buf) => Target::DmaBuf(Arc::clone(dma_buf)),
        _ => return Ok(None),
    };
    drop(entry);
    let mapping = match target {
        Target::Device(device) => device.mmap(offset, length)?,
        Target::DmaBuf(dma_buf) => dma_buf.mmap(offset, length)?,
    };
    match mapping {
        Some(mapping) => Ok(Some(mapping)),
        None => Err(KernelError::Abi(Errno::ENODEV)),
    }
}

#[cfg(test)]
mod tests;
