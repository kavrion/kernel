//! dma-buf descriptors exported by DRM PRIME.
//!
//! A driver creates an [`DmaBufObject`] for a GEM handle and installs it with
//! [`fd_dma_buf_install`]. The descriptor keeps its own reference to the
//! backing object; closing the last descriptor drops the object and releases
//! the driver reference. Importers query the object with [`fd_dma_buf_get`]
//! and validate its owner before creating a GEM handle in their file.

use alloc::sync::Arc;

use kernel_core::KernelResult;
use kernel_fs::char::DeviceMapping;

use super::table::{FdObject, active_slot, fd_insert, fd_object};

/// Driver object behind a dma-buf file descriptor.
///
/// The object owns one reference to the underlying buffer until it is
/// dropped. `backend_key` identifies the DRM device instance that created it
/// so importers can reject buffers from another device.
pub trait DmaBufObject: Send + Sync {
    /// GEM handle of the exported object inside its owning device.
    fn handle(&self) -> u32;
    /// Stable identity of the owning device instance.
    fn backend_key(&self) -> usize;
    /// Buffer size in bytes.
    fn size(&self) -> u64;
    /// Acquire a device mapping for `offset`/`length` on this descriptor.
    fn mmap(&self, offset: u64, length: u64) -> KernelResult<Option<Arc<dyn DeviceMapping>>>;
}

/// Install `object` as a dma-buf descriptor in `slot`.
pub fn fd_dma_buf_install(
    slot: usize,
    object: Arc<dyn DmaBufObject>,
    cloexec: bool,
) -> KernelResult<u64> {
    fd_insert(slot, FdObject::DmaBuf(object), cloexec)
}

/// Install `object` in the descriptor table of the calling process.
pub(crate) fn fd_dma_buf_install_active(
    object: Arc<dyn DmaBufObject>,
    cloexec: bool,
) -> KernelResult<u64> {
    fd_dma_buf_install(active_slot(), object, cloexec)
}

/// Clone the dma-buf object behind `fd`, or `Ok(None)` for another descriptor.
///
/// A closed or out-of-range descriptor keeps the `EBADF` error from
/// [`fd_object`]. The descriptor object lock is released before returning.
pub fn fd_dma_buf_get(slot: usize, fd: u64) -> KernelResult<Option<Arc<dyn DmaBufObject>>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::DmaBuf(dma_buf) => Ok(Some(Arc::clone(dma_buf))),
        _ => Ok(None),
    }
}

/// Clone the dma-buf object behind `fd` of the calling process.
pub(crate) fn fd_dma_buf_get_active(fd: u64) -> KernelResult<Option<Arc<dyn DmaBufObject>>> {
    fd_dma_buf_get(active_slot(), fd)
}

/// Whether `fd` is a dma-buf descriptor.
pub fn fd_is_dma_buf(slot: usize, fd: u64) -> Option<bool> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    Some(matches!(&*entry, FdObject::DmaBuf(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::Errno;
    use kernel_core::KernelError;
    use kernel_fs::char::DeviceMapping;

    struct FakeDmaBuf {
        handle: u32,
        key: usize,
        size: u64,
        drops: Arc<core::sync::atomic::AtomicUsize>,
    }

    impl Drop for FakeDmaBuf {
        fn drop(&mut self) {
            self.drops
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    impl DmaBufObject for FakeDmaBuf {
        fn handle(&self) -> u32 {
            self.handle
        }
        fn backend_key(&self) -> usize {
            self.key
        }
        fn size(&self) -> u64 {
            self.size
        }
        fn mmap(&self, _offset: u64, _length: u64) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
            Ok(None)
        }
    }

    #[test]
    fn dma_buf_descriptor_lifetime_tracks_duplicates() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        super::super::fd_init(0).unwrap();
        let drops = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let object: Arc<dyn DmaBufObject> = Arc::new(FakeDmaBuf {
            handle: 7,
            key: 0x1234,
            size: 4096,
            drops: Arc::clone(&drops),
        });
        let fd = fd_dma_buf_install(0, object, true).unwrap();
        assert_eq!(fd_is_dma_buf(0, fd), Some(true));
        let cloned = fd_dma_buf_get(0, fd).unwrap().unwrap();
        assert_eq!(cloned.handle(), 7);
        assert_eq!(cloned.backend_key(), 0x1234);
        assert_eq!(cloned.size(), 4096);
        let dup = super::super::fd_dup(0, fd, 0).unwrap();
        super::super::fd_close(0, fd).unwrap();
        assert_eq!(drops.load(core::sync::atomic::Ordering::Relaxed), 0);
        super::super::fd_close(0, dup).unwrap();
        // `cloned` still holds one reference.
        assert_eq!(drops.load(core::sync::atomic::Ordering::Relaxed), 0);
        drop(cloned);
        assert_eq!(drops.load(core::sync::atomic::Ordering::Relaxed), 1);
        assert!(matches!(
            fd_dma_buf_get(0, fd),
            Err(KernelError::Abi(Errno::EBADF))
        ));
        super::super::fd_close_all(0);
        super::super::fd_init(0).unwrap();
    }
}
