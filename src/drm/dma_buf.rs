//! dma-buf backed by a DRM dumb/GEM object.
//!
//! `PRIME_HANDLE_TO_FD` creates one `DrmDmaBuf` per exported descriptor. It
//! holds an extra GEM reference and can map the same contiguous frame run as a
//! dumb-buffer VMA. Dropping the descriptor releases that reference, so the
//! object survives in the backend until every GEM handle, framebuffer, VMA and
//! dma-buf descriptor is gone.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;

use crate::fd::DmaBufObject;

use super::backend::DrmBackendOps;
use super::file::DumbMapping;

/// Size of one page.
const PAGE: u64 = kernel_core::mem::PAGE_SIZE as u64;

/// Stable identity of one backend instance shared by card0 and renderD128.
pub(super) fn backend_key_of(backend: &Arc<dyn DrmBackendOps>) -> usize {
    Arc::as_ptr(backend) as *const () as usize
}

/// dma-buf descriptor state for one exported GEM handle.
pub(crate) struct DrmDmaBuf {
    backend: Arc<dyn DrmBackendOps>,
    backend_key: usize,
    handle: u32,
    size: u64,
}

impl DrmDmaBuf {
    pub(super) fn new(
        backend: Arc<dyn DrmBackendOps>,
        backend_key: usize,
        handle: u32,
        size: u64,
    ) -> Self {
        Self {
            backend,
            backend_key,
            handle,
            size,
        }
    }
}

impl DmaBufObject for DrmDmaBuf {
    fn handle(&self) -> u32 {
        self.handle
    }

    fn backend_key(&self) -> usize {
        self.backend_key
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn mmap(&self, offset: u64, length: u64) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
        if offset != 0 || length == 0 || !length.is_multiple_of(PAGE) {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let pages = length / PAGE;
        let available = self.size.div_ceil(PAGE);
        if pages > available {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let (base, _mapped_length) = self
            .backend
            .acquire_pages(self.handle, pages)
            .map_err(super::kernel_error)?;
        let mapping = DumbMapping::new(Arc::clone(&self.backend), self.handle, pages, base);
        Ok(Some(Arc::new(mapping)))
    }
}

impl Drop for DrmDmaBuf {
    fn drop(&mut self) {
        let _ = self.backend.gem_release(self.handle);
    }
}
