//! Per-open `/dev/dri/card0` state.
//!
//! Linux keeps GEM dumb-buffer handles and framebuffer ids per DRM file. The
//! kernel node stores the shared [`DrmBackend`] plus an ownership set; the
//! ioctl layer only accepts handles created through this descriptor, so two
//! processes cannot destroy each other's buffers. `dup`/`fork` share the same
//! [`DrmFile`] through the descriptor `Arc`, matching an open file
//! description.
//!
//! Closing the last descriptor makes a best-effort cleanup: framebuffers are
//! removed first, then every remaining dumb buffer is destroyed. A buffer
//! still referenced by a live user mapping is marked `destroy_on_unmap`
//! instead; the backend frees its frames when the last VMA goes away, so a
//! mapping keeps its pages valid after `close`.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::{CharDevice, DeviceMapping};
use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DriverVersion, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer, EncoderInfo, PageFlip,
    ResourceInfo, SetCrtcRequest,
};

use super::backend::DrmBackendOps;

/// Page size used by the dumb-buffer mmap offset convention.
const PAGE: u64 = kernel_core::mem::PAGE_SIZE as u64;

#[derive(Default)]
struct OwnedHandles {
    dumbs: BTreeSet<u32>,
    fbs: BTreeSet<u32>,
}

/// Registered devtmpfs node (`/dev/dri/card0`).
pub(crate) struct DrmNode {
    backend: Arc<dyn DrmBackendOps>,
}

impl DrmNode {
    pub(crate) fn new(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self { backend }
    }
}

impl CharDevice for DrmNode {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        Ok(Some(Arc::new(DrmFile::new(Arc::clone(&self.backend)))))
    }
}

/// Open DRM file description.
pub(crate) struct DrmFile {
    backend: Arc<dyn DrmBackendOps>,
    owned: SpinLock<OwnedHandles>,
}

impl DrmFile {
    pub(crate) fn new(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self {
            backend,
            owned: SpinLock::new(OwnedHandles::default()),
        }
    }

    pub(crate) fn version(&self) -> DriverVersion {
        self.backend.version()
    }

    pub(crate) fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        self.backend.get_cap(capability)
    }

    pub(crate) fn set_master(&self, master: bool) {
        self.backend.set_master(master);
    }

    pub(crate) fn get_magic(&self) -> u32 {
        self.backend.get_magic()
    }

    pub(crate) fn auth_magic(&self, magic: u32) -> Result<(), DrmError> {
        self.backend.auth_magic(magic)
    }

    pub(crate) fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo {
        self.backend.get_resources(fbs, crtcs, connectors, encoders)
    }

    pub(crate) fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError> {
        self.backend.get_crtc(crtc_id)
    }

    pub(crate) fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError> {
        self.backend.get_encoder(encoder_id)
    }

    pub(crate) fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError> {
        self.backend.get_connector(connector_id, encoders, modes)
    }

    pub(crate) fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        let mut owned = self.owned.lock();
        let dumb = self.backend.create_dumb(request)?;
        owned.dumbs.insert(dumb.handle);
        Ok(dumb)
    }

    pub(crate) fn map_dumb(&self, handle: u32) -> Result<u64, DrmError> {
        let owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.map_offset(handle)
    }

    pub(crate) fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.destroy_dumb(handle)?;
        owned.dumbs.remove(&handle);
        Ok(())
    }

    pub(crate) fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        let mut owned = self.owned.lock();
        if request.fb_id != 0 || !owned.dumbs.contains(&request.handles[0]) {
            return Err(DrmError::InvalidArgument);
        }
        let fb = self.backend.add_fb2(request)?;
        owned.fbs.insert(fb);
        Ok(fb)
    }

    pub(crate) fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        self.backend.get_fb2(fb_id)
    }

    pub(crate) fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        let mut owned = self.owned.lock();
        if request.fb_id != 0 || !owned.dumbs.contains(&request.handle) {
            return Err(DrmError::InvalidArgument);
        }
        let fb = self.backend.add_fb(request)?;
        owned.fbs.insert(fb);
        Ok(fb)
    }

    pub(crate) fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        self.backend.get_fb(fb_id)
    }

    pub(crate) fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.fbs.contains(&fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.remove_fb(fb_id)?;
        owned.fbs.remove(&fb_id);
        Ok(())
    }

    pub(crate) fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        let owned = self.owned.lock();
        if request.fb_id != 0 && !owned.fbs.contains(&request.fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.set_crtc(request)
    }

    pub(crate) fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        let owned = self.owned.lock();
        if !owned.fbs.contains(&flip.fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.page_flip(flip)
    }

    pub(crate) fn wait_vblank(
        &self,
        request: DrmWaitVblankRequest,
    ) -> Result<DrmWaitVblankReply, DrmError> {
        self.backend.wait_vblank(request)
    }

    /// Resolve a `MAP_DUMB` offset and acquire the pages for one VMA.
    ///
    /// `offset` is `handle << PAGE_SHIFT`; the legacy zero offset selects
    /// handle 1 for clients that hard-code the first dumb buffer. `length`
    /// must be page aligned and no larger than the buffer.
    pub(crate) fn mmap_mapping(
        &self,
        offset: u64,
        length: u64,
    ) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
        if length == 0 || !length.is_multiple_of(PAGE) {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        let handle = mmap_handle(offset).ok_or(KernelError::Abi(kernel_abi::Errno::EINVAL))?;
        let owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(KernelError::Abi(kernel_abi::Errno::ENOENT));
        }
        let pages = length / PAGE;
        let (base, _mapped_length) = self
            .backend
            .acquire_pages(handle, pages)
            .map_err(super::kernel_error)?;
        let mapping = DumbMapping::new(Arc::clone(&self.backend), handle, pages, base);
        Ok(Some(Arc::new(mapping) as Arc<dyn DeviceMapping>))
    }
}

/// Mapping object handed to the VMA registry for one dumb buffer.
pub(crate) struct DumbMapping {
    backend: Arc<dyn DrmBackendOps>,
    handle: u32,
    pages: u64,
    base: u64,
}

impl DumbMapping {
    pub(crate) fn new(backend: Arc<dyn DrmBackendOps>, handle: u32, pages: u64, base: u64) -> Self {
        Self {
            backend,
            handle,
            pages,
            base,
        }
    }
}

impl DeviceMapping for DumbMapping {
    fn len(&self) -> u64 {
        self.pages.saturating_mul(PAGE)
    }

    fn len_pages(&self) -> u64 {
        self.pages
    }

    fn page_physical(&self, index: u64) -> Option<u64> {
        if index >= self.pages {
            return None;
        }
        index
            .checked_mul(PAGE)
            .and_then(|offset| self.base.checked_add(offset))
    }

    fn retain(&self, _first_page: u64, pages: u64) {
        self.backend.retain_pages(self.handle, pages);
    }

    fn release(&self, _first_page: u64, pages: u64) {
        self.backend.release_pages(self.handle, pages);
    }
}

impl CharDevice for DrmFile {
    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        super::ioctl::dispatch(self, request, arg)
    }

    fn poll(&self, _events: i16) -> i16 {
        // Page flips are synchronous in F4.1 and there is no event queue.
        0
    }

    fn mmap(&self, offset: u64, length: u64) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
        self.mmap_mapping(offset, length)
    }
}

impl Drop for DrmFile {
    fn drop(&mut self) {
        let (dumbs, fbs) = {
            let mut owned = self.owned.lock();
            (
                core::mem::take(&mut owned.dumbs),
                core::mem::take(&mut owned.fbs),
            )
        };
        for fb in fbs {
            let _ = self.backend.remove_fb(fb);
        }
        for handle in dumbs {
            if self.backend.destroy_dumb(handle).is_err() {
                self.backend.mark_destroy_on_unmap(handle);
            }
        }
    }
}

/// Legacy handle encoded by a dumb-buffer mmap offset.
pub(crate) fn mmap_handle(offset: u64) -> Option<u32> {
    if offset == 0 {
        return Some(1);
    }
    let handle = offset / PAGE;
    if handle == 0 || handle > u64::from(u32::MAX) {
        return None;
    }
    u32::try_from(handle).ok()
}

#[cfg(test)]
mod tests {
    use super::super::backend::DrmBackend;
    use super::*;
    use kernel_abi::Errno;
    use kernel_gfx::drm::DumbBuffer;

    fn device() -> Arc<DrmBackend> {
        Arc::new(DrmBackend::new())
    }

    fn ops(backend: &Arc<DrmBackend>) -> Arc<dyn DrmBackendOps> {
        let cloned: Arc<dyn DrmBackendOps> = backend.clone();
        cloned
    }

    #[test]
    fn handles_are_owned_by_the_opening_file() {
        let backend = device();
        let first = DrmFile::new(ops(&backend));
        let second = DrmFile::new(ops(&backend));
        let dumb = first.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        assert_eq!(second.map_dumb(dumb.handle), Err(DrmError::NotFound));
        assert_eq!(second.destroy_dumb(dumb.handle), Err(DrmError::NotFound));
        assert_eq!(
            first.map_dumb(dumb.handle).unwrap(),
            u64::from(dumb.handle) * PAGE
        );
        first.destroy_dumb(dumb.handle).unwrap();
        assert_eq!(backend.dumb_count(), 0);
    }

    #[test]
    fn mmap_offsets_accept_handle_and_legacy_zero() {
        assert_eq!(mmap_handle(0), Some(1));
        assert_eq!(mmap_handle(PAGE), Some(1));
        assert_eq!(mmap_handle(3 * PAGE), Some(3));
        assert_eq!(mmap_handle(1), None);
        assert_eq!(mmap_handle(u64::MAX), None);

        let backend = device();
        let file = DrmFile::new(ops(&backend));
        let dumb = file.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        assert_eq!(file.map_dumb(dumb.handle).unwrap(), PAGE);

        let mapping = file.mmap_mapping(PAGE, dumb.size).unwrap().unwrap();
        assert_eq!(mapping.len_pages(), 4);
        assert_eq!(backend.mapping_pages(dumb.handle), Some(4));
        mapping.release(0, 4);
        assert_eq!(backend.mapping_pages(dumb.handle), Some(0));
        assert!(matches!(
            file.mmap_mapping(PAGE, dumb.size + 1),
            Err(KernelError::Abi(Errno::EINVAL))
        ));
        assert!(matches!(
            file.mmap_mapping(2 * PAGE, dumb.size),
            Err(KernelError::Abi(Errno::ENOENT))
        ));
    }

    #[test]
    fn closing_the_file_releases_mappings_after_unmap() {
        let backend = device();
        let file = DrmFile::new(ops(&backend));
        let dumb = file.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        let mapping = file.mmap_mapping(0, dumb.size).unwrap().unwrap();
        assert_eq!(backend.dumb_count(), 1);

        drop(file);
        // The VMA still owns the pages, so the buffer survives the close.
        assert_eq!(backend.dumb_count(), 1);
        mapping.release(0, 4);
        assert_eq!(backend.dumb_count(), 0);
        assert_eq!(backend.total_bytes(), 0);
    }

    #[test]
    fn framebuffer_handles_are_file_scoped() {
        let backend = device();
        let first = DrmFile::new(ops(&backend));
        let second = DrmFile::new(ops(&backend));
        let dumb = first.create_dumb(DumbBuffer::new(32, 32, 32)).unwrap();
        let add = DrmModeFbCmd2 {
            width: 32,
            height: 32,
            pixel_format: kernel_gfx::drm::DRM_FORMAT_XRGB8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..DrmModeFbCmd2::default()
        };
        let fb = first.add_fb2(add).unwrap();
        assert_eq!(second.remove_fb(fb), Err(DrmError::NotFound));
        let mode = kernel_gfx::drm::KmsMode::new(32, 32, 60);
        let connectors = [kernel_gfx::drm::MOCK_CONNECTOR_ID];
        let request =
            SetCrtcRequest::new(kernel_gfx::drm::MOCK_CRTC_ID, fb, Some(mode), &connectors);
        assert_eq!(second.set_crtc(&request), Err(DrmError::NotFound));
        first.set_crtc(&request).unwrap();
        first.remove_fb(fb).unwrap_err();
        // Clear scanout before removing the framebuffer.
        let disable = SetCrtcRequest::new(kernel_gfx::drm::MOCK_CRTC_ID, 0, None, &[]);
        first.set_crtc(&disable).unwrap();
        first.remove_fb(fb).unwrap();
        first.destroy_dumb(dumb.handle).unwrap();
    }
}
