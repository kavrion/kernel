//! Per-open DRM state for `/dev/dri/card0` and `/dev/dri/renderD128`.
//!
//! Linux keeps GEM dumb-buffer handles, framebuffer ids, client caps, the
//! client name and the DRM event queue per DRM file description. The kernel
//! node stores the shared backend plus an ownership set; the ioctl layer only
//! accepts handles created through this descriptor, so two processes cannot
//! destroy each other's buffers. `dup`/`fork` share the same [`DrmFile`]
//! through the descriptor `Arc`, matching an open file description.
//!
//! Closing the last descriptor removes framebuffers and user blobs, drops the
//! file's GEM handle references and releases DRM master if this file held it.
//! A buffer still referenced by a live user mapping is marked
//! `destroy_on_unmap` instead; the backend frees its frames when the last VMA
//! goes away, so a mapping keeps its pages valid after `close`.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::{CharDevice, DeviceMapping};
use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DRM_EVENT_VBLANK_BYTES, DriverVersion, DrmError, DrmModeModeInfo,
    EncoderInfo, ResourceInfo, SetCrtcRequest,
};

use super::backend::DrmBackendOps;
use super::events::{EventQueue, read_events};

mod handles;
mod modeset;
#[cfg(test)]
mod tests;

/// Page size used by the dumb-buffer mmap offset convention.
const PAGE: u64 = kernel_core::mem::PAGE_SIZE as u64;

/// Next unique file id (1-based; zero is reserved for direct backend adapters).
static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_file_id() -> u64 {
    let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 { 1 } else { id }
}

#[derive(Default)]
struct OwnedHandles {
    dumbs: BTreeSet<u32>,
    fbs: BTreeSet<u32>,
    /// Framebuffers closed with `MODE_CLOSEFB` while still used by scanout.
    closing_fbs: BTreeSet<u32>,
    blobs: BTreeSet<u32>,
    syncobjs: BTreeSet<u32>,
}

#[derive(Clone, Copy)]
struct ClientState {
    universal_planes: bool,
    atomic: bool,
    aspect_ratio: bool,
    name: [u8; kernel_gfx::drm::DRM_CLIENT_NAME_MAX_LEN],
    name_len: usize,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            universal_planes: false,
            atomic: false,
            aspect_ratio: false,
            name: [0u8; kernel_gfx::drm::DRM_CLIENT_NAME_MAX_LEN],
            name_len: 0,
        }
    }
}

/// Registered devtmpfs node (`/dev/dri/card0` or `/dev/dri/renderD128`).
pub(crate) struct DrmNode {
    backend: Arc<dyn DrmBackendOps>,
    render: bool,
}

impl DrmNode {
    /// Primary KMS node (`card0`).
    pub(crate) fn new(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self {
            backend,
            render: false,
        }
    }

    /// Render node (`renderD128`): GEM/dumb operations only, never master.
    pub(crate) fn new_render(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self {
            backend,
            render: true,
        }
    }
}

impl CharDevice for DrmNode {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        let file = if self.render {
            DrmFile::new_render(Arc::clone(&self.backend))
        } else {
            DrmFile::new(Arc::clone(&self.backend))
        };
        Ok(Some(Arc::new(file)))
    }
}

/// Open DRM file description.
pub(crate) struct DrmFile {
    backend: Arc<dyn DrmBackendOps>,
    id: u64,
    render: bool,
    owned: SpinLock<OwnedHandles>,
    client: SpinLock<ClientState>,
    events: SpinLock<EventQueue>,
}

impl DrmFile {
    /// Open the primary node; the first opener becomes DRM master if free.
    pub(crate) fn new(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self::new_with_mode(backend, false)
    }

    /// Open a render node; render files never become DRM master.
    pub(crate) fn new_render(backend: Arc<dyn DrmBackendOps>) -> Self {
        Self::new_with_mode(backend, true)
    }

    fn new_with_mode(backend: Arc<dyn DrmBackendOps>, render: bool) -> Self {
        let id = allocate_file_id();
        if !render {
            // Linux grants master to the first opener of the primary node.
            let _ = backend.acquire_master(id);
        }
        Self {
            backend,
            id,
            render,
            owned: SpinLock::new(OwnedHandles::default()),
            client: SpinLock::new(ClientState::default()),
            events: SpinLock::new(EventQueue::new()),
        }
    }

    pub(crate) fn is_render(&self) -> bool {
        self.render
    }

    pub(crate) fn is_master(&self) -> bool {
        !self.render && self.backend.is_master(self.id)
    }

    /// Stable identity of the shared backend instance.
    pub(crate) fn backend_key(&self) -> usize {
        super::dma_buf::backend_key_of(&self.backend)
    }

    pub(crate) fn acquire_master(&self) -> Result<(), DrmError> {
        if self.render {
            return Err(DrmError::AccessDenied);
        }
        self.backend.acquire_master(self.id)
    }

    pub(crate) fn release_master(&self) -> Result<(), DrmError> {
        if self.render {
            return Err(DrmError::AccessDenied);
        }
        self.backend.release_master(self.id)
    }

    pub(crate) fn version(&self) -> DriverVersion {
        self.backend.version()
    }

    pub(crate) fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        self.backend.get_cap(capability)
    }

    pub(crate) fn unique_id(&self) -> &'static str {
        self.backend.unique_id()
    }

    pub(crate) fn get_magic(&self) -> u32 {
        self.backend.get_magic()
    }

    pub(crate) fn auth_magic(&self, magic: u32) -> Result<(), DrmError> {
        self.backend.auth_magic(self.id, magic)
    }

    /// Create a syncobj owned by this file.
    pub(crate) fn syncobj_create(&self, signaled: bool) -> Result<u32, DrmError> {
        let handle = self.backend.syncobj_create(signaled)?;
        self.owned.lock().syncobjs.insert(handle);
        Ok(handle)
    }

    /// Destroy a syncobj owned by this file.
    pub(crate) fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.syncobjs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.syncobj_destroy(handle)?;
        owned.syncobjs.remove(&handle);
        Ok(())
    }

    /// Raise a signal on a syncobj owned by this file.
    pub(crate) fn syncobj_signal(&self, handle: u32, point: Option<u64>) -> Result<(), DrmError> {
        if !self.owned.lock().syncobjs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.syncobj_signal(handle, point)
    }

    /// Reset a syncobj owned by this file.
    pub(crate) fn syncobj_reset(&self, handle: u32) -> Result<(), DrmError> {
        if !self.owned.lock().syncobjs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.syncobj_reset(handle)
    }

    /// Point of a syncobj owned by this file.
    pub(crate) fn syncobj_point(&self, handle: u32) -> Result<u64, DrmError> {
        if !self.owned.lock().syncobjs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.syncobj_point(handle)
    }

    /// Transfer a signaled point between two syncobjs owned by this file.
    pub(crate) fn syncobj_transfer(
        &self,
        src_handle: u32,
        src_point: u64,
        dst_handle: u32,
        dst_point: u64,
    ) -> Result<(), DrmError> {
        let owned = self.owned.lock();
        if !owned.syncobjs.contains(&src_handle) || !owned.syncobjs.contains(&dst_handle) {
            return Err(DrmError::NotFound);
        }
        drop(owned);
        self.backend
            .syncobj_transfer(src_handle, src_point, dst_handle, dst_point)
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

    pub(crate) fn read_events(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.len() < DRM_EVENT_VBLANK_BYTES {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        let mut queue = self.events.lock();
        let written = read_events(&mut queue, buffer);
        if written == 0 {
            return Err(KernelError::WouldBlock);
        }
        Ok(written)
    }

    pub(crate) fn poll_events(&self, events: i16) -> i16 {
        const POLLIN: i16 = 0x0001;
        if events & POLLIN != 0 && !self.events.lock().is_empty() {
            POLLIN
        } else {
            0
        }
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

    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        self.read_events(buffer)
    }

    fn poll(&self, events: i16) -> i16 {
        self.poll_events(events)
    }

    fn mmap(&self, offset: u64, length: u64) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
        self.mmap_mapping(offset, length)
    }
}

impl Drop for DrmFile {
    fn drop(&mut self) {
        let (dumbs, fbs, closing, blobs, syncobjs) = {
            let mut owned = self.owned.lock();
            (
                core::mem::take(&mut owned.dumbs),
                core::mem::take(&mut owned.fbs),
                core::mem::take(&mut owned.closing_fbs),
                core::mem::take(&mut owned.blobs),
                core::mem::take(&mut owned.syncobjs),
            )
        };
        for handle in syncobjs {
            let _ = self.backend.syncobj_destroy(handle);
        }
        for fb in fbs.into_iter().chain(closing) {
            if self.backend.remove_fb(fb).is_err() {
                // A closing file may still own the active scanout; disable
                // the CRTC and retry so framebuffers do not leak.
                let disable = SetCrtcRequest::new(kernel_gfx::drm::MOCK_CRTC_ID, 0, None, &[]);
                let _ = self.backend.set_crtc(&disable);
                let _ = self.backend.remove_fb(fb);
            }
        }
        for blob in blobs {
            let _ = self.backend.destroy_blob(blob);
        }
        for handle in dumbs {
            let _ = self.backend.gem_release(handle);
        }
        if !self.render && self.backend.is_master(self.id) {
            let _ = self.backend.release_master(self.id);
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
