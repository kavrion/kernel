//! `DrmBackendOps` implementation over virtio-gpu 2D.
//!
//! The backend keeps the F4.1 memory bookkeeping (handles, framebuffers,
//! scanout state and contiguous guest frames) and adds a virtio-gpu resource
//! per dumb buffer:
//!
//! - `CREATE_DUMB` allocates the frame run and creates/attaches an
//!   `XRGB8888` 2D resource whose width is the 64-byte-aligned pitch divided
//!   by four;
//! - `ADDFB`/`SETCRTC` ensure the resource still exists, program scanout 0 and
//!   flush the visible rectangle;
//! - `PAGE_FLIP` flushes the framebuffer;
//! - `RMFB` releases the resource once no framebuffer references the handle;
//! - `DESTROY_DUMB` releases the resource before the guest frames are freed.
//!
//! `MAP_DUMB` and the VMA hooks stay identical to the memory backend: user
//! mappings point at the same contiguous frames the device reads through the
//! attached backing.
//!
//! Limits: one scanout, polling commands, tight 2D resources (the guest pitch
//! is `pitch / 4 * 4`, so widths that are not multiples of 16 display up to 15
//! padding pixels on the right), no 3D/virgl, no cursor queue and no IRQ.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_drivers::virtio_gpu::{
    GpuError, GpuFormat, GpuQueue, MemEntry, Rect, ResourceSpec, ResponseError, VirtioGpu2D,
};
use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DRM_MODE_DPMS_OFF, DriverVersion, DrmClipRect, DrmError,
    DrmModeFbCmd, DrmModeFbCmd2, DrmModeModeInfo, DrmModeSetPlane, DrmWaitVblankReply,
    DrmWaitVblankRequest, DumbBuffer, EncoderInfo, MOCK_CRTC_ID, PageFlip, ResourceInfo,
    SetCrtcRequest,
};

use super::backend::{AtomicProp, AtomicResult, BackendKind, DrmBackend, DrmBackendOps, PlaneInfo};
use crate::virtio_gpu::ModernGpuQueue;

/// Virtio-gpu scanout used by the single CRTC.
const SCANOUT_ID: u32 = 0;

#[derive(Clone, Copy)]
struct ResourceEntry {
    resource: u32,
    format: u32,
}

struct VirtioState<Q: GpuQueue + Send> {
    gpu: VirtioGpu2D<Q>,
    /// Dumb-buffer handle to live virtio-gpu resource and DRM pixel format.
    resources: BTreeMap<u32, ResourceEntry>,
}

/// DRM backend that programs a virtio-gpu 2D device.
pub(crate) struct VirtioGpuBackend<Q: GpuQueue + Send = ModernGpuQueue> {
    inner: DrmBackend,
    state: SpinLock<VirtioState<Q>>,
}

impl<Q: GpuQueue + Send> VirtioGpuBackend<Q> {
    /// Wrap a probed virtio-gpu driver.
    ///
    /// `width` and `height` are the native display geometry reported by
    /// `GET_DISPLAY_INFO` (or the documented fallback) and only affect the
    /// connector mode advertised by `GETCONNECTOR`.
    pub(crate) fn new(gpu: VirtioGpu2D<Q>, width: u32, height: u32) -> Self {
        let inner = DrmBackend::new();
        inner.set_default_mode(width, height);
        Self {
            inner,
            state: SpinLock::new(VirtioState {
                gpu,
                resources: BTreeMap::new(),
            }),
        }
    }

    /// Translate a virtio-gpu error into the DRM error vocabulary.
    fn drm_error(error: GpuError) -> DrmError {
        match error {
            GpuError::Busy => DrmError::Busy,
            GpuError::Timeout => DrmError::NotSupported,
            GpuError::NoFreeResource => DrmError::NoSpace,
            GpuError::ResourceNotFound(_) | GpuError::Device(ResponseError::InvalidResourceId) => {
                DrmError::NotFound
            }
            GpuError::Device(ResponseError::OutOfMemory) => DrmError::OutOfMemory,
            GpuError::Device(ResponseError::InvalidScanoutId | ResponseError::InvalidContextId) => {
                DrmError::NotFound
            }
            GpuError::Device(ResponseError::Unspecified | ResponseError::Unknown(_))
            | GpuError::TruncatedCommand { .. }
            | GpuError::TruncatedResponse { .. }
            | GpuError::OversizedResponse { .. }
            | GpuError::TruncatedPayload { .. }
            | GpuError::UnexpectedResponse { .. }
            | GpuError::MissingFence
            | GpuError::FenceMismatch { .. } => DrmError::NotSupported,
            GpuError::BufferTooSmall { .. }
            | GpuError::TooManyEntries { .. }
            | GpuError::InvalidPollLimit
            | GpuError::InvalidScanoutCount(_)
            | GpuError::InvalidScanout(_)
            | GpuError::AlreadyAttached(_)
            | GpuError::NotAttached(_)
            | GpuError::ZeroDimension
            | GpuError::DimensionOverflow
            | GpuError::PitchMismatch { .. }
            | GpuError::InvalidBacking { .. }
            | GpuError::BackingTooSmall { .. }
            | GpuError::InvalidRect
            | GpuError::InvalidOffset(_)
            | GpuError::TransferOutOfBounds
            | GpuError::Device(ResponseError::InvalidParameter) => DrmError::InvalidArgument,
        }
    }

    /// Create and attach the 2D resource for `handle` if it is not live for
    /// `format`, replacing a stale resource created for another format.
    fn ensure_resource(
        state: &mut VirtioState<Q>,
        inner: &DrmBackend,
        handle: u32,
        format: u32,
    ) -> Result<u32, DrmError> {
        if let Some(entry) = state.resources.get(&handle) {
            if entry.format == format {
                return Ok(entry.resource);
            }
            let old = entry.resource;
            state.resources.remove(&handle);
            let _ = state.gpu.destroy_resource(old);
        }
        let (_width, height, pitch, base) = inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        if pitch == 0 || !pitch.is_multiple_of(GpuFormat::BYTES_PER_PIXEL) {
            return Err(DrmError::InvalidArgument);
        }
        // Virtio-gpu 2D resources have no explicit stride: the host derives it
        // from the resource width, so the resource is as wide as the aligned
        // dumb pitch. The visible rectangle is still the logical framebuffer.
        let gpu_format = match format {
            kernel_gfx::drm::DRM_FORMAT_ARGB8888 => GpuFormat::B8G8R8A8Unorm,
            kernel_gfx::drm::DRM_FORMAT_XRGB8888 => GpuFormat::B8G8R8X8Unorm,
            _ => return Err(DrmError::InvalidArgument),
        };
        let resource_width = pitch / GpuFormat::BYTES_PER_PIXEL;
        let spec =
            ResourceSpec::new(resource_width, height, gpu_format).map_err(Self::drm_error)?;
        let length = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(DrmError::InvalidArgument)?;
        let length = u32::try_from(length).map_err(|_| DrmError::InvalidArgument)?;
        let entry = MemEntry::from_phys(kernel_core::mem::PhysAddr::new(base), length);

        let resource = state.gpu.create_resource(spec).map_err(Self::drm_error)?;
        if let Err(error) = state.gpu.attach_backing(resource, &[entry], pitch) {
            let _ = state.gpu.destroy_resource(resource);
            return Err(Self::drm_error(error));
        }
        state
            .resources
            .insert(handle, ResourceEntry { resource, format });
        Ok(resource)
    }

    /// Unref the resource associated with `handle`, if any.
    fn release_resource(state: &mut VirtioState<Q>, handle: u32) -> Result<(), DrmError> {
        let Some(entry) = state.resources.get(&handle).copied() else {
            return Ok(());
        };
        state
            .gpu
            .destroy_resource(entry.resource)
            .map_err(Self::drm_error)?;
        state.resources.remove(&handle);
        Ok(())
    }

    /// Ensure the resource exists and bind it to the single scanout.
    fn program_scanout(&self, state: &mut VirtioState<Q>, fb_id: u32) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        let format = self.inner.get_fb2(fb_id)?.pixel_format;
        let (width, height, _, _) = self.inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        let resource = Self::ensure_resource(state, &self.inner, handle, format)?;
        state
            .gpu
            .set_scanout(SCANOUT_ID, resource)
            .map_err(Self::drm_error)?;
        state
            .gpu
            .transfer_to_host(resource, Rect::new(0, 0, width, height), 0)
            .map_err(Self::drm_error)?;
        state
            .gpu
            .flush(resource, Rect::new(0, 0, width, height))
            .map_err(Self::drm_error)
    }

    /// Flush the full visible rectangle of a framebuffer.
    fn flush_fb(&self, state: &mut VirtioState<Q>, fb_id: u32) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        let format = self.inner.get_fb2(fb_id)?.pixel_format;
        let (width, height, _, _) = self.inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        let resource = Self::ensure_resource(state, &self.inner, handle, format)?;
        state
            .gpu
            .transfer_to_host(resource, Rect::new(0, 0, width, height), 0)
            .map_err(Self::drm_error)?;
        state
            .gpu
            .flush(resource, Rect::new(0, 0, width, height))
            .map_err(Self::drm_error)
    }

    /// Flush one sub-rectangle of a framebuffer (partial `DIRTYFB` damage).
    fn flush_rect(
        &self,
        state: &mut VirtioState<Q>,
        fb_id: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        let format = self.inner.get_fb2(fb_id)?.pixel_format;
        let (fb_width, fb_height, _, _) = self.inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        if x >= fb_width || y >= fb_height {
            return Ok(());
        }
        let w = width.min(fb_width - x);
        let h = height.min(fb_height - y);
        if w == 0 || h == 0 {
            return Ok(());
        }
        let resource = Self::ensure_resource(state, &self.inner, handle, format)?;
        let rect = Rect::new(x, y, w, h);
        state
            .gpu
            .transfer_to_host(resource, rect, 0)
            .map_err(Self::drm_error)?;
        state.gpu.flush(resource, rect).map_err(Self::drm_error)
    }

    /// Mirror the inner scanout state onto the virtio-gpu scanout.
    fn sync_scanout(&self) -> Result<(), DrmError> {
        let crtc = self.inner.get_crtc(MOCK_CRTC_ID)?;
        let mut state = self.state.lock();
        if crtc.fb_id != 0
            && crtc.mode.is_some()
            && self.inner.connector_dpms() != DRM_MODE_DPMS_OFF
        {
            self.program_scanout(&mut state, crtc.fb_id)
        } else {
            state
                .gpu
                .set_scanout(SCANOUT_ID, 0)
                .map_err(Self::drm_error)
        }
    }
}

impl<Q: GpuQueue + Send> DrmBackendOps for VirtioGpuBackend<Q> {
    fn kind(&self) -> BackendKind {
        BackendKind::VirtioGpu
    }

    fn version(&self) -> DriverVersion {
        self.inner.version()
    }

    fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        self.inner.get_cap(capability)
    }

    fn unique_id(&self) -> &'static str {
        self.inner.unique_id()
    }

    fn acquire_master(&self, owner: u64) -> Result<(), DrmError> {
        self.inner.acquire_master(owner)
    }

    fn release_master(&self, owner: u64) -> Result<(), DrmError> {
        self.inner.release_master(owner)
    }

    fn is_master(&self, owner: u64) -> bool {
        self.inner.is_master(owner)
    }

    fn revoke_master(&self) {
        self.inner.revoke_master();
    }

    fn connector_dpms(&self) -> u32 {
        self.inner.connector_dpms()
    }

    fn connector_edid(&self) -> Result<Vec<u8>, DrmError> {
        self.inner.connector_edid()
    }

    fn gamma_ramp(&self) -> Vec<u16> {
        self.inner.gamma_ramp()
    }

    fn set_gamma_ramp(&self, ramp: Vec<u16>) -> Result<(), DrmError> {
        self.inner.set_gamma_ramp(ramp)
    }

    fn get_magic(&self) -> u32 {
        self.inner.get_magic()
    }

    fn auth_magic(&self, owner: u64, magic: u32) -> Result<(), DrmError> {
        self.inner.auth_magic(owner, magic)
    }

    fn vblank_sequence(&self) -> u32 {
        self.inner.vblank_sequence()
    }

    fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo {
        self.inner.get_resources(fbs, crtcs, connectors, encoders)
    }

    fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError> {
        self.inner.get_crtc(crtc_id)
    }

    fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError> {
        self.inner.get_encoder(encoder_id)
    }

    fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError> {
        self.inner.get_connector(connector_id, encoders, modes)
    }

    fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        self.inner.create_dumb(request)
    }

    fn map_offset(&self, handle: u32) -> Result<u64, DrmError> {
        self.inner.map_offset(handle)
    }

    fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        self.inner.can_destroy_dumb(handle)?;
        {
            let mut state = self.state.lock();
            Self::release_resource(&mut state, handle)?;
        }
        self.inner.destroy_dumb(handle)
    }

    fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        let handle = request.handles[0];
        let format = request.pixel_format;
        let fb = self.inner.add_fb2(request)?;
        let mut state = self.state.lock();
        if let Err(error) = Self::ensure_resource(&mut state, &self.inner, handle, format) {
            drop(state);
            let _ = self.inner.remove_fb(fb);
            return Err(error);
        }
        Ok(fb)
    }

    fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        self.inner.get_fb2(fb_id)
    }

    fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        let handle = request.handle;
        let fb = self.inner.add_fb(request)?;
        let mut state = self.state.lock();
        if let Err(error) = Self::ensure_resource(
            &mut state,
            &self.inner,
            handle,
            kernel_gfx::drm::DRM_FORMAT_XRGB8888,
        ) {
            drop(state);
            let _ = self.inner.remove_fb(fb);
            return Err(error);
        }
        Ok(fb)
    }

    fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        self.inner.get_fb(fb_id)
    }

    fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        self.inner.remove_fb(fb_id)?;
        if !self.inner.fb_uses_handle(handle) {
            let mut state = self.state.lock();
            Self::release_resource(&mut state, handle)?;
        }
        Ok(())
    }

    fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        self.inner.set_crtc(request)?;
        let mut state = self.state.lock();
        let result = if request.fb_id == 0 {
            state
                .gpu
                .set_scanout(SCANOUT_ID, 0)
                .map_err(Self::drm_error)
        } else {
            self.program_scanout(&mut state, request.fb_id)
        };
        drop(state);
        if result.is_err() {
            let disable = SetCrtcRequest::new(request.crtc_id, 0, None, &[]);
            let _ = self.inner.set_crtc(&disable);
        }
        result
    }

    fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        self.inner.page_flip(flip)?;
        let mut state = self.state.lock();
        self.flush_fb(&mut state, flip.fb_id)
    }

    fn wait_vblank(&self, request: DrmWaitVblankRequest) -> Result<DrmWaitVblankReply, DrmError> {
        self.inner.wait_vblank(request)
    }

    fn acquire_pages(&self, handle: u32, pages: u64) -> Result<(u64, u64), DrmError> {
        self.inner.acquire_pages(handle, pages)
    }

    fn retain_pages(&self, handle: u32, pages: u64) {
        self.inner.retain_pages(handle, pages);
    }

    fn release_pages(&self, handle: u32, pages: u64) {
        if self.inner.release_would_free(handle, pages) {
            let mut state = self.state.lock();
            // Best effort: a broken device must not keep the frame run alive
            // forever. The session is already unusable if this fails.
            let _ = Self::release_resource(&mut state, handle);
        }
        self.inner.release_pages(handle, pages);
    }

    fn mark_destroy_on_unmap(&self, handle: u32) {
        self.inner.mark_destroy_on_unmap(handle);
    }

    fn gem_flink(&self, handle: u32) -> Result<u32, DrmError> {
        self.inner.gem_flink(handle)
    }

    fn gem_open_lookup(&self, name: u32) -> Result<(u32, u64), DrmError> {
        self.inner.gem_open_lookup(name)
    }

    fn gem_retain(&self, handle: u32) -> Result<u64, DrmError> {
        self.inner.gem_retain(handle)
    }

    fn gem_release(&self, handle: u32) -> Result<bool, DrmError> {
        let freed = self.inner.gem_release(handle)?;
        if freed {
            let mut state = self.state.lock();
            Self::release_resource(&mut state, handle)?;
        }
        Ok(freed)
    }

    fn object_properties(&self, obj_id: u32, obj_type: u32) -> Result<Vec<(u32, u64)>, DrmError> {
        self.inner.object_properties(obj_id, obj_type)
    }

    fn plane_info(&self, plane_id: u32) -> Result<PlaneInfo, DrmError> {
        self.inner.plane_info(plane_id)
    }

    fn create_blob(&self, data: Vec<u8>) -> Result<u32, DrmError> {
        self.inner.create_blob(data)
    }

    fn destroy_blob(&self, blob_id: u32) -> Result<(), DrmError> {
        self.inner.destroy_blob(blob_id)
    }

    fn get_blob(&self, blob_id: u32) -> Result<Vec<u8>, DrmError> {
        self.inner.get_blob(blob_id)
    }

    fn set_object_property(
        &self,
        obj_id: u32,
        obj_type: u32,
        prop_id: u32,
        value: u64,
    ) -> Result<(), DrmError> {
        self.inner
            .set_object_property(obj_id, obj_type, prop_id, value)?;
        self.sync_scanout()
    }

    fn dirty_fb(&self, fb_id: u32, flags: u32, clips: &[DrmClipRect]) -> Result<(), DrmError> {
        self.inner.dirty_fb(fb_id, flags, clips)?;
        if self.inner.connector_dpms() == DRM_MODE_DPMS_OFF {
            return Ok(());
        }
        let mut state = self.state.lock();
        if clips.is_empty() {
            return self.flush_fb(&mut state, fb_id);
        }
        let (fb_width, fb_height) = match self.inner.fb_handle(fb_id).and_then(|handle| {
            self.inner
                .dumb_info(handle)
                .map(|(width, height, _, _)| (width, height))
        }) {
            Some(size) => size,
            None => return Err(DrmError::NotFound),
        };
        for clip in clips {
            let x = clip.x1.max(0) as u32;
            let y = clip.y1.max(0) as u32;
            let x2 = clip.x2.max(0) as u32;
            let y2 = clip.y2.max(0) as u32;
            if x2 <= x || y2 <= y || x >= fb_width || y >= fb_height {
                continue;
            }
            self.flush_rect(
                &mut state,
                fb_id,
                x,
                y,
                x2.min(fb_width).saturating_sub(x),
                y2.min(fb_height).saturating_sub(y),
            )?;
        }
        Ok(())
    }

    fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        self.inner.set_plane(request)?;
        if request.plane_id == crate::drm::props::PRIMARY_PLANE_ID {
            self.sync_scanout()?;
        }
        Ok(())
    }

    fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
    ) -> Result<AtomicResult, DrmError> {
        let result = self.inner.atomic_commit(props, test_only)?;
        // Every applied active commit re-transfers the visible framebuffer,
        // even when it reuses the previous fb id: clients (Hyprland/GL) can
        // redraw into the same buffer and rely on the flip to flush it. A
        // disabling commit goes through `sync_scanout` to detach scanout.
        if !test_only
            && (result.changed || result.active || self.inner.connector_dpms() == DRM_MODE_DPMS_OFF)
        {
            self.sync_scanout()?;
        }
        Ok(result)
    }

    fn syncobj_create(&self, signaled: bool) -> Result<u32, DrmError> {
        self.inner.syncobj_create(signaled)
    }

    fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError> {
        self.inner.syncobj_destroy(handle)
    }

    fn syncobj_signal(&self, handle: u32, point: Option<u64>) -> Result<(), DrmError> {
        self.inner.syncobj_signal(handle, point)
    }

    fn syncobj_reset(&self, handle: u32) -> Result<(), DrmError> {
        self.inner.syncobj_reset(handle)
    }

    fn syncobj_point(&self, handle: u32) -> Result<u64, DrmError> {
        self.inner.syncobj_point(handle)
    }

    fn syncobj_transfer(
        &self,
        src_handle: u32,
        src_point: u64,
        dst_handle: u32,
        dst_point: u64,
    ) -> Result<(), DrmError> {
        self.inner
            .syncobj_transfer(src_handle, src_point, dst_handle, dst_point)
    }
}

#[cfg(test)]
mod tests;
