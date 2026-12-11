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

use kernel_core::sync::SpinLock;
use kernel_drivers::virtio_gpu::{
    GpuError, GpuFormat, GpuQueue, MemEntry, Rect, ResourceSpec, ResponseError, VirtioGpu2D,
};
use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DriverVersion, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer, EncoderInfo, PageFlip,
    ResourceInfo, SetCrtcRequest,
};

use super::backend::{BackendKind, DrmBackend, DrmBackendOps};
use crate::virtio_gpu::ModernGpuQueue;

/// Virtio-gpu scanout used by the single CRTC.
const SCANOUT_ID: u32 = 0;

struct VirtioState<Q: GpuQueue + Send> {
    gpu: VirtioGpu2D<Q>,
    /// Dumb-buffer handle to live virtio-gpu resource id.
    resources: BTreeMap<u32, u32>,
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

    /// Create and attach the 2D resource for `handle` if it is not live.
    fn ensure_resource(
        state: &mut VirtioState<Q>,
        inner: &DrmBackend,
        handle: u32,
    ) -> Result<u32, DrmError> {
        if let Some(resource) = state.resources.get(&handle) {
            return Ok(*resource);
        }
        let (_width, height, pitch, base) = inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        if pitch == 0 || !pitch.is_multiple_of(GpuFormat::BYTES_PER_PIXEL) {
            return Err(DrmError::InvalidArgument);
        }
        // Virtio-gpu 2D resources have no explicit stride: the host derives it
        // from the resource width, so the resource is as wide as the aligned
        // dumb pitch. The visible rectangle is still the logical framebuffer.
        let resource_width = pitch / GpuFormat::BYTES_PER_PIXEL;
        let spec = ResourceSpec::new(resource_width, height, GpuFormat::B8G8R8X8Unorm)
            .map_err(Self::drm_error)?;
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
        state.resources.insert(handle, resource);
        Ok(resource)
    }

    /// Unref the resource associated with `handle`, if any.
    fn release_resource(state: &mut VirtioState<Q>, handle: u32) -> Result<(), DrmError> {
        let Some(resource) = state.resources.get(&handle).copied() else {
            return Ok(());
        };
        state
            .gpu
            .destroy_resource(resource)
            .map_err(Self::drm_error)?;
        state.resources.remove(&handle);
        Ok(())
    }

    /// Ensure the resource exists and bind it to the single scanout.
    fn program_scanout(&self, state: &mut VirtioState<Q>, fb_id: u32) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        let (width, height, _, _) = self.inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        let resource = Self::ensure_resource(state, &self.inner, handle)?;
        state
            .gpu
            .set_scanout(SCANOUT_ID, resource)
            .map_err(Self::drm_error)?;
        state
            .gpu
            .flush(resource, Rect::new(0, 0, width, height))
            .map_err(Self::drm_error)
    }

    /// Flush the full visible rectangle of a framebuffer.
    fn flush_fb(&self, state: &mut VirtioState<Q>, fb_id: u32) -> Result<(), DrmError> {
        let handle = self.inner.fb_handle(fb_id).ok_or(DrmError::NotFound)?;
        let (width, height, _, _) = self.inner.dumb_info(handle).ok_or(DrmError::NotFound)?;
        let resource = Self::ensure_resource(state, &self.inner, handle)?;
        state
            .gpu
            .flush(resource, Rect::new(0, 0, width, height))
            .map_err(Self::drm_error)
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

    fn set_master(&self, master: bool) {
        self.inner.set_master(master);
    }

    fn get_magic(&self) -> u32 {
        self.inner.get_magic()
    }

    fn auth_magic(&self, magic: u32) -> Result<(), DrmError> {
        self.inner.auth_magic(magic)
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
        let dumb = self.inner.create_dumb(request)?;
        let mut state = self.state.lock();
        if let Err(error) = Self::ensure_resource(&mut state, &self.inner, dumb.handle) {
            drop(state);
            let _ = self.inner.destroy_dumb(dumb.handle);
            return Err(error);
        }
        Ok(dumb)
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
        let fb = self.inner.add_fb2(request)?;
        let mut state = self.state.lock();
        if let Err(error) = Self::ensure_resource(&mut state, &self.inner, handle) {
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
        if let Err(error) = Self::ensure_resource(&mut state, &self.inner, handle) {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_drivers::virtio_gpu::MockGpu;
    use kernel_gfx::drm::{DRM_FORMAT_XRGB8888, KmsMode, MOCK_CONNECTOR_ID, MOCK_CRTC_ID};

    fn backend() -> VirtioGpuBackend<MockGpu> {
        let gpu = VirtioGpu2D::new(MockGpu::new(), 1).expect("mock gpu");
        VirtioGpuBackend::new(gpu, 1024, 768)
    }

    fn fb_request(handle: u32, width: u32, height: u32, pitch: u32) -> DrmModeFbCmd2 {
        DrmModeFbCmd2 {
            width,
            height,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [handle, 0, 0, 0],
            pitches: [pitch, 0, 0, 0],
            ..DrmModeFbCmd2::default()
        }
    }

    #[test]
    fn create_scanout_flip_and_destroy_use_the_device() {
        let device = backend();
        assert_eq!(device.kind(), BackendKind::VirtioGpu);

        let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
        assert_eq!(device.inner.dumb_count(), 1);
        assert_eq!(device.state.lock().gpu.queue().resource_count(), 1);

        let fb = device
            .add_fb2(fb_request(dumb.handle, 256, 128, dumb.pitch))
            .unwrap();
        let connectors = [MOCK_CONNECTOR_ID];
        let mode = KmsMode::new(256, 128, 60);
        let set = SetCrtcRequest::new(MOCK_CRTC_ID, fb, Some(mode), &connectors);
        device.set_crtc(&set).unwrap();
        let scanout = device.state.lock().gpu.scanout(SCANOUT_ID);
        assert!(scanout.is_some());
        assert_eq!(
            device.state.lock().gpu.queue().scanout_resource(SCANOUT_ID),
            scanout
        );

        device
            .page_flip(PageFlip::new(MOCK_CRTC_ID, fb, 0))
            .unwrap();

        let disable = SetCrtcRequest::new(MOCK_CRTC_ID, 0, None, &[]);
        device.set_crtc(&disable).unwrap();
        assert_eq!(device.state.lock().gpu.scanout(SCANOUT_ID), None);

        device.remove_fb(fb).unwrap();
        assert_eq!(device.state.lock().gpu.queue().resource_count(), 0);
        device.destroy_dumb(dumb.handle).unwrap();
        assert_eq!(device.inner.dumb_count(), 0);
    }

    #[test]
    fn add_fb_recreates_a_released_resource() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        let fb = device
            .add_fb2(fb_request(dumb.handle, 64, 64, dumb.pitch))
            .unwrap();
        device.remove_fb(fb).unwrap();
        assert_eq!(device.state.lock().gpu.queue().resource_count(), 0);

        let add = DrmModeFbCmd {
            width: 64,
            height: 64,
            pitch: dumb.pitch,
            bpp: 32,
            depth: 24,
            handle: dumb.handle,
            fb_id: 0,
        };
        let fb = device.add_fb(add).unwrap();
        assert_eq!(device.state.lock().gpu.queue().resource_count(), 1);
        device.remove_fb(fb).unwrap();
        device.destroy_dumb(dumb.handle).unwrap();
    }

    #[test]
    fn mapping_hooks_delegate_to_the_guest_frames() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
        let (base, length) = device.acquire_pages(dumb.handle, 32).unwrap();
        assert_eq!(length, 131_072);
        assert_ne!(base, 0);
        device.retain_pages(dumb.handle, 1);
        device.release_pages(dumb.handle, 33);
        device.mark_destroy_on_unmap(dumb.handle);
        device.destroy_dumb(dumb.handle).unwrap();
        assert_eq!(device.inner.dumb_count(), 0);
    }

    #[test]
    fn destroy_is_busy_while_mapped_or_scanned_out() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        let fb = device
            .add_fb2(fb_request(dumb.handle, 64, 64, dumb.pitch))
            .unwrap();
        assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));
        device.remove_fb(fb).unwrap();
        device.destroy_dumb(dumb.handle).unwrap();
    }

    #[test]
    fn error_mapping_is_stable() {
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Busy),
            DrmError::Busy
        );
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::NoFreeResource),
            DrmError::NoSpace
        );
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Timeout),
            DrmError::NotSupported
        );
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Device(ResponseError::OutOfMemory)),
            DrmError::OutOfMemory
        );
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::InvalidRect),
            DrmError::InvalidArgument
        );
        assert_eq!(
            VirtioGpuBackend::<MockGpu>::drm_error(GpuError::ResourceNotFound(7)),
            DrmError::NotFound
        );
    }
}
