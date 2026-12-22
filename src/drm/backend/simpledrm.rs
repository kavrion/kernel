//! Simple-framebuffer/GOP DRM backend for real UEFI hardware.
//!
//! When no virtio-gpu function is present, `/dev/dri/card0` falls back to the
//! firmware framebuffer left by the UEFI GOP. Dumb buffers stay in regular
//! memory and every modeset, page flip or atomic commit copies the visible
//! framebuffer (or the damaged clip rectangles for `DIRTYFB`) into the GOP
//! scanout through the framebuffer console's `FbMem` window. DPMS off blanks
//! the scanout; DPMS on reprograms it from the active framebuffer.
//!
//! The backend keeps the complete memory-backend semantics (GEM/PRIME,
//! properties, atomic checks, EDID, cursor state) and only adds the scanout
//! copy. On host builds the blit is a no-op because firmware memory does not
//! exist there.

use alloc::vec::Vec;

use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DriverVersion, DrmClipRect, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmModeSetPlane, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer,
    EncoderInfo, MOCK_CRTC_ID, PageFlip, ResourceInfo, SetCrtcRequest,
};

use super::super::props::PRIMARY_PLANE_ID;
use super::{AtomicProp, AtomicResult, BackendKind, DrmBackend, DrmBackendOps, PlaneInfo};
use kernel_gfx::drm::DRM_MODE_DPMS_OFF;

/// DRM backend that scans out through the firmware GOP framebuffer.
pub(crate) struct SimpleFramebufferBackend {
    inner: DrmBackend,
}

impl SimpleFramebufferBackend {
    /// Wrap the firmware framebuffer geometry advertised by the GOP.
    #[allow(dead_code)]
    pub(crate) fn new(width: u32, height: u32) -> Self {
        let inner = DrmBackend::new();
        inner.set_default_mode(width, height);
        Self { inner }
    }

    fn refresh_scanout(&self) -> Result<(), DrmError> {
        let crtc = self.inner.get_crtc(MOCK_CRTC_ID)?;
        if !crtc.is_enabled() || crtc.fb_id == 0 || crtc.mode.is_none() {
            return Ok(());
        }
        if self.inner.connector_dpms() == DRM_MODE_DPMS_OFF {
            let _ = crate::gfx::fbcon::blank();
            return Ok(());
        }
        let fb_id = crtc.fb_id;
        self.inner
            .with_fb_bytes(fb_id, |bytes, width, height, pitch, _format| {
                let _ = crate::gfx::fbcon::blit_rect(bytes, pitch, height, 0, 0, width, height);
            })?;
        Ok(())
    }

    fn refresh_clips(&self, fb_id: u32, clips: &[DrmClipRect]) -> Result<(), DrmError> {
        if clips.is_empty() {
            return self.refresh_scanout();
        }
        for clip in clips {
            let x = clip.x1.max(0) as u32;
            let y = clip.y1.max(0) as u32;
            let x2 = clip.x2.max(0) as u32;
            let y2 = clip.y2.max(0) as u32;
            if x2 <= x || y2 <= y {
                continue;
            }
            self.inner
                .with_fb_bytes(fb_id, |bytes, width, height, pitch, _format| {
                    let w = x2.min(width).saturating_sub(x);
                    let h = y2.min(height).saturating_sub(y);
                    if w != 0 && h != 0 {
                        let _ = crate::gfx::fbcon::blit_rect(bytes, pitch, height, x, y, w, h);
                    }
                })?;
        }
        Ok(())
    }
}

impl DrmBackendOps for SimpleFramebufferBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::SimpleFramebuffer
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
        self.inner.destroy_dumb(handle)
    }

    fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        self.inner.add_fb2(request)
    }

    fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        self.inner.get_fb2(fb_id)
    }

    fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        self.inner.add_fb(request)
    }

    fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        self.inner.get_fb(fb_id)
    }

    fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        self.inner.remove_fb(fb_id)
    }

    fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        self.inner.set_crtc(request)?;
        if request.fb_id == 0 {
            let _ = crate::gfx::fbcon::blank();
        }
        self.refresh_scanout()
    }

    fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        self.inner.page_flip(flip)?;
        self.refresh_scanout()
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
        self.inner.gem_release(handle)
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
        self.refresh_scanout()
    }

    fn dirty_fb(&self, fb_id: u32, flags: u32, clips: &[DrmClipRect]) -> Result<(), DrmError> {
        self.inner.dirty_fb(fb_id, flags, clips)?;
        self.refresh_clips(fb_id, clips)
    }

    fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        self.inner.set_plane(request)?;
        if request.plane_id == PRIMARY_PLANE_ID {
            self.refresh_scanout()?;
        }
        Ok(())
    }

    fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
    ) -> Result<AtomicResult, DrmError> {
        let result = self.inner.atomic_commit(props, test_only)?;
        if !test_only && (result.changed || result.active) {
            self.refresh_scanout()?;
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
