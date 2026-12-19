//! `DrmDevice` and `DrmBackendOps` adapters for the memory backend.

use alloc::vec::Vec;

use kernel_gfx::drm::{DrmClipRect, DrmModeSetPlane};

use super::atomic::{AtomicProp, AtomicResult};
use super::props::PlaneInfo;
use super::*;

/// `DrmDevice` adapter over the memory backend.
///
/// The trait is the kernel-gfx contract used by the F4.1 mock and the future
/// virtio-gpu backend. The kernel ioctl layer calls the inherent methods that
/// return `DrmError` directly; this implementation keeps the memory backend
/// drop-in compatible with `MockDrm` for host tests and the next driver.
impl DrmDevice for DrmBackend {
    fn version(&self) -> DriverVersion {
        DrmBackend::version(self)
    }

    fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        DrmBackend::get_cap(self, capability)
    }

    fn set_master(&mut self) -> Result<(), DrmError> {
        DrmBackend::acquire_master(self, 0)
    }

    fn drop_master(&mut self) -> Result<(), DrmError> {
        DrmBackend::release_master(self, 0)
    }

    fn get_magic(&self) -> u32 {
        DrmBackend::get_magic(self)
    }

    fn auth_magic(&mut self, magic: u32) -> Result<(), DrmError> {
        DrmBackend::auth_magic(self, 0, magic)
    }

    fn dumb_limits(&self) -> DumbLimits {
        self.limits
    }

    fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo {
        DrmBackend::get_resources(self, fbs, crtcs, connectors, encoders)
    }

    fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError> {
        DrmBackend::get_crtc(self, crtc_id)
    }

    fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError> {
        DrmBackend::get_encoder(self, encoder_id)
    }

    fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError> {
        DrmBackend::get_connector(self, connector_id, encoders, modes)
    }

    fn create_dumb(&mut self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        DrmBackend::create_dumb(self, request)
    }

    fn map_dumb(&mut self, handle: u32) -> Result<u64, DrmError> {
        DrmBackend::map_offset(self, handle)
    }

    fn destroy_dumb(&mut self, handle: u32) -> Result<(), DrmError> {
        DrmBackend::destroy_dumb(self, handle)
    }

    fn add_fb2(&mut self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        DrmBackend::add_fb2(self, request)
    }

    fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        DrmBackend::get_fb2(self, fb_id)
    }

    fn add_fb(&mut self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        DrmBackend::add_fb(self, request)
    }

    fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        DrmBackend::get_fb(self, fb_id)
    }

    fn remove_fb(&mut self, fb_id: u32) -> Result<(), DrmError> {
        DrmBackend::remove_fb(self, fb_id)
    }

    fn set_crtc(&mut self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        DrmBackend::set_crtc(self, request)
    }

    fn page_flip(&mut self, flip: PageFlip) -> Result<(), DrmError> {
        DrmBackend::page_flip(self, flip)
    }

    fn wait_vblank(
        &mut self,
        request: DrmWaitVblankRequest,
    ) -> Result<DrmWaitVblankReply, DrmError> {
        DrmBackend::wait_vblank(self, request)
    }
}

use super::ops::{BackendKind, DrmBackendOps};

impl DrmBackendOps for DrmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Memory
    }

    fn version(&self) -> DriverVersion {
        DrmBackend::version(self)
    }

    fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        DrmBackend::get_cap(self, capability)
    }

    fn unique_id(&self) -> &'static str {
        DrmBackend::unique_id(self)
    }

    fn acquire_master(&self, owner: u64) -> Result<(), DrmError> {
        DrmBackend::acquire_master(self, owner)
    }

    fn release_master(&self, owner: u64) -> Result<(), DrmError> {
        DrmBackend::release_master(self, owner)
    }

    fn is_master(&self, owner: u64) -> bool {
        DrmBackend::is_master(self, owner)
    }

    fn revoke_master(&self) {
        DrmBackend::revoke_master(self);
    }

    fn connector_dpms(&self) -> u32 {
        DrmBackend::connector_dpms(self)
    }

    fn connector_edid(&self) -> Result<Vec<u8>, DrmError> {
        DrmBackend::connector_edid(self)
    }

    fn gamma_ramp(&self) -> Vec<u16> {
        DrmBackend::gamma_ramp(self)
    }

    fn set_gamma_ramp(&self, ramp: Vec<u16>) -> Result<(), DrmError> {
        DrmBackend::set_gamma_ramp(self, ramp)
    }

    fn get_magic(&self) -> u32 {
        DrmBackend::get_magic(self)
    }

    fn auth_magic(&self, owner: u64, magic: u32) -> Result<(), DrmError> {
        DrmBackend::auth_magic(self, owner, magic)
    }

    fn vblank_sequence(&self) -> u32 {
        DrmBackend::vblank_sequence(self)
    }

    fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo {
        DrmBackend::get_resources(self, fbs, crtcs, connectors, encoders)
    }

    fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError> {
        DrmBackend::get_crtc(self, crtc_id)
    }

    fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError> {
        DrmBackend::get_encoder(self, encoder_id)
    }

    fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError> {
        DrmBackend::get_connector(self, connector_id, encoders, modes)
    }

    fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        DrmBackend::create_dumb(self, request)
    }

    fn map_offset(&self, handle: u32) -> Result<u64, DrmError> {
        DrmBackend::map_offset(self, handle)
    }

    fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        DrmBackend::destroy_dumb(self, handle)
    }

    fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        DrmBackend::add_fb2(self, request)
    }

    fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        DrmBackend::get_fb2(self, fb_id)
    }

    fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        DrmBackend::add_fb(self, request)
    }

    fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        DrmBackend::get_fb(self, fb_id)
    }

    fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        DrmBackend::remove_fb(self, fb_id)
    }

    fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        DrmBackend::set_crtc(self, request)
    }

    fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        DrmBackend::page_flip(self, flip)
    }

    fn wait_vblank(&self, request: DrmWaitVblankRequest) -> Result<DrmWaitVblankReply, DrmError> {
        DrmBackend::wait_vblank(self, request)
    }

    fn acquire_pages(&self, handle: u32, pages: u64) -> Result<(u64, u64), DrmError> {
        DrmBackend::acquire_pages(self, handle, pages)
    }

    fn retain_pages(&self, handle: u32, pages: u64) {
        DrmBackend::retain_pages(self, handle, pages);
    }

    fn release_pages(&self, handle: u32, pages: u64) {
        DrmBackend::release_pages(self, handle, pages);
    }

    fn mark_destroy_on_unmap(&self, handle: u32) {
        DrmBackend::mark_destroy_on_unmap(self, handle);
    }

    fn gem_flink(&self, handle: u32) -> Result<u32, DrmError> {
        DrmBackend::gem_flink(self, handle)
    }

    fn gem_open_lookup(&self, name: u32) -> Result<(u32, u64), DrmError> {
        DrmBackend::gem_open_lookup(self, name)
    }

    fn gem_retain(&self, handle: u32) -> Result<u64, DrmError> {
        DrmBackend::gem_retain(self, handle)
    }

    fn gem_release(&self, handle: u32) -> Result<bool, DrmError> {
        DrmBackend::gem_release(self, handle)
    }

    fn object_properties(&self, obj_id: u32, obj_type: u32) -> Result<Vec<(u32, u64)>, DrmError> {
        DrmBackend::object_properties(self, obj_id, obj_type)
    }

    fn plane_info(&self, plane_id: u32) -> Result<PlaneInfo, DrmError> {
        DrmBackend::plane_info(self, plane_id)
    }

    fn create_blob(&self, data: Vec<u8>) -> Result<u32, DrmError> {
        DrmBackend::create_blob(self, data)
    }

    fn destroy_blob(&self, blob_id: u32) -> Result<(), DrmError> {
        DrmBackend::destroy_blob(self, blob_id)
    }

    fn get_blob(&self, blob_id: u32) -> Result<Vec<u8>, DrmError> {
        DrmBackend::get_blob(self, blob_id)
    }

    fn set_object_property(
        &self,
        obj_id: u32,
        obj_type: u32,
        prop_id: u32,
        value: u64,
    ) -> Result<(), DrmError> {
        DrmBackend::set_object_property(self, obj_id, obj_type, prop_id, value)
    }

    fn dirty_fb(&self, fb_id: u32, flags: u32, clips: &[DrmClipRect]) -> Result<(), DrmError> {
        DrmBackend::dirty_fb(self, fb_id, flags, clips)
    }

    fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        DrmBackend::set_plane(self, request)
    }

    fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
    ) -> Result<AtomicResult, DrmError> {
        DrmBackend::atomic_commit(self, props, test_only)
    }

    fn syncobj_create(&self, signaled: bool) -> Result<u32, DrmError> {
        DrmBackend::syncobj_create(self, signaled)
    }

    fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError> {
        DrmBackend::syncobj_destroy(self, handle)
    }

    fn syncobj_signal(&self, handle: u32, point: Option<u64>) -> Result<(), DrmError> {
        DrmBackend::syncobj_signal(self, handle, point)
    }

    fn syncobj_reset(&self, handle: u32) -> Result<(), DrmError> {
        DrmBackend::syncobj_reset(self, handle)
    }

    fn syncobj_point(&self, handle: u32) -> Result<u64, DrmError> {
        DrmBackend::syncobj_point(self, handle)
    }

    fn syncobj_transfer(
        &self,
        src_handle: u32,
        src_point: u64,
        dst_handle: u32,
        dst_point: u64,
    ) -> Result<(), DrmError> {
        DrmBackend::syncobj_transfer(self, src_handle, src_point, dst_handle, dst_point)
    }
}
