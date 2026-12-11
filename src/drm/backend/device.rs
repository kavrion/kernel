//! `DrmDevice` compatibility adapter for the memory backend.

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
        DrmBackend::set_master(self, true);
        Ok(())
    }

    fn drop_master(&mut self) -> Result<(), DrmError> {
        DrmBackend::set_master(self, false);
        Ok(())
    }

    fn get_magic(&self) -> u32 {
        DrmBackend::get_magic(self)
    }

    fn auth_magic(&mut self, magic: u32) -> Result<(), DrmError> {
        DrmBackend::auth_magic(self, magic)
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

    fn set_master(&self, master: bool) {
        DrmBackend::set_master(self, master);
    }

    fn get_magic(&self) -> u32 {
        DrmBackend::get_magic(self)
    }

    fn auth_magic(&self, magic: u32) -> Result<(), DrmError> {
        DrmBackend::auth_magic(self, magic)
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
}
