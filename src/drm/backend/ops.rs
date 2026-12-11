//! Backend seam for `/dev/dri/card0`.
//!
//! `DrmFile` and the ioctl layer only depend on this trait. The F4.1 memory
//! backend implements it unchanged; the virtio-gpu backend reuses the memory
//! bookkeeping for handles, framebuffers, scans and guest frames and adds the
//! device resource commands.
//!
//! Every method takes `&self`: implementations serialize their own state with
//! a `SpinLock`, matching the descriptor layer's shared-open-file model.

use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DriverVersion, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer, EncoderInfo, PageFlip,
    ResourceInfo, SetCrtcRequest,
};

/// Which backend is serving the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackendKind {
    /// In-kernel dumb-buffer scanout without a device.
    Memory,
    /// 2D virtio-gpu over the modern PCI transport.
    VirtioGpu,
}

impl BackendKind {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::VirtioGpu => "virtio-gpu",
        }
    }
}

/// Complete DRM state/device surface used by the descriptor layer.
pub(crate) trait DrmBackendOps: Send + Sync {
    /// Backend discriminator used by tests and boot logs.
    fn kind(&self) -> BackendKind;

    fn version(&self) -> DriverVersion;
    fn get_cap(&self, capability: u64) -> Result<u64, DrmError>;
    fn set_master(&self, master: bool);
    fn get_magic(&self) -> u32;
    fn auth_magic(&self, magic: u32) -> Result<(), DrmError>;

    fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo;
    fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError>;
    fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError>;
    fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError>;

    fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError>;
    fn map_offset(&self, handle: u32) -> Result<u64, DrmError>;
    fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError>;

    fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError>;
    fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError>;
    fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError>;
    fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError>;
    fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError>;

    fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError>;
    fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError>;
    fn wait_vblank(&self, request: DrmWaitVblankRequest) -> Result<DrmWaitVblankReply, DrmError>;

    /// Acquire `pages` device pages for one VMA.
    ///
    /// Returns `(base_physical, rounded_mapping_length)`.
    fn acquire_pages(&self, handle: u32, pages: u64) -> Result<(u64, u64), DrmError>;
    /// Account for a forked copy of `pages` device pages.
    fn retain_pages(&self, handle: u32, pages: u64);
    /// Drop `pages` references, freeing a close-pending buffer at zero.
    fn release_pages(&self, handle: u32, pages: u64);
    /// Mark a buffer for release when its last VMA disappears.
    fn mark_destroy_on_unmap(&self, handle: u32);
}
