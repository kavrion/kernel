//! Backend seam for `/dev/dri/card0` and `/dev/dri/renderD128`.
//!
//! `DrmFile` and the ioctl layer only depend on this trait. The memory
//! backend implements it over shared dummy scanout state; the virtio-gpu
//! backend reuses the memory bookkeeping for handles, framebuffers, properties,
//! blobs and atomic checks while adding the device resource commands.
//!
//! Every method takes `&self`: implementations serialize their own state with
//! a `SpinLock`, matching the descriptor layer's shared-open-file model.

use alloc::vec::Vec;

use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DriverVersion, DrmClipRect, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmModeSetPlane, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer,
    EncoderInfo, PageFlip, ResourceInfo, SetCrtcRequest,
};

use super::atomic::{AtomicProp, AtomicResult};
use super::props::PlaneInfo;

/// Which backend is serving the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackendKind {
    /// In-kernel dumb-buffer scanout without a device.
    Memory,
    /// 2D virtio-gpu over the modern PCI transport.
    VirtioGpu,
    /// Firmware GOP/simple-framebuffer scanout for real UEFI hardware.
    SimpleFramebuffer,
}

impl BackendKind {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::VirtioGpu => "virtio-gpu",
            Self::SimpleFramebuffer => "simpledrm",
        }
    }
}

/// Complete DRM state/device surface used by the descriptor layer.
pub(crate) trait DrmBackendOps: Send + Sync {
    /// Backend discriminator used by tests and boot logs.
    fn kind(&self) -> BackendKind;

    fn version(&self) -> DriverVersion;
    fn get_cap(&self, capability: u64) -> Result<u64, DrmError>;
    fn unique_id(&self) -> &'static str;

    fn acquire_master(&self, owner: u64) -> Result<(), DrmError>;
    fn release_master(&self, owner: u64) -> Result<(), DrmError>;
    fn is_master(&self, owner: u64) -> bool;
    /// Drop the current master without owner validation (VT switch).
    fn revoke_master(&self);
    /// Connector DPMS state (`DRM_MODE_DPMS_*`).
    fn connector_dpms(&self) -> u32;
    /// Synthesized EDID blob of the connector.
    fn connector_edid(&self) -> Result<Vec<u8>, DrmError>;
    /// Legacy CRTC gamma ramp (256 RGB u16 triples).
    fn gamma_ramp(&self) -> Vec<u16>;
    /// Program the legacy CRTC gamma ramp.
    fn set_gamma_ramp(&self, ramp: Vec<u16>) -> Result<(), DrmError>;

    fn get_magic(&self) -> u32;
    fn auth_magic(&self, owner: u64, magic: u32) -> Result<(), DrmError>;
    fn vblank_sequence(&self) -> u32;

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
    #[allow(dead_code)]
    fn mark_destroy_on_unmap(&self, handle: u32);

    /// `GEM_FLINK`: return (or assign) the global name of a handle.
    fn gem_flink(&self, handle: u32) -> Result<u32, DrmError>;
    /// Resolve a flink name to `(handle, size)` without taking a reference.
    fn gem_open_lookup(&self, name: u32) -> Result<(u32, u64), DrmError>;
    /// Take one additional file reference to a GEM object; returns its size.
    fn gem_retain(&self, handle: u32) -> Result<u64, DrmError>;
    /// Drop one file reference; returns `true` when the object was freed.
    fn gem_release(&self, handle: u32) -> Result<bool, DrmError>;

    /// Live `(prop_id, value)` pairs attached to a KMS object.
    fn object_properties(&self, obj_id: u32, obj_type: u32) -> Result<Vec<(u32, u64)>, DrmError>;
    /// Metadata for the primary plane.
    fn plane_info(&self, plane_id: u32) -> Result<PlaneInfo, DrmError>;
    /// Create a property blob with one user reference.
    fn create_blob(&self, data: Vec<u8>) -> Result<u32, DrmError>;
    /// Drop one user reference to a property blob.
    fn destroy_blob(&self, blob_id: u32) -> Result<(), DrmError>;
    /// Copy blob data.
    fn get_blob(&self, blob_id: u32) -> Result<Vec<u8>, DrmError>;
    /// Apply one legacy object property coherently.
    fn set_object_property(
        &self,
        obj_id: u32,
        obj_type: u32,
        prop_id: u32,
        value: u64,
    ) -> Result<(), DrmError>;
    /// Validate/accept a dirty-framebuffer notification with optional clip
    /// rectangles (`DIRTYFB` partial damage).
    fn dirty_fb(&self, fb_id: u32, flags: u32, clips: &[DrmClipRect]) -> Result<(), DrmError>;
    /// Legacy `MODE_SETPLANE`.
    fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError>;
    /// Validate and optionally apply an atomic property list.
    fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
    ) -> Result<AtomicResult, DrmError>;

    /// Create a binary/timeline syncobj; returns its handle.
    fn syncobj_create(&self, signaled: bool) -> Result<u32, DrmError>;
    /// Destroy a syncobj handle.
    fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError>;
    /// Raise a syncobj point (binary signal uses point 1).
    fn syncobj_signal(&self, handle: u32, point: Option<u64>) -> Result<(), DrmError>;
    /// Reset a syncobj to the unsignaled point 0.
    fn syncobj_reset(&self, handle: u32) -> Result<(), DrmError>;
    /// Current timeline point of a syncobj.
    fn syncobj_point(&self, handle: u32) -> Result<u64, DrmError>;
    /// Transfer a signaled point between two syncobjs.
    fn syncobj_transfer(
        &self,
        src_handle: u32,
        src_point: u64,
        dst_handle: u32,
        dst_point: u64,
    ) -> Result<(), DrmError>;
}
