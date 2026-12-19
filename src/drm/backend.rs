//! In-kernel memory DRM backend.
//!
//! The backend implements the kernel-gfx dumb-scanout contract without owning
//! a display: one CRTC, one virtual connector and a per-file handle table
//! created by the descriptor layer. Dumb buffers are physically contiguous
//! frame runs so userland `mmap` can install shared PTEs over the same memory
//! the backend owns.
//!
//! F4.1 semantics match `kernel_gfx::drm::MockDrm` for ids, limits, caps,
//! framebuffer validation and synchronous page flips. The one deliberate
//! difference is `SETCRTC`: a headless memory backend accepts any mode whose
//! visible geometry equals the framebuffer, instead of requiring the fixed
//! 1024x768 connector mode, so a client can scan out its own 256x128 dumb
//! buffer.
//!
//! Host builds and host tests cannot touch physical frames, so the
//! `DumbMemory` implementation there only tracks page-aligned fake physical
//! ranges. The bare-metal implementation allocates contiguous frames from the
//! boot allocator and zeroes them through the identity map; dropping the entry
//! returns those frames.

use alloc::vec::Vec;

use kernel_core::sync::SpinLock;

use kernel_gfx::drm::{
    ConnectorInfo, CrtcState, DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_ASYNC_PAGE_FLIP,
    DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP, DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT,
    DRM_CAP_CURSOR_WIDTH, DRM_CAP_DUMB_BUFFER, DRM_CAP_DUMB_PREFER_SHADOW,
    DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET, DRM_CAP_PRIME, DRM_CAP_SYNCOBJ,
    DRM_CAP_SYNCOBJ_TIMELINE, DRM_CAP_TIMESTAMP_MONOTONIC, DRM_CAP_VBLANK_HIGH_CRTC,
    DRM_FORMAT_ARGB8888, DRM_FORMAT_XRGB8888, DRM_MAX_DUMB_HEIGHT, DRM_MAX_DUMB_WIDTH,
    DRM_MODE_CONNECTED, DRM_MODE_CONNECTOR_VIRTUAL, DRM_MODE_ENCODER_VIRTUAL,
    DRM_MODE_FB_INTERLACED, DRM_MODE_FB_MODIFIERS, DRM_MODE_PAGE_FLIP_EVENT,
    DRM_MODE_PAGE_FLIP_FLAGS, DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT, DRM_VBLANK_ABSOLUTE,
    DRM_VBLANK_RELATIVE, DriverVersion, DrmDevice, DrmError, DrmModeFbCmd, DrmModeFbCmd2,
    DrmModeModeInfo, DrmWaitVblankReply, DrmWaitVblankRequest, DumbBuffer, DumbLimits, EncoderInfo,
    MOCK_CONNECTOR_ID, MOCK_CRTC_ID, MOCK_ENCODER_ID, MOCK_MAGIC, PageFlip, ResourceInfo,
    ScanoutInfo, SetCrtcRequest,
};

use super::memory::DumbMemory;
use super::props::connector_properties;
use state::{BackendState, validate_dumb};

mod atomic;
mod device;
mod gem;
mod ops;
mod props;
mod simpledrm;
mod state;
mod syncobj;
#[cfg(test)]
mod tests_support;

pub(crate) use atomic::{AtomicProp, AtomicResult};
pub(crate) use ops::{BackendKind, DrmBackendOps};
pub(crate) use props::PlaneInfo;
#[allow(unused_imports)]
pub(crate) use simpledrm::SimpleFramebufferBackend;

/// Size of one user/device page.
const PAGE: u64 = kernel_core::mem::PAGE_SIZE as u64;

/// Memory DRM device shared by every open `/dev/dri/card0` descriptor.
pub(crate) struct DrmBackend {
    state: SpinLock<BackendState>,
    limits: DumbLimits,
}

impl DrmBackend {
    pub(crate) fn new() -> Self {
        Self {
            state: SpinLock::new(BackendState::new()),
            limits: DumbLimits::KAVRION,
        }
    }

    pub(crate) fn version(&self) -> DriverVersion {
        DriverVersion::KAVRION
    }

    pub(crate) fn get_cap(&self, capability: u64) -> Result<u64, DrmError> {
        match capability {
            DRM_CAP_DUMB_BUFFER => Ok(1),
            DRM_CAP_DUMB_PREFERRED_DEPTH => Ok(24),
            // Flip/vblank events carry calibrated monotonic timestamps and the
            // CRTC id in every event.
            DRM_CAP_TIMESTAMP_MONOTONIC | DRM_CAP_CRTC_IN_VBLANK_EVENT => Ok(1),
            // GEM objects can be exported to and imported from dma-buf/PRIME
            // descriptors (card0 and renderD128 share the same backend).
            DRM_CAP_PRIME => Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            // A cursor plane is exposed with 64x64 hardware-cursor dimensions
            // even though software compositors draw the cursor themselves.
            DRM_CAP_CURSOR_WIDTH | DRM_CAP_CURSOR_HEIGHT => Ok(64),
            // AddFB2 accepts the LINEAR modifier with the MODIFIERS flag and
            // the plane advertises it through IN_FORMATS.
            DRM_CAP_ADDFB2_MODIFIERS => Ok(1),
            // Syncobj binary and timeline point operations are implemented
            // (export/import as sync_file descriptors is not).
            DRM_CAP_SYNCOBJ | DRM_CAP_SYNCOBJ_TIMELINE => Ok(1),
            // Async flips, high-CRTC vblank and targeted flips stay absent.
            DRM_CAP_VBLANK_HIGH_CRTC
            | DRM_CAP_DUMB_PREFER_SHADOW
            | DRM_CAP_ASYNC_PAGE_FLIP
            | DRM_CAP_PAGE_FLIP_TARGET
            | DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP => Ok(0),
            _ => Err(DrmError::InvalidArgument),
        }
    }

    /// Unique bus id string reported by `GET_UNIQUE`.
    pub(crate) fn unique_id(&self) -> &'static str {
        "kavrion:card0"
    }

    /// Claim DRM master for `owner`; fails with `EACCES` if another file holds it.
    pub(crate) fn acquire_master(&self, owner: u64) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        match state.master {
            Some(current) if current == owner => Ok(()),
            Some(_) => Err(DrmError::AccessDenied),
            None => {
                state.master = Some(owner);
                Ok(())
            }
        }
    }

    /// Release DRM master held by `owner`.
    pub(crate) fn release_master(&self, owner: u64) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        match state.master {
            Some(current) if current == owner => {
                state.master = None;
                Ok(())
            }
            _ => Err(DrmError::AccessDenied),
        }
    }

    /// Whether `owner` currently holds DRM master.
    pub(crate) fn is_master(&self, owner: u64) -> bool {
        self.state.lock().master == Some(owner)
    }

    /// Revoke DRM master (VT switch away from the session).
    ///
    /// The next file that opens `card0` becomes master, or the old session's
    /// compositor can reacquire it with `SET_MASTER` after switching back.
    pub(crate) fn revoke_master(&self) {
        self.state.lock().master = None;
    }

    /// Connector DPMS state (`DRM_MODE_DPMS_*`).
    pub(crate) fn connector_dpms(&self) -> u32 {
        self.state.lock().connector_dpms
    }

    /// Legacy `GETGAMMA` ramp: 256 R, G and B entries (identity when unset).
    pub(crate) fn gamma_ramp(&self) -> Vec<u16> {
        let state = self.state.lock();
        if state.legacy_gamma.len() == crate::drm::props::GAMMA_LUT_SIZE as usize * 3 {
            return state.legacy_gamma.clone();
        }
        let mut ramp = Vec::with_capacity(crate::drm::props::GAMMA_LUT_SIZE as usize * 3);
        for index in 0..crate::drm::props::GAMMA_LUT_SIZE {
            let value = u16::try_from(u32::from(index as u16) * 257).unwrap_or(u16::MAX);
            ramp.push(value);
            ramp.push(value);
            ramp.push(value);
        }
        ramp
    }

    /// Program the legacy `SETGAMMA` ramp after validating its length.
    pub(crate) fn set_gamma_ramp(&self, ramp: Vec<u16>) -> Result<(), DrmError> {
        if ramp.len() != crate::drm::props::GAMMA_LUT_SIZE as usize * 3 {
            return Err(DrmError::InvalidArgument);
        }
        self.state.lock().legacy_gamma = ramp;
        Ok(())
    }

    /// Copy the synthesized EDID blob of the connector.
    pub(crate) fn connector_edid(&self) -> Result<Vec<u8>, DrmError> {
        let state = self.state.lock();
        let blob = state
            .blobs
            .get(&state.edid_blob)
            .ok_or(DrmError::NotFound)?;
        Ok(blob.data.clone())
    }

    /// Run `f` with the dumb-buffer bytes backing `fb_id`.
    ///
    /// The backend state lock is held across the callback so the buffer cannot
    /// be freed or reallocated while it is scanned out.
    pub(crate) fn with_fb_bytes<R>(
        &self,
        fb_id: u32,
        f: impl FnOnce(&[u8], u32, u32, u32, u32) -> R,
    ) -> Result<R, DrmError> {
        let state = self.state.lock();
        let fb = state.fbs.get(&fb_id).copied().ok_or(DrmError::NotFound)?;
        let entry = state.dumbs.get(&fb.handle).ok_or(DrmError::NotFound)?;
        Ok(f(
            entry.memory.as_slice(),
            entry.width,
            entry.height,
            entry.pitch,
            fb.format,
        ))
    }

    /// Current vblank sequence number.
    pub(crate) fn vblank_sequence(&self) -> u32 {
        let sequence = self.state.lock().vblank_sequence;
        sequence.min(u64::from(u32::MAX)) as u32
    }

    pub(crate) fn get_magic(&self) -> u32 {
        MOCK_MAGIC
    }

    /// `AUTH_MAGIC`: authenticate a client from the master file.
    ///
    /// Linux only lets the current master authenticate another client. libdrm
    /// probes master state with `drmAuthMagic(fd, 0)` and treats `-EACCES` as
    /// "not master" but every other result (including `-EINVAL`) as "master",
    /// so the owner check must happen before the zero-magic validation.
    pub(crate) fn auth_magic(&self, owner: u64, magic: u32) -> Result<(), DrmError> {
        let state = self.state.lock();
        if state.master != Some(owner) {
            return Err(DrmError::AccessDenied);
        }
        if magic == 0 {
            return Err(DrmError::InvalidArgument);
        }
        Ok(())
    }

    pub(crate) fn get_resources(
        &self,
        fbs: &mut [u32],
        crtcs: &mut [u32],
        connectors: &mut [u32],
        encoders: &mut [u32],
    ) -> ResourceInfo {
        let state = self.state.lock();
        for (slot, fb) in fbs.iter_mut().zip(state.fbs.values()) {
            *slot = fb.id;
        }
        if let Some(slot) = crtcs.first_mut() {
            *slot = MOCK_CRTC_ID;
        }
        if let Some(slot) = connectors.first_mut() {
            *slot = MOCK_CONNECTOR_ID;
        }
        if let Some(slot) = encoders.first_mut() {
            *slot = MOCK_ENCODER_ID;
        }
        ResourceInfo {
            count_fbs: state.fbs.len() as u32,
            count_crtcs: 1,
            count_connectors: 1,
            count_encoders: 1,
            min_width: 1,
            max_width: DRM_MAX_DUMB_WIDTH,
            min_height: 1,
            max_height: DRM_MAX_DUMB_HEIGHT,
        }
    }

    pub(crate) fn get_crtc(&self, crtc_id: u32) -> Result<CrtcState, DrmError> {
        if crtc_id != MOCK_CRTC_ID {
            return Err(DrmError::NotFound);
        }
        let state = self.state.lock();
        Ok(CrtcState {
            id: MOCK_CRTC_ID,
            fb_id: state.scanout.fb_id,
            x: state.scanout.x,
            y: state.scanout.y,
            mode: state.scanout.mode,
            connector_id: state.scanout.connector_id,
        })
    }

    pub(crate) fn get_encoder(&self, encoder_id: u32) -> Result<EncoderInfo, DrmError> {
        if encoder_id != MOCK_ENCODER_ID {
            return Err(DrmError::NotFound);
        }
        let state = self.state.lock();
        Ok(EncoderInfo {
            id: MOCK_ENCODER_ID,
            encoder_type: DRM_MODE_ENCODER_VIRTUAL,
            crtc_id: if state.scanout.enabled {
                MOCK_CRTC_ID
            } else {
                0
            },
            possible_crtcs: 1,
            possible_clones: 0,
        })
    }

    pub(crate) fn get_connector(
        &self,
        connector_id: u32,
        encoders: &mut [u32],
        modes: &mut [DrmModeModeInfo],
    ) -> Result<ConnectorInfo, DrmError> {
        if connector_id != MOCK_CONNECTOR_ID {
            return Err(DrmError::NotFound);
        }
        let state = self.state.lock();
        if let Some(slot) = encoders.first_mut() {
            *slot = MOCK_ENCODER_ID;
        }
        if let Some(slot) = modes.first_mut() {
            *slot = state.mode;
        }
        Ok(ConnectorInfo {
            id: MOCK_CONNECTOR_ID,
            encoder_id: MOCK_ENCODER_ID,
            connector_type: DRM_MODE_CONNECTOR_VIRTUAL,
            connector_type_id: 1,
            connection: DRM_MODE_CONNECTED,
            mm_width: 0,
            mm_height: 0,
            subpixel: 0,
            encoder_count: 1,
            mode_count: 1,
            props_count: connector_properties().len() as u32,
        })
    }

    pub(crate) fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        let (pitch, size) = validate_dumb(request, self.limits)?;
        let mut state = self.state.lock();
        if state.dumbs.len() >= self.limits.max_handles {
            return Err(DrmError::NoSpace);
        }
        if size > self.limits.max_buffer_bytes
            || state.total_bytes.saturating_add(size) > self.limits.max_buffer_bytes
        {
            return Err(DrmError::NoSpace);
        }
        let memory = DumbMemory::alloc(size).ok_or(DrmError::OutOfMemory)?;
        state.push_dumb(request, pitch, size, memory)
    }

    /// Mmap offset advertised by `MAP_DUMB`: `handle << PAGE_SHIFT`.
    pub(crate) fn map_offset(&self, handle: u32) -> Result<u64, DrmError> {
        let state = self.state.lock();
        if !state.dumbs.contains_key(&handle) {
            return Err(DrmError::NotFound);
        }
        u64::from(handle).checked_mul(PAGE).ok_or(DrmError::NoSpace)
    }

    /// Reference `pages` pages of a dumb buffer for one VMA.
    ///
    /// Returns `(base_physical, rounded_mapping_length)`.
    pub(crate) fn acquire_pages(&self, handle: u32, pages: u64) -> Result<(u64, u64), DrmError> {
        if pages == 0 {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        let entry = state.dumbs.get_mut(&handle).ok_or(DrmError::NotFound)?;
        let available = entry.size.div_ceil(PAGE);
        if pages > available {
            return Err(DrmError::InvalidArgument);
        }
        let length = pages.checked_mul(PAGE).ok_or(DrmError::NoSpace)?;
        entry.mapping_pages = entry
            .mapping_pages
            .checked_add(pages)
            .ok_or(DrmError::NoSpace)?;
        Ok((entry.memory.base_phys(), length))
    }

    /// Account for a forked copy of `pages` device pages.
    pub(crate) fn retain_pages(&self, handle: u32, pages: u64) {
        let mut state = self.state.lock();
        if let Some(entry) = state.dumbs.get_mut(&handle) {
            entry.mapping_pages = entry.mapping_pages.saturating_add(pages);
        }
    }

    /// Drop `pages` references, freeing a close-pending buffer at zero.
    pub(crate) fn release_pages(&self, handle: u32, pages: u64) {
        let mut state = self.state.lock();
        let Some(entry) = state.dumbs.get_mut(&handle) else {
            return;
        };
        entry.mapping_pages = entry.mapping_pages.saturating_sub(pages);
        state.cleanup_handle(handle);
    }

    /// Mark a buffer for release when its last VMA disappears (fd close).
    #[allow(dead_code)]
    pub(crate) fn mark_destroy_on_unmap(&self, handle: u32) {
        let mut state = self.state.lock();
        if let Some(entry) = state.dumbs.get_mut(&handle) {
            entry.destroy_on_unmap = true;
        }
    }

    pub(crate) fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        let entry = state.dumbs.get(&handle).ok_or(DrmError::NotFound)?;
        if entry.mapping_pages != 0
            || entry.handle_refs > 1
            || state.fbs.values().any(|fb| fb.handle == handle)
        {
            return Err(DrmError::Busy);
        }
        if let Some(entry) = state.dumbs.remove(&handle) {
            state.total_bytes = state.total_bytes.saturating_sub(entry.size);
        }
        if let Some(name) = state.flink_by_handle.remove(&handle) {
            state.flink_names.remove(&name);
        }
        Ok(())
    }

    pub(crate) fn add_fb2(&self, request: DrmModeFbCmd2) -> Result<u32, DrmError> {
        let known_flags = DRM_MODE_FB_INTERLACED | DRM_MODE_FB_MODIFIERS;
        let modifier_requested = request.flags & DRM_MODE_FB_MODIFIERS != 0;
        if request.fb_id != 0
            || request.flags & !known_flags != 0
            || request.flags & DRM_MODE_FB_INTERLACED != 0
            || !matches!(
                request.pixel_format,
                DRM_FORMAT_XRGB8888 | DRM_FORMAT_ARGB8888
            )
        {
            return Err(DrmError::InvalidArgument);
        }
        // Linux ignores `modifier[]` unless DRM_MODE_FB_MODIFIERS is set. The
        // only modifier this linear-only device supports is LINEAR (0), which
        // GBM/EGL clients may pass explicitly with the flag set.
        if request.handles[0] == 0
            || request.handles[1..].iter().any(|handle| *handle != 0)
            || request.pitches[1..].iter().any(|pitch| *pitch != 0)
            || request.offsets.iter().any(|offset| *offset != 0)
            || (modifier_requested && request.modifier.iter().any(|modifier| *modifier != 0))
        {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        state.validate_fb_geometry(
            request.width,
            request.height,
            request.pitches[0],
            request.handles[0],
        )?;
        state.push_fb(
            request.width,
            request.height,
            request.pitches[0],
            request.pixel_format,
            request.handles[0],
        )
    }

    pub(crate) fn get_fb2(&self, fb_id: u32) -> Result<DrmModeFbCmd2, DrmError> {
        let state = self.state.lock();
        let fb = state.fbs.get(&fb_id).ok_or(DrmError::NotFound)?;
        Ok(DrmModeFbCmd2 {
            fb_id: fb.id,
            width: fb.width,
            height: fb.height,
            pixel_format: fb.format,
            handles: [fb.handle, 0, 0, 0],
            pitches: [fb.pitch, 0, 0, 0],
            ..DrmModeFbCmd2::default()
        })
    }

    pub(crate) fn add_fb(&self, request: DrmModeFbCmd) -> Result<u32, DrmError> {
        if request.fb_id != 0
            || request.bpp != 32
            || (request.depth != 24 && request.depth != 32)
            || request.handle == 0
        {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        state.validate_fb_geometry(request.width, request.height, request.pitch, request.handle)?;
        state.push_fb(
            request.width,
            request.height,
            request.pitch,
            DRM_FORMAT_XRGB8888,
            request.handle,
        )
    }

    pub(crate) fn get_fb(&self, fb_id: u32) -> Result<DrmModeFbCmd, DrmError> {
        let state = self.state.lock();
        let fb = state.fbs.get(&fb_id).ok_or(DrmError::NotFound)?;
        Ok(DrmModeFbCmd {
            fb_id: fb.id,
            width: fb.width,
            height: fb.height,
            pitch: fb.pitch,
            bpp: 32,
            depth: 24,
            handle: fb.handle,
        })
    }

    pub(crate) fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        if !state.fbs.contains_key(&fb_id) {
            return Err(DrmError::NotFound);
        }
        if state.scanout.enabled && state.scanout.fb_id == fb_id {
            return Err(DrmError::Busy);
        }
        if let Some(fb) = state.fbs.remove(&fb_id) {
            state.cleanup_handle(fb.handle);
        }
        Ok(())
    }

    pub(crate) fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        if request.crtc_id != MOCK_CRTC_ID {
            return Err(DrmError::NotFound);
        }
        let mut state = self.state.lock();
        if request.fb_id == 0 {
            if request.mode.is_some()
                || !request.connectors.is_empty()
                || request.x != 0
                || request.y != 0
            {
                return Err(DrmError::InvalidArgument);
            }
            state.disable_scanout();
            return Ok(());
        }
        let mode = request.mode.ok_or(DrmError::InvalidArgument)?;
        if request.connectors.len() != 1 || request.connectors[0] != MOCK_CONNECTOR_ID {
            return Err(DrmError::NotFound);
        }
        if request.x != 0 || request.y != 0 || mode.width == 0 || mode.height == 0 {
            return Err(DrmError::InvalidArgument);
        }
        let fb = state
            .fbs
            .get(&request.fb_id)
            .copied()
            .ok_or(DrmError::NotFound)?;
        if fb.width != mode.width || fb.height != mode.height {
            return Err(DrmError::InvalidArgument);
        }
        let mode_info = DrmModeModeInfo::from(mode);
        let blob_id = props::install_mode_blob(&mut state, &mode_info)?;
        state.scanout = ScanoutInfo {
            enabled: true,
            crtc_id: MOCK_CRTC_ID,
            connector_id: MOCK_CONNECTOR_ID,
            fb_id: fb.id,
            x: 0,
            y: 0,
            mode: Some(mode),
        };
        state.attach_plane(fb);
        state.set_mode_blob(blob_id);
        Ok(())
    }

    pub(crate) fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        if flip.crtc_id != MOCK_CRTC_ID {
            return Err(DrmError::NotFound);
        }
        if flip.flags & !DRM_MODE_PAGE_FLIP_FLAGS != 0 {
            return Err(DrmError::InvalidArgument);
        }
        // Flip completion is synchronous: only the event request flag is
        // accepted; async and targeted flips are not implemented.
        if flip.flags & !DRM_MODE_PAGE_FLIP_EVENT != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        if !state.scanout.enabled {
            return Err(DrmError::InvalidArgument);
        }
        let mode = state.scanout.mode.ok_or(DrmError::InvalidArgument)?;
        let fb = state
            .fbs
            .get(&flip.fb_id)
            .copied()
            .ok_or(DrmError::NotFound)?;
        if fb.width != mode.width || fb.height != mode.height {
            return Err(DrmError::InvalidArgument);
        }
        state.scanout.fb_id = fb.id;
        state.plane.fb_id = fb.id;
        if state.plane.crtc_id == 0 {
            state.plane.crtc_id = MOCK_CRTC_ID;
        }
        state.page_flip_fence = state.page_flip_fence.saturating_add(1);
        state.vblank_sequence = state.vblank_sequence.saturating_add(1);
        Ok(())
    }

    pub(crate) fn wait_vblank(
        &self,
        request: DrmWaitVblankRequest,
    ) -> Result<DrmWaitVblankReply, DrmError> {
        if request.type_ != DRM_VBLANK_ABSOLUTE && request.type_ != DRM_VBLANK_RELATIVE {
            return Err(DrmError::NotSupported);
        }
        let state = self.state.lock();
        let sequence = if request.type_ == DRM_VBLANK_ABSOLUTE {
            state.vblank_sequence.max(u64::from(request.sequence))
        } else {
            state
                .vblank_sequence
                .saturating_add(u64::from(request.sequence))
        };
        Ok(DrmWaitVblankReply {
            type_: request.type_,
            sequence: sequence.min(u64::from(u32::MAX)) as u32,
            tval_sec: 0,
            tval_usec: 0,
        })
    }

    /// Set the connector mode advertised by `GETCONNECTOR`.
    pub(crate) fn set_default_mode(&self, width: u32, height: u32) {
        let mut state = self.state.lock();
        state.mode = DrmModeModeInfo::new(width.max(1), height.max(1), 60);
        state.refresh_edid();
    }

    /// Snapshot of one dumb buffer: `(width, height, pitch, physical base)`.
    pub(crate) fn dumb_info(&self, handle: u32) -> Option<(u32, u32, u32, u64)> {
        let state = self.state.lock();
        state.dumbs.get(&handle).map(|entry| {
            (
                entry.width,
                entry.height,
                entry.pitch,
                entry.memory.base_phys(),
            )
        })
    }

    /// Handle owning a live framebuffer.
    pub(crate) fn fb_handle(&self, fb_id: u32) -> Option<u32> {
        self.state.lock().fbs.get(&fb_id).map(|fb| fb.handle)
    }

    /// Whether any framebuffer still references `handle`.
    pub(crate) fn fb_uses_handle(&self, handle: u32) -> bool {
        self.state.lock().fbs.values().any(|fb| fb.handle == handle)
    }

    /// Whether releasing `pages` references would remove the buffer.
    pub(crate) fn release_would_free(&self, handle: u32, pages: u64) -> bool {
        let state = self.state.lock();
        let Some(entry) = state.dumbs.get(&handle) else {
            return false;
        };
        entry.mapping_pages.saturating_sub(pages) == 0
            && entry.destroy_on_unmap
            && !state.fbs.values().any(|fb| fb.handle == handle)
    }

    /// Check that `destroy_dumb` would succeed without mutating the state.
    pub(crate) fn can_destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        let state = self.state.lock();
        let entry = state.dumbs.get(&handle).ok_or(DrmError::NotFound)?;
        if entry.mapping_pages != 0
            || entry.handle_refs > 1
            || state.fbs.values().any(|fb| fb.handle == handle)
        {
            return Err(DrmError::Busy);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_extended;
