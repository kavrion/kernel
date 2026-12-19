//! Shared dumb-buffer/framebuffer/property bookkeeping.
//!
//! Both backends use the same handle ids, limits, framebuffer validation,
//! scanout state, KMS properties, blobs and GEM name tables. Only the memory
//! backend is defined here; the virtio-gpu backend wraps this state and adds
//! device resources around it.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kernel_gfx::drm::{
    DRM_MAX_DUMB_HANDLES, DRM_MAX_DUMB_HEIGHT, DRM_MAX_DUMB_WIDTH, DRM_MAX_FRAMEBUFFERS,
    DRM_MODE_DPMS_ON, DrmError, DrmModeModeInfo, DumbBuffer, ScanoutInfo, dumb_pitch,
};

use super::super::memory::DumbMemory;

/// Default connector mode.
pub(super) const DEFAULT_WIDTH: u32 = 1024;
pub(super) const DEFAULT_HEIGHT: u32 = 768;
pub(super) const DEFAULT_REFRESH_HZ: u32 = 60;

/// One live dumb buffer.
pub(super) struct DumbEntry {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) pitch: u32,
    pub(super) size: u64,
    pub(super) memory: DumbMemory,
    /// Pages currently referenced by process VMAs, including fork copies.
    pub(super) mapping_pages: u64,
    /// No file owns a handle to this object; free it when idle.
    pub(super) destroy_on_unmap: bool,
    /// Number of DRM files holding a GEM handle for this object.
    pub(super) handle_refs: u32,
}

/// One framebuffer object.
#[derive(Clone, Copy)]
pub(super) struct FbEntry {
    pub(super) id: u32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) pitch: u32,
    pub(super) format: u32,
    pub(super) handle: u32,
}

/// One property blob (mode blob or user-created property blob).
pub(super) struct BlobEntry {
    pub(super) data: Vec<u8>,
    /// Reference count: user handle plus current KMS state references.
    pub(super) refs: u32,
}

/// State of the single primary plane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PlaneState {
    pub(super) crtc_id: u32,
    pub(super) fb_id: u32,
    pub(super) crtc_x: i32,
    pub(super) crtc_y: i32,
    pub(super) crtc_w: u32,
    pub(super) crtc_h: u32,
    pub(super) src_x: u32,
    pub(super) src_y: u32,
    pub(super) src_w: u32,
    pub(super) src_h: u32,
}

/// One syncobj timeline/binary point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SyncobjEntry {
    /// Current signaled point (0 = unsignaled, 1 = binary signaled).
    pub(super) point: u64,
}

pub(super) struct BackendState {
    pub(super) mode: DrmModeModeInfo,
    pub(super) dumbs: BTreeMap<u32, DumbEntry>,
    pub(super) fbs: BTreeMap<u32, FbEntry>,
    pub(super) scanout: ScanoutInfo,
    pub(super) next_handle: u32,
    pub(super) next_fb: u32,
    pub(super) total_bytes: u64,
    pub(super) page_flip_fence: u64,
    pub(super) vblank_sequence: u64,
    /// Owner file id of the current DRM master, if any.
    pub(super) master: Option<u64>,
    pub(super) connector_dpms: u32,
    pub(super) plane: PlaneState,
    pub(super) cursor: PlaneState,
    pub(super) blobs: BTreeMap<u32, BlobEntry>,
    pub(super) next_blob: u32,
    pub(super) flink_names: BTreeMap<u32, u32>,
    pub(super) flink_by_handle: BTreeMap<u32, u32>,
    pub(super) next_flink: u32,
    /// Current CRTC `MODE_ID` blob id (0 when no mode is active).
    pub(super) crtc_mode_blob: u32,
    /// Current CRTC gamma/degamma LUT blob ids (0 when unset).
    pub(super) gamma_lut_blob: u32,
    pub(super) degamma_lut_blob: u32,
    /// Immutable internal blobs exposed through plane/connector properties.
    pub(super) in_formats_blob: u32,
    pub(super) edid_blob: u32,
    pub(super) syncobjs: BTreeMap<u32, SyncobjEntry>,
    pub(super) next_syncobj: u32,
    /// Legacy `MODE_SETGAMMA` ramp (256 x R,G,B u16) when programmed.
    pub(super) legacy_gamma: Vec<u16>,
}

impl BackendState {
    pub(super) fn new() -> Self {
        let mode = DrmModeModeInfo::new(DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_REFRESH_HZ);
        let mut state = Self {
            mode,
            dumbs: BTreeMap::new(),
            fbs: BTreeMap::new(),
            scanout: ScanoutInfo::default(),
            next_handle: 1,
            next_fb: 1,
            total_bytes: 0,
            page_flip_fence: 0,
            vblank_sequence: 0,
            master: None,
            connector_dpms: DRM_MODE_DPMS_ON,
            plane: PlaneState::default(),
            cursor: PlaneState::default(),
            blobs: BTreeMap::new(),
            next_blob: 1,
            flink_names: BTreeMap::new(),
            flink_by_handle: BTreeMap::new(),
            next_flink: 1,
            crtc_mode_blob: 0,
            gamma_lut_blob: 0,
            degamma_lut_blob: 0,
            in_formats_blob: 0,
            edid_blob: 0,
            syncobjs: BTreeMap::new(),
            next_syncobj: 1,
            legacy_gamma: Vec::new(),
        };
        state.in_formats_blob = state
            .install_internal_blob(crate::drm::props::in_formats_blob())
            .unwrap_or(0);
        state.edid_blob = state
            .install_internal_blob(crate::drm::props::synth_edid(
                DEFAULT_WIDTH,
                DEFAULT_HEIGHT,
                DEFAULT_REFRESH_HZ,
            ))
            .unwrap_or(0);
        state
    }

    /// Install an immutable internal blob with one persistent reference.
    pub(super) fn install_internal_blob(&mut self, data: Vec<u8>) -> Option<u32> {
        let id = self.allocate_blob()?;
        self.blobs.insert(id, BlobEntry { data, refs: 1 });
        Some(id)
    }

    /// Replace the CRTC gamma LUT blob reference.
    pub(super) fn set_gamma_blob(&mut self, blob_id: u32) {
        self.set_lut_blob(true, blob_id);
    }

    /// Replace the CRTC degamma LUT blob reference.
    pub(super) fn set_degamma_blob(&mut self, blob_id: u32) {
        self.set_lut_blob(false, blob_id);
    }

    fn set_lut_blob(&mut self, gamma: bool, blob_id: u32) {
        let previous = if gamma {
            self.gamma_lut_blob
        } else {
            self.degamma_lut_blob
        };
        if previous == blob_id {
            return;
        }
        if gamma {
            self.gamma_lut_blob = blob_id;
        } else {
            self.degamma_lut_blob = blob_id;
        }
        if previous != 0 {
            self.blob_put(previous);
        }
        if blob_id != 0 {
            if let Some(blob) = self.blobs.get_mut(&blob_id) {
                blob.refs = blob.refs.saturating_add(1);
            } else if gamma {
                self.gamma_lut_blob = 0;
            } else {
                self.degamma_lut_blob = 0;
            }
        }
    }

    /// Refresh the synthesized EDID after a connector mode change.
    pub(super) fn refresh_edid(&mut self) {
        if self.edid_blob == 0 {
            return;
        }
        let (width, height, _) = self.mode.geometry();
        let refresh = self.mode.vrefresh.max(1);
        let data = crate::drm::props::synth_edid(width, height, refresh);
        if let Some(blob) = self.blobs.get_mut(&self.edid_blob) {
            blob.data = data;
        }
    }

    /// Allocate a syncobj handle id.
    pub(super) fn allocate_syncobj(&mut self) -> Option<u32> {
        for _ in 0..=1024 {
            let id = self.next_syncobj.max(1);
            self.next_syncobj = id.checked_add(1).unwrap_or(1);
            if !self.syncobjs.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    pub(super) fn allocate_handle(&mut self) -> Option<u32> {
        for _ in 0..=DRM_MAX_DUMB_HANDLES {
            let handle = self.next_handle.max(1);
            self.next_handle = handle.checked_add(1).unwrap_or(1);
            if !self.dumbs.contains_key(&handle) {
                return Some(handle);
            }
        }
        None
    }

    pub(super) fn allocate_fb(&mut self) -> Option<u32> {
        for _ in 0..=DRM_MAX_FRAMEBUFFERS {
            let id = self.next_fb.max(1);
            self.next_fb = id.checked_add(1).unwrap_or(1);
            if !self.fbs.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    pub(super) fn allocate_blob(&mut self) -> Option<u32> {
        for _ in 0..=1024 {
            let id = self.next_blob.max(1);
            self.next_blob = id.checked_add(1).unwrap_or(1);
            if !self.blobs.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    pub(super) fn allocate_flink(&mut self) -> Option<u32> {
        for _ in 0..=u32::MAX {
            let name = self.next_flink.max(1);
            self.next_flink = name.checked_add(1).unwrap_or(1);
            if !self.flink_names.contains_key(&name) {
                return Some(name);
            }
        }
        None
    }

    pub(super) fn validate_fb_geometry(
        &self,
        width: u32,
        height: u32,
        pitch: u32,
        handle: u32,
    ) -> Result<(), DrmError> {
        if width == 0 || height == 0 || width > DRM_MAX_DUMB_WIDTH || height > DRM_MAX_DUMB_HEIGHT {
            return Err(DrmError::InvalidArgument);
        }
        let dumb = self.dumbs.get(&handle).ok_or(DrmError::NotFound)?;
        let needed = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(DrmError::InvalidArgument)?;
        if pitch < width.saturating_mul(4) || needed > dumb.size {
            return Err(DrmError::InvalidArgument);
        }
        Ok(())
    }

    pub(super) fn push_fb(
        &mut self,
        width: u32,
        height: u32,
        pitch: u32,
        format: u32,
        handle: u32,
    ) -> Result<u32, DrmError> {
        if self.fbs.len() >= DRM_MAX_FRAMEBUFFERS {
            return Err(DrmError::NoSpace);
        }
        let id = self.allocate_fb().ok_or(DrmError::NoSpace)?;
        self.fbs.insert(
            id,
            FbEntry {
                id,
                width,
                height,
                pitch,
                format,
                handle,
            },
        );
        Ok(id)
    }

    /// Validate `request` and allocate a dumb entry backed by `memory`.
    pub(super) fn push_dumb(
        &mut self,
        request: DumbBuffer,
        pitch: u32,
        size: u64,
        memory: DumbMemory,
    ) -> Result<DumbBuffer, DrmError> {
        let handle = self.allocate_handle().ok_or(DrmError::NoSpace)?;
        self.dumbs.insert(
            handle,
            DumbEntry {
                width: request.width,
                height: request.height,
                pitch,
                size,
                memory,
                mapping_pages: 0,
                destroy_on_unmap: false,
                handle_refs: 1,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(size);
        Ok(DumbBuffer {
            height: request.height,
            width: request.width,
            bpp: 32,
            flags: 0,
            handle,
            pitch,
            size,
        })
    }

    /// Attach the primary plane state to a framebuffer at `(0, 0)` full size.
    pub(super) fn attach_plane(&mut self, fb: FbEntry) {
        let source_w = fb.width.saturating_mul(1 << 16);
        let source_h = fb.height.saturating_mul(1 << 16);
        self.plane = PlaneState {
            crtc_id: kernel_gfx::drm::MOCK_CRTC_ID,
            fb_id: fb.id,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: fb.width,
            crtc_h: fb.height,
            src_x: 0,
            src_y: 0,
            src_w: source_w,
            src_h: source_h,
        };
    }

    /// Detach the primary and cursor planes and clear the scanout.
    pub(super) fn disable_scanout(&mut self) {
        self.scanout = ScanoutInfo::default();
        self.plane = PlaneState::default();
        self.cursor = PlaneState::default();
        self.set_mode_blob(0);
    }

    /// Replace the current `MODE_ID` blob reference.
    pub(super) fn set_mode_blob(&mut self, blob_id: u32) {
        if self.crtc_mode_blob == blob_id {
            return;
        }
        let previous = self.crtc_mode_blob;
        self.crtc_mode_blob = blob_id;
        if previous != 0 {
            self.blob_put(previous);
        }
        if blob_id != 0 {
            if let Some(blob) = self.blobs.get_mut(&blob_id) {
                blob.refs = blob.refs.saturating_add(1);
            } else {
                self.crtc_mode_blob = 0;
            }
        }
    }

    /// Drop one reference to a blob, removing it at zero.
    pub(super) fn blob_put(&mut self, blob_id: u32) {
        let remove = match self.blobs.get_mut(&blob_id) {
            Some(blob) => {
                blob.refs = blob.refs.saturating_sub(1);
                blob.refs == 0
            }
            None => false,
        };
        if remove {
            self.blobs.remove(&blob_id);
        }
    }

    /// Remove a GEM object once it has no handles, mappings or framebuffers.
    pub(super) fn cleanup_handle(&mut self, handle: u32) -> bool {
        let removable = match self.dumbs.get(&handle) {
            Some(entry) => {
                entry.destroy_on_unmap
                    && entry.mapping_pages == 0
                    && !self.fbs.values().any(|fb| fb.handle == handle)
            }
            None => false,
        };
        if !removable {
            return false;
        }
        if let Some(entry) = self.dumbs.remove(&handle) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.size);
        }
        if let Some(name) = self.flink_by_handle.remove(&handle) {
            self.flink_names.remove(&name);
        }
        true
    }
}

/// Validate a `CREATE_DUMB` request against `limits`.
pub(super) fn validate_dumb(
    request: DumbBuffer,
    limits: kernel_gfx::drm::DumbLimits,
) -> Result<(u32, u64), DrmError> {
    if request.bpp != 32 || request.flags != 0 {
        return Err(DrmError::InvalidArgument);
    }
    if request.width == 0
        || request.height == 0
        || request.width > limits.max_width
        || request.height > limits.max_height
    {
        return Err(DrmError::InvalidArgument);
    }
    let pitch = dumb_pitch(request.width).ok_or(DrmError::InvalidArgument)?;
    if pitch > limits.max_pitch {
        return Err(DrmError::InvalidArgument);
    }
    let size = u64::from(pitch)
        .checked_mul(u64::from(request.height))
        .ok_or(DrmError::InvalidArgument)?;
    if size > limits.max_buffer_bytes {
        return Err(DrmError::NoSpace);
    }
    Ok((pitch, size))
}
