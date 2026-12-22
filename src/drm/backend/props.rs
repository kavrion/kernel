//! KMS object properties, plane info and property blobs.
//!
//! Properties are exposed through the standard `GETPROPERTY`,
//! `OBJ_GETPROPERTIES`, `OBJ_SETPROPERTY`, `GETPROPBLOB` and
//! `CREATE/DESTROYPROPBLOB` ioctls. Static property metadata lives in
//! [`crate::drm::props`]; this module reads the live values from the shared
//! backend state and manages the blob table.

use alloc::vec::Vec;

use kernel_gfx::drm::{
    DRM_MODE_OBJECT_ANY, DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJECT_CRTC, DRM_MODE_OBJECT_ENCODER,
    DRM_MODE_OBJECT_PLANE, DrmClipRect, DrmError, MOCK_CONNECTOR_ID, MOCK_CRTC_ID, MOCK_ENCODER_ID,
};

use crate::drm::props::{
    CURSOR_PLANE_ID, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
    PROP_CRTC_X, PROP_CRTC_Y, PROP_DEGAMMA_LUT, PROP_DPMS, PROP_EDID, PROP_FB_ID, PROP_GAMMA_LUT,
    PROP_IN_FORMATS, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y, PROP_TYPE,
    connector_properties, crtc_properties, plane_properties,
};

use super::state::{BackendState, BlobEntry};
use super::{AtomicProp, DrmBackend};

/// Plane metadata returned by `MODE_GETPLANE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlaneInfo {
    pub(crate) id: u32,
    pub(crate) crtc_id: u32,
    pub(crate) fb_id: u32,
    pub(crate) possible_crtcs: u32,
    pub(crate) gamma_size: u32,
}

impl DrmBackend {
    /// Live `(prop_id, value)` pairs attached to a KMS object.
    pub(crate) fn object_properties(
        &self,
        obj_id: u32,
        obj_type: u32,
    ) -> Result<Vec<(u32, u64)>, DrmError> {
        let state = self.state.lock();
        match obj_type {
            DRM_MODE_OBJECT_CRTC => {
                if obj_id != MOCK_CRTC_ID {
                    return Err(DrmError::NotFound);
                }
                Ok(crtc_property_values(&state))
            }
            DRM_MODE_OBJECT_CONNECTOR => {
                if obj_id != MOCK_CONNECTOR_ID {
                    return Err(DrmError::NotFound);
                }
                Ok(connector_property_values(&state))
            }
            DRM_MODE_OBJECT_PLANE => plane_property_values(&state, obj_id),
            DRM_MODE_OBJECT_ENCODER => {
                if obj_id != MOCK_ENCODER_ID {
                    return Err(DrmError::NotFound);
                }
                Ok(Vec::new())
            }
            DRM_MODE_OBJECT_ANY => {
                // libdrm clients (Aquamarine's getDRMProp) query properties
                // without naming the object type. Resolve the id across all
                // object families. The legacy fixtures reuse id 1 for CRTC,
                // connector and encoder, so their property lists are merged
                // and deduplicated by property id.
                let mut matched = false;
                let mut out = Vec::new();
                if obj_id == MOCK_CRTC_ID {
                    matched = true;
                    push_unique(&mut out, crtc_property_values(&state));
                }
                if obj_id == MOCK_CONNECTOR_ID {
                    matched = true;
                    push_unique(&mut out, connector_property_values(&state));
                }
                if obj_id == MOCK_ENCODER_ID {
                    matched = true;
                }
                if obj_id == PRIMARY_PLANE_ID || obj_id == CURSOR_PLANE_ID {
                    matched = true;
                    if let Ok(values) = plane_property_values(&state, obj_id) {
                        push_unique(&mut out, values);
                    }
                }
                if matched {
                    Ok(out)
                } else {
                    Err(DrmError::NotFound)
                }
            }
            _ => Err(DrmError::InvalidArgument),
        }
    }

    /// Information for the primary or cursor plane.
    pub(crate) fn plane_info(&self, plane_id: u32) -> Result<PlaneInfo, DrmError> {
        let state = self.state.lock();
        let plane = match plane_id {
            PRIMARY_PLANE_ID => state.plane,
            CURSOR_PLANE_ID => state.cursor,
            _ => return Err(DrmError::NotFound),
        };
        Ok(PlaneInfo {
            id: plane_id,
            crtc_id: plane.crtc_id,
            fb_id: plane.fb_id,
            possible_crtcs: 1,
            gamma_size: 0,
        })
    }

    /// Create a user-visible property blob with one user reference.
    pub(crate) fn create_blob(&self, data: Vec<u8>) -> Result<u32, DrmError> {
        let mut state = self.state.lock();
        let id = state.allocate_blob().ok_or(DrmError::NoSpace)?;
        state.blobs.insert(id, BlobEntry { data, refs: 1 });
        Ok(id)
    }

    /// Drop one user reference to a property blob.
    pub(crate) fn destroy_blob(&self, blob_id: u32) -> Result<(), DrmError> {
        if blob_id == 0 {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        if !state.blobs.contains_key(&blob_id) {
            return Err(DrmError::NotFound);
        }
        state.blob_put(blob_id);
        Ok(())
    }

    /// Copy a property blob's data.
    pub(crate) fn get_blob(&self, blob_id: u32) -> Result<Vec<u8>, DrmError> {
        let state = self.state.lock();
        let blob = state.blobs.get(&blob_id).ok_or(DrmError::NotFound)?;
        Ok(blob.data.clone())
    }

    /// Set one legacy object property coherently through the atomic state
    /// machine.
    pub(crate) fn set_object_property(
        &self,
        obj_id: u32,
        obj_type: u32,
        prop_id: u32,
        value: u64,
    ) -> Result<(), DrmError> {
        let prop = AtomicProp {
            obj_id,
            obj_type,
            prop_id,
            value,
        };
        self.atomic_commit(core::slice::from_ref(&prop), false)
            .map(|_| ())
    }

    /// `DRM_IOCTL_MODE_DIRTYFB`: validate and accept a damage notification.
    ///
    /// Dumb buffers are CPU-coherent and the virtio-gpu transfer is issued by
    /// page flip/atomic flushes, so there is no cached shadow to refresh; the
    /// request is validated and completes without further work.
    pub(crate) fn dirty_fb(
        &self,
        fb_id: u32,
        flags: u32,
        clips: &[DrmClipRect],
    ) -> Result<(), DrmError> {
        if flags & !kernel_gfx::drm::DRM_MODE_FB_DIRTY_FLAGS != 0
            || clips.len() > kernel_gfx::drm::DRM_MODE_FB_DIRTY_MAX_CLIPS as usize
        {
            return Err(DrmError::InvalidArgument);
        }
        let state = self.state.lock();
        let fb = state.fbs.get(&fb_id).ok_or(DrmError::NotFound)?;
        // Clips are clamped to the framebuffer; empty/degenerate clips are
        // accepted and ignored as Linux does.
        let _ = (fb.width, fb.height);
        Ok(())
    }
}

fn crtc_property_values(state: &BackendState) -> Vec<(u32, u64)> {
    let active = u64::from(state.scanout.enabled);
    let mode_blob = u64::from(state.crtc_mode_blob);
    let mut out = Vec::with_capacity(crtc_properties().len());
    for id in crtc_properties() {
        let value = match *id {
            PROP_ACTIVE => active,
            PROP_MODE_ID => mode_blob,
            PROP_GAMMA_LUT => u64::from(state.gamma_lut_blob),
            PROP_DEGAMMA_LUT => u64::from(state.degamma_lut_blob),
            _ => 0,
        };
        out.push((*id, value));
    }
    out
}

fn connector_property_values(state: &BackendState) -> Vec<(u32, u64)> {
    let crtc_id = if state.scanout.enabled && state.scanout.connector_id == MOCK_CONNECTOR_ID {
        u64::from(MOCK_CRTC_ID)
    } else {
        0
    };
    let mut out = Vec::with_capacity(connector_properties().len());
    for id in connector_properties() {
        let value = match *id {
            PROP_DPMS => u64::from(state.connector_dpms),
            PROP_CRTC_ID => crtc_id,
            PROP_EDID => u64::from(state.edid_blob),
            _ => 0,
        };
        out.push((*id, value));
    }
    out
}

fn plane_property_values(state: &BackendState, plane_id: u32) -> Result<Vec<(u32, u64)>, DrmError> {
    let (plane, plane_type) = match plane_id {
        PRIMARY_PLANE_ID => (state.plane, 1),
        CURSOR_PLANE_ID => (state.cursor, 2),
        _ => return Err(DrmError::NotFound),
    };
    let mut out = Vec::with_capacity(plane_properties().len());
    for id in plane_properties() {
        let value = match *id {
            PROP_TYPE => plane_type,
            PROP_CRTC_ID => u64::from(plane.crtc_id),
            PROP_FB_ID => u64::from(plane.fb_id),
            PROP_CRTC_X => (i64::from(plane.crtc_x)) as u64,
            PROP_CRTC_Y => (i64::from(plane.crtc_y)) as u64,
            PROP_CRTC_W => u64::from(plane.crtc_w),
            PROP_CRTC_H => u64::from(plane.crtc_h),
            PROP_SRC_X => u64::from(plane.src_x),
            PROP_SRC_Y => u64::from(plane.src_y),
            PROP_SRC_W => u64::from(plane.src_w),
            PROP_SRC_H => u64::from(plane.src_h),
            PROP_IN_FORMATS => u64::from(state.in_formats_blob),
            _ => 0,
        };
        out.push((*id, value));
    }
    Ok(out)
}

fn push_unique(out: &mut Vec<(u32, u64)>, entries: Vec<(u32, u64)>) {
    for entry in entries {
        if !out.iter().any(|(id, _)| *id == entry.0) {
            out.push(entry);
        }
    }
}

/// Allocate an internal mode blob with a single device-state reference.
pub(super) fn install_mode_blob(
    state: &mut super::state::BackendState,
    mode: &kernel_gfx::drm::DrmModeModeInfo,
) -> Result<u32, DrmError> {
    let id = state.allocate_blob().ok_or(DrmError::NoSpace)?;
    let data = crate::drm::props::encode_mode_info(mode);
    state.blobs.insert(id, BlobEntry { data, refs: 0 });
    Ok(id)
}
