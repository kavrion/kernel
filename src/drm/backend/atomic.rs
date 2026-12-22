//! Atomic KMS commit check and apply for the single CRTC/connector/planes.
//!
//! `DRM_IOCTL_MODE_ATOMIC` and the legacy `MODE_OBJ_SETPROPERTY` path share
//! this state machine. A commit is parsed into a pending snapshot, validated
//! as a whole (all-or-nothing), and only applied when not `TEST_ONLY`. The
//! primary plane supports full-screen unscaled buffers. The cursor plane
//! accepts a small ARGB/XRGB buffer with CRTC_X/Y as the hotspot and CRTC_W/H
//! as the cursor size. Gamma/degamma LUT blobs are validated and stored.

use kernel_gfx::drm::{
    DRM_MAX_DUMB_HEIGHT, DRM_MAX_DUMB_WIDTH, DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJECT_CRTC,
    DRM_MODE_OBJECT_PLANE, DrmError, DrmModeSetPlane, KmsMode, MOCK_CONNECTOR_ID, MOCK_CRTC_ID,
    ScanoutInfo,
};

use crate::drm::props::{
    CURSOR_PLANE_ID, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
    PROP_CRTC_X, PROP_CRTC_Y, PROP_DEGAMMA_LUT, PROP_DPMS, PROP_FB_ID, PROP_GAMMA_LUT,
    PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y, PROP_TYPE, decode_mode_info,
    valid_gamma_lut,
};

use super::DrmBackend;
use super::state::{BackendState, PlaneState};

/// One `(object, property, value)` tuple of an atomic request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AtomicProp {
    pub(crate) obj_id: u32,
    pub(crate) obj_type: u32,
    pub(crate) prop_id: u32,
    pub(crate) value: u64,
}

/// Outcome of a checked or applied atomic commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AtomicResult {
    pub(crate) active: bool,
    pub(crate) fb_id: u32,
    /// True when the commit mutated the visible scanout state.
    pub(crate) changed: bool,
}

struct Pending {
    crtc_active: bool,
    crtc_mode: Option<KmsMode>,
    mode_blob: u32,
    gamma_lut_blob: u32,
    degamma_lut_blob: u32,
    plane: PlaneState,
    cursor: PlaneState,
    connector_dpms: u32,
    connector_crtc_id: u32,
    explicit_mode_blob: bool,
    explicit_connector_crtc: bool,
    explicit_plane_crtc: bool,
    explicit_plane_fb: bool,
    explicit_cursor_crtc: bool,
    explicit_cursor_fb: bool,
}

impl DrmBackend {
    /// Validate and optionally apply an atomic property list.
    pub(crate) fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
    ) -> Result<AtomicResult, DrmError> {
        let mut state = self.state.lock();
        apply_atomic(&mut state, props, test_only)
    }

    /// Legacy `DRM_IOCTL_MODE_SETPLANE` for the primary or cursor plane.
    pub(crate) fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        if request.plane_id != PRIMARY_PLANE_ID && request.plane_id != CURSOR_PLANE_ID {
            return Err(DrmError::NotFound);
        }
        if request.flags != 0 {
            return Err(DrmError::InvalidArgument);
        }
        if request.fb_id == 0 {
            if request.crtc_id != 0 {
                return Err(DrmError::InvalidArgument);
            }
            if request.plane_id == PRIMARY_PLANE_ID {
                let mut state = self.state.lock();
                if state.scanout.enabled {
                    state.disable_scanout();
                }
                return Ok(());
            }
        }
        let plane_id = request.plane_id;
        let props = [
            plane_prop(plane_id, PROP_CRTC_ID, u64::from(request.crtc_id)),
            plane_prop(plane_id, PROP_FB_ID, u64::from(request.fb_id)),
            plane_prop(plane_id, PROP_CRTC_X, (i64::from(request.crtc_x)) as u64),
            plane_prop(plane_id, PROP_CRTC_Y, (i64::from(request.crtc_y)) as u64),
            plane_prop(plane_id, PROP_CRTC_W, u64::from(request.crtc_w)),
            plane_prop(plane_id, PROP_CRTC_H, u64::from(request.crtc_h)),
            plane_prop(plane_id, PROP_SRC_X, u64::from(request.src_x)),
            plane_prop(plane_id, PROP_SRC_Y, u64::from(request.src_y)),
            plane_prop(plane_id, PROP_SRC_W, u64::from(request.src_w)),
            plane_prop(plane_id, PROP_SRC_H, u64::from(request.src_h)),
        ];
        let mut state = self.state.lock();
        apply_atomic(&mut state, &props, false).map(|_| ())
    }
}

fn plane_prop(obj_id: u32, prop_id: u32, value: u64) -> AtomicProp {
    AtomicProp {
        obj_id,
        obj_type: DRM_MODE_OBJECT_PLANE,
        prop_id,
        value,
    }
}

fn apply_atomic(
    state: &mut BackendState,
    props: &[AtomicProp],
    test_only: bool,
) -> Result<AtomicResult, DrmError> {
    let previous_active = state.scanout.enabled;
    let previous_fb = state.scanout.fb_id;
    let previous_plane = state.plane;
    let previous_cursor = state.cursor;
    let previous_dpms = state.connector_dpms;
    let previous_gamma = state.gamma_lut_blob;
    let previous_degamma = state.degamma_lut_blob;

    let mut pending = Pending {
        crtc_active: state.scanout.enabled,
        crtc_mode: state.scanout.mode,
        mode_blob: state.crtc_mode_blob,
        gamma_lut_blob: state.gamma_lut_blob,
        degamma_lut_blob: state.degamma_lut_blob,
        plane: state.plane,
        cursor: state.cursor,
        connector_dpms: state.connector_dpms,
        connector_crtc_id: if state.scanout.enabled {
            MOCK_CRTC_ID
        } else {
            0
        },
        explicit_mode_blob: false,
        explicit_connector_crtc: false,
        explicit_plane_crtc: false,
        explicit_plane_fb: false,
        explicit_cursor_crtc: false,
        explicit_cursor_fb: false,
    };

    for prop in props {
        apply_property(state, &mut pending, prop)?;
    }

    validate_pending(state, &mut pending)?;

    if test_only {
        return Ok(AtomicResult {
            active: pending.crtc_active,
            fb_id: if pending.crtc_active {
                pending.plane.fb_id
            } else {
                0
            },
            changed: false,
        });
    }

    if pending.crtc_active {
        let mode = pending.crtc_mode.ok_or(DrmError::InvalidArgument)?;
        let fb_id = pending.plane.fb_id;
        let changed = !previous_active
            || previous_fb != fb_id
            || previous_plane != pending.plane
            || previous_cursor != pending.cursor
            || previous_dpms != pending.connector_dpms
            || previous_gamma != pending.gamma_lut_blob
            || previous_degamma != pending.degamma_lut_blob
            || state.crtc_mode_blob != pending.mode_blob;
        state.connector_dpms = pending.connector_dpms;
        state.plane = pending.plane;
        state.cursor = pending.cursor;
        state.scanout = ScanoutInfo {
            enabled: true,
            crtc_id: MOCK_CRTC_ID,
            connector_id: MOCK_CONNECTOR_ID,
            fb_id,
            x: 0,
            y: 0,
            mode: Some(mode),
        };
        state.set_mode_blob(pending.mode_blob);
        state.set_gamma_blob(pending.gamma_lut_blob);
        state.set_degamma_blob(pending.degamma_lut_blob);
        state.page_flip_fence = state.page_flip_fence.saturating_add(1);
        state.vblank_sequence = state.vblank_sequence.saturating_add(1);
        Ok(AtomicResult {
            active: true,
            fb_id,
            changed,
        })
    } else {
        let changed = state.scanout.enabled || state.plane != PlaneState::default();
        state.connector_dpms = pending.connector_dpms;
        state.disable_scanout();
        Ok(AtomicResult {
            active: false,
            fb_id: 0,
            changed,
        })
    }
}

fn apply_property(
    state: &BackendState,
    pending: &mut Pending,
    prop: &AtomicProp,
) -> Result<(), DrmError> {
    match prop.obj_type {
        DRM_MODE_OBJECT_CRTC => {
            if prop.obj_id != MOCK_CRTC_ID {
                return Err(DrmError::NotFound);
            }
            match prop.prop_id {
                PROP_ACTIVE => {
                    if prop.value > 1 {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.crtc_active = prop.value == 1;
                }
                PROP_MODE_ID => {
                    pending.explicit_mode_blob = true;
                    if prop.value == 0 {
                        pending.mode_blob = 0;
                        pending.crtc_mode = None;
                    } else {
                        let blob_id =
                            u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        let blob = state.blobs.get(&blob_id).ok_or(DrmError::NotFound)?;
                        let info = decode_mode_info(&blob.data).ok_or(DrmError::InvalidArgument)?;
                        if info.hdisplay == 0
                            || info.vdisplay == 0
                            || u32::from(info.hdisplay) > DRM_MAX_DUMB_WIDTH
                            || u32::from(info.vdisplay) > DRM_MAX_DUMB_HEIGHT
                        {
                            return Err(DrmError::InvalidArgument);
                        }
                        pending.mode_blob = blob_id;
                        pending.crtc_mode = Some(KmsMode::new(
                            u32::from(info.hdisplay),
                            u32::from(info.vdisplay),
                            info.vrefresh,
                        ));
                    }
                }
                PROP_GAMMA_LUT => {
                    pending.gamma_lut_blob = validate_lut_blob(state, prop.value)?;
                }
                PROP_DEGAMMA_LUT => {
                    pending.degamma_lut_blob = validate_lut_blob(state, prop.value)?;
                }
                _ => return Err(DrmError::InvalidArgument),
            }
        }
        DRM_MODE_OBJECT_CONNECTOR => {
            if prop.obj_id != MOCK_CONNECTOR_ID {
                return Err(DrmError::NotFound);
            }
            match prop.prop_id {
                PROP_DPMS => {
                    if prop.value > u64::from(kernel_gfx::drm::DRM_MODE_DPMS_OFF) {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.connector_dpms = prop.value as u32;
                }
                PROP_CRTC_ID => {
                    if prop.value != 0 && prop.value != u64::from(MOCK_CRTC_ID) {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.connector_crtc_id = prop.value as u32;
                    pending.explicit_connector_crtc = true;
                }
                _ => return Err(DrmError::InvalidArgument),
            }
        }
        DRM_MODE_OBJECT_PLANE => {
            let is_cursor = if prop.obj_id == PRIMARY_PLANE_ID {
                false
            } else if prop.obj_id == CURSOR_PLANE_ID {
                true
            } else {
                return Err(DrmError::NotFound);
            };
            match prop.prop_id {
                PROP_TYPE => {
                    let expected = if is_cursor { 2 } else { 1 };
                    if prop.value != expected {
                        return Err(DrmError::InvalidArgument);
                    }
                    return Ok(());
                }
                PROP_CRTC_ID => {
                    if prop.value != 0 && prop.value != u64::from(MOCK_CRTC_ID) {
                        return Err(DrmError::InvalidArgument);
                    }
                    let plane = if is_cursor {
                        &mut pending.cursor
                    } else {
                        &mut pending.plane
                    };
                    plane.crtc_id = prop.value as u32;
                    if is_cursor {
                        pending.explicit_cursor_crtc = true;
                    } else {
                        pending.explicit_plane_crtc = true;
                    }
                }
                PROP_FB_ID => {
                    let fb_id = if prop.value == 0 {
                        0
                    } else {
                        let fb_id =
                            u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        if !state.fbs.contains_key(&fb_id) {
                            return Err(DrmError::NotFound);
                        }
                        fb_id
                    };
                    let plane = if is_cursor {
                        &mut pending.cursor
                    } else {
                        &mut pending.plane
                    };
                    plane.fb_id = fb_id;
                    if is_cursor {
                        pending.explicit_cursor_fb = true;
                    } else {
                        pending.explicit_plane_fb = true;
                    }
                }
                PROP_CRTC_X | PROP_CRTC_Y | PROP_CRTC_W | PROP_CRTC_H | PROP_SRC_X | PROP_SRC_Y
                | PROP_SRC_W | PROP_SRC_H => {
                    let plane = if is_cursor {
                        &mut pending.cursor
                    } else {
                        &mut pending.plane
                    };
                    enum Field {
                        CrtcX,
                        CrtcY,
                        CrtcW,
                        CrtcH,
                        SrcX,
                        SrcY,
                        SrcW,
                        SrcH,
                    }
                    let field = match prop.prop_id {
                        PROP_CRTC_X => Field::CrtcX,
                        PROP_CRTC_Y => Field::CrtcY,
                        PROP_CRTC_W => Field::CrtcW,
                        PROP_CRTC_H => Field::CrtcH,
                        PROP_SRC_X => Field::SrcX,
                        PROP_SRC_Y => Field::SrcY,
                        PROP_SRC_W => Field::SrcW,
                        PROP_SRC_H => Field::SrcH,
                        _ => return Err(DrmError::InvalidArgument),
                    };
                    match field {
                        Field::CrtcX => {
                            plane.crtc_x = i32::try_from(prop.value as i64)
                                .map_err(|_| DrmError::InvalidArgument)?;
                        }
                        Field::CrtcY => {
                            plane.crtc_y = i32::try_from(prop.value as i64)
                                .map_err(|_| DrmError::InvalidArgument)?;
                        }
                        Field::CrtcW => {
                            let value =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                            if value > i32::MAX as u32 {
                                return Err(DrmError::InvalidArgument);
                            }
                            plane.crtc_w = value;
                        }
                        Field::CrtcH => {
                            let value =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                            if value > i32::MAX as u32 {
                                return Err(DrmError::InvalidArgument);
                            }
                            plane.crtc_h = value;
                        }
                        Field::SrcX => {
                            plane.src_x =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        }
                        Field::SrcY => {
                            plane.src_y =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        }
                        Field::SrcW => {
                            plane.src_w =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        }
                        Field::SrcH => {
                            plane.src_h =
                                u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        }
                    }
                }
                _ => return Err(DrmError::InvalidArgument),
            }
        }
        _ => return Err(DrmError::InvalidArgument),
    }
    Ok(())
}

fn validate_lut_blob(state: &BackendState, value: u64) -> Result<u32, DrmError> {
    if value == 0 {
        return Ok(0);
    }
    let blob_id = u32::try_from(value).map_err(|_| DrmError::InvalidArgument)?;
    let blob = state.blobs.get(&blob_id).ok_or(DrmError::NotFound)?;
    if !valid_gamma_lut(&blob.data) {
        return Err(DrmError::InvalidArgument);
    }
    Ok(blob_id)
}

fn validate_pending(state: &BackendState, pending: &mut Pending) -> Result<(), DrmError> {
    if pending.crtc_active {
        let mode = pending.crtc_mode.ok_or(DrmError::InvalidArgument)?;
        if pending.mode_blob == 0 || !state.blobs.contains_key(&pending.mode_blob) {
            return Err(DrmError::InvalidArgument);
        }
        if pending.connector_crtc_id != MOCK_CRTC_ID {
            return Err(DrmError::InvalidArgument);
        }
        if pending.plane.crtc_id != MOCK_CRTC_ID || pending.plane.fb_id == 0 {
            return Err(DrmError::InvalidArgument);
        }
        let fb = state
            .fbs
            .get(&pending.plane.fb_id)
            .copied()
            .ok_or(DrmError::NotFound)?;
        if fb.width != mode.width || fb.height != mode.height {
            return Err(DrmError::InvalidArgument);
        }
        let all_zero = pending.plane.crtc_x == 0
            && pending.plane.crtc_y == 0
            && pending.plane.crtc_w == 0
            && pending.plane.crtc_h == 0
            && pending.plane.src_x == 0
            && pending.plane.src_y == 0
            && pending.plane.src_w == 0
            && pending.plane.src_h == 0;
        if all_zero {
            pending.plane.crtc_w = fb.width;
            pending.plane.crtc_h = fb.height;
            pending.plane.src_w = fb.width.saturating_mul(1 << 16);
            pending.plane.src_h = fb.height.saturating_mul(1 << 16);
        }
        if pending.plane.crtc_x != 0
            || pending.plane.crtc_y != 0
            || pending.plane.crtc_w != fb.width
            || pending.plane.crtc_h != fb.height
            || pending.plane.src_x != 0
            || pending.plane.src_y != 0
            || pending.plane.src_w != fb.width.saturating_mul(1 << 16)
            || pending.plane.src_h != fb.height.saturating_mul(1 << 16)
        {
            return Err(DrmError::InvalidArgument);
        }
        validate_cursor(state, &mut pending.cursor)?;
    } else {
        if pending.explicit_mode_blob && pending.mode_blob != 0 {
            return Err(DrmError::InvalidArgument);
        }
        if pending.explicit_connector_crtc && pending.connector_crtc_id != 0 {
            return Err(DrmError::InvalidArgument);
        }
        if (pending.explicit_plane_crtc && pending.plane.crtc_id != 0)
            || (pending.explicit_plane_fb && pending.plane.fb_id != 0)
        {
            return Err(DrmError::InvalidArgument);
        }
        if (pending.explicit_cursor_crtc && pending.cursor.crtc_id != 0)
            || (pending.explicit_cursor_fb && pending.cursor.fb_id != 0)
        {
            return Err(DrmError::InvalidArgument);
        }
    }
    Ok(())
}

fn validate_cursor(state: &BackendState, cursor: &mut PlaneState) -> Result<(), DrmError> {
    if cursor.fb_id == 0 {
        if cursor.crtc_id != 0 {
            return Err(DrmError::InvalidArgument);
        }
        *cursor = PlaneState::default();
        return Ok(());
    }
    if cursor.crtc_id != MOCK_CRTC_ID {
        return Err(DrmError::InvalidArgument);
    }
    let fb = state.fbs.get(&cursor.fb_id).ok_or(DrmError::NotFound)?;
    if cursor.src_x != 0 || cursor.src_y != 0 {
        return Err(DrmError::InvalidArgument);
    }
    if cursor.src_w == 0 && cursor.src_h == 0 {
        cursor.src_w = fb.width.saturating_mul(1 << 16);
        cursor.src_h = fb.height.saturating_mul(1 << 16);
    }
    if cursor.src_w == 0
        || cursor.src_h == 0
        || cursor.src_w > fb.width.saturating_mul(1 << 16)
        || cursor.src_h > fb.height.saturating_mul(1 << 16)
    {
        return Err(DrmError::InvalidArgument);
    }
    if cursor.crtc_w == 0 {
        cursor.crtc_w = fb.width;
    }
    if cursor.crtc_h == 0 {
        cursor.crtc_h = fb.height;
    }
    if cursor.crtc_w > fb.width || cursor.crtc_h > fb.height {
        return Err(DrmError::InvalidArgument);
    }
    Ok(())
}
