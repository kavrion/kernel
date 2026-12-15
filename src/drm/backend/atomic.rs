//! Atomic KMS commit check and apply for the single CRTC/connector/plane.
//!
//! `DRM_IOCTL_MODE_ATOMIC` and the legacy `MODE_OBJ_SETPROPERTY` path share
//! this state machine. A commit is parsed into a pending snapshot, validated
//! as a whole (all-or-nothing), and only applied when not `TEST_ONLY`. The
//! single primary plane supports full-screen unscaled buffers: CRTC position
//! must be `(0, 0)`, source rectangle `(0, 0, width << 16, height << 16)` and
//! destination size equal to the framebuffer and mode geometry.

use kernel_gfx::drm::{
    DRM_MAX_DUMB_HEIGHT, DRM_MAX_DUMB_WIDTH, DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJECT_CRTC,
    DRM_MODE_OBJECT_PLANE, DrmError, DrmModeSetPlane, KmsMode, MOCK_CONNECTOR_ID, MOCK_CRTC_ID,
    ScanoutInfo,
};

use crate::drm::props::{
    PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W, PROP_CRTC_X,
    PROP_CRTC_Y, PROP_DPMS, PROP_FB_ID, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X,
    PROP_SRC_Y, PROP_TYPE, decode_mode_info,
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
    plane: PlaneState,
    connector_dpms: u32,
    connector_crtc_id: u32,
    explicit_mode_blob: bool,
    explicit_connector_crtc: bool,
    explicit_plane_crtc: bool,
    explicit_plane_fb: bool,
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

    /// Legacy `DRM_IOCTL_MODE_SETPLANE` for the primary plane.
    pub(crate) fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        if request.plane_id != PRIMARY_PLANE_ID {
            return Err(DrmError::NotFound);
        }
        if request.flags != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let mut state = self.state.lock();
        if request.fb_id == 0 {
            if request.crtc_id != 0 {
                return Err(DrmError::InvalidArgument);
            }
            if state.scanout.enabled {
                state.disable_scanout();
            }
            return Ok(());
        }
        if request.crtc_id != MOCK_CRTC_ID {
            return Err(DrmError::NotFound);
        }
        let props = [
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_CRTC_ID,
                value: u64::from(request.crtc_id),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_FB_ID,
                value: u64::from(request.fb_id),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_CRTC_X,
                value: (i64::from(request.crtc_x)) as u64,
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_CRTC_Y,
                value: (i64::from(request.crtc_y)) as u64,
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_CRTC_W,
                value: u64::from(request.crtc_w),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_CRTC_H,
                value: u64::from(request.crtc_h),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_SRC_X,
                value: u64::from(request.src_x),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_SRC_Y,
                value: u64::from(request.src_y),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_SRC_W,
                value: u64::from(request.src_w),
            },
            AtomicProp {
                obj_id: PRIMARY_PLANE_ID,
                obj_type: DRM_MODE_OBJECT_PLANE,
                prop_id: PROP_SRC_H,
                value: u64::from(request.src_h),
            },
        ];
        apply_atomic(&mut state, &props, false).map(|_| ())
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
    let previous_dpms = state.connector_dpms;

    let mut pending = Pending {
        crtc_active: state.scanout.enabled,
        crtc_mode: state.scanout.mode,
        mode_blob: state.crtc_mode_blob,
        plane: state.plane,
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
            || previous_dpms != pending.connector_dpms
            || state.crtc_mode_blob != pending.mode_blob;
        state.connector_dpms = pending.connector_dpms;
        state.plane = pending.plane;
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
            if prop.obj_id != PRIMARY_PLANE_ID {
                return Err(DrmError::NotFound);
            }
            match prop.prop_id {
                PROP_TYPE => {
                    // The plane type is immutable.
                    return Err(DrmError::InvalidArgument);
                }
                PROP_CRTC_ID => {
                    if prop.value != 0 && prop.value != u64::from(MOCK_CRTC_ID) {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.plane.crtc_id = prop.value as u32;
                    pending.explicit_plane_crtc = true;
                }
                PROP_FB_ID => {
                    if prop.value == 0 {
                        pending.plane.fb_id = 0;
                    } else {
                        let fb_id =
                            u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                        if !state.fbs.contains_key(&fb_id) {
                            return Err(DrmError::NotFound);
                        }
                        pending.plane.fb_id = fb_id;
                    }
                    pending.explicit_plane_fb = true;
                }
                PROP_CRTC_X => {
                    pending.plane.crtc_x =
                        i32::try_from(prop.value as i64).map_err(|_| DrmError::InvalidArgument)?;
                }
                PROP_CRTC_Y => {
                    pending.plane.crtc_y =
                        i32::try_from(prop.value as i64).map_err(|_| DrmError::InvalidArgument)?;
                }
                PROP_CRTC_W => {
                    let value = u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                    if value > i32::MAX as u32 {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.plane.crtc_w = value;
                }
                PROP_CRTC_H => {
                    let value = u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                    if value > i32::MAX as u32 {
                        return Err(DrmError::InvalidArgument);
                    }
                    pending.plane.crtc_h = value;
                }
                PROP_SRC_X => {
                    pending.plane.src_x =
                        u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                }
                PROP_SRC_Y => {
                    pending.plane.src_y =
                        u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                }
                PROP_SRC_W => {
                    pending.plane.src_w =
                        u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                }
                PROP_SRC_H => {
                    pending.plane.src_h =
                        u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                }
                _ => return Err(DrmError::InvalidArgument),
            }
        }
        _ => return Err(DrmError::InvalidArgument),
    }
    Ok(())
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
    }
    Ok(())
}
