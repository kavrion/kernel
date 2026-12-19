//! `DRM_IOCTL_MODE_ATOMIC` request parsing and dispatch.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use crate::drm::props::{
    CURSOR_PLANE_ID, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
    PROP_CRTC_X, PROP_CRTC_Y, PROP_DEGAMMA_LUT, PROP_DPMS, PROP_FB_ID, PROP_GAMMA_LUT,
    PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y, PROP_TYPE, is_known_property,
};

use super::super::backend::AtomicProp;
use super::super::file::DrmFile;
use super::super::kernel_error;
use super::props::{read_id_array, read_value_array};
use super::user::{UserCopy, read_arg};

/// Maximum mode objects in one atomic commit.
const MAX_ATOMIC_OBJECTS: usize = 32;
/// Maximum property tuples in one atomic commit.
const MAX_ATOMIC_PROPS: usize = 128;

pub(super) fn mode_atomic<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeAtomic>(user, arg)?;
    if request.reserved != 0 || request.flags & !DRM_MODE_ATOMIC_FLAGS != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if request.flags & DRM_MODE_PAGE_FLIP_ASYNC != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if !file.atomic_enabled() {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let count_objs = request.count_objs as usize;
    if count_objs > MAX_ATOMIC_OBJECTS {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if count_objs == 0 {
        return Ok(0);
    }
    let objs = read_id_array(user, request.objs_ptr, count_objs, MAX_ATOMIC_OBJECTS)?;
    let counts = read_id_array(
        user,
        request.count_props_ptr,
        count_objs,
        MAX_ATOMIC_OBJECTS,
    )?;
    let mut total = 0usize;
    for count in &counts {
        total = total
            .checked_add(*count as usize)
            .ok_or(KernelError::Abi(Errno::EINVAL))?;
        if total > MAX_ATOMIC_PROPS {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
    }
    let props = read_id_array(user, request.props_ptr, total, MAX_ATOMIC_PROPS)?;
    let values = read_value_array(user, request.prop_values_ptr, total, MAX_ATOMIC_PROPS)?;
    let mut parsed = Vec::with_capacity(total);
    let mut cursor = 0usize;
    for (index, obj_id) in objs.iter().enumerate() {
        let count = counts[index] as usize;
        for offset in 0..count {
            let prop_id = props[cursor + offset];
            let value = values[cursor + offset];
            let obj_type = classify_object(*obj_id, prop_id)?;
            parsed.push(AtomicProp {
                obj_id: *obj_id,
                obj_type,
                prop_id,
                value,
            });
        }
        cursor += count;
    }
    let test_only = request.flags & DRM_MODE_ATOMIC_TEST_ONLY != 0;
    let page_flip_event = request.flags & DRM_MODE_PAGE_FLIP_EVENT != 0;
    file.atomic_commit(&parsed, test_only, page_flip_event, request.user_data)
        .map_err(kernel_error)?;
    Ok(0)
}

fn is_crtc_property(id: u32) -> bool {
    matches!(
        id,
        PROP_ACTIVE | PROP_MODE_ID | PROP_GAMMA_LUT | PROP_DEGAMMA_LUT
    )
}

fn is_connector_property(id: u32) -> bool {
    matches!(id, PROP_DPMS | PROP_CRTC_ID)
}

fn is_plane_property(id: u32) -> bool {
    matches!(
        id,
        PROP_TYPE
            | PROP_CRTC_ID
            | PROP_FB_ID
            | PROP_CRTC_X
            | PROP_CRTC_Y
            | PROP_CRTC_W
            | PROP_CRTC_H
            | PROP_SRC_X
            | PROP_SRC_Y
            | PROP_SRC_W
            | PROP_SRC_H
    )
}

/// Resolve the object type for an atomic tuple.
///
/// The historical CRTC and connector ids are both `1`, so the property id is
/// used to disambiguate them; this keeps the F4 ABI fixtures working while
/// letting atomic clients address both objects.
fn classify_object(obj_id: u32, prop_id: u32) -> KernelResult<u32> {
    if !is_known_property(prop_id) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if obj_id == PRIMARY_PLANE_ID || obj_id == CURSOR_PLANE_ID {
        if is_plane_property(prop_id) {
            return Ok(DRM_MODE_OBJECT_PLANE);
        }
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if obj_id == MOCK_CRTC_ID {
        if is_crtc_property(prop_id) {
            return Ok(DRM_MODE_OBJECT_CRTC);
        }
        if is_connector_property(prop_id) {
            return Ok(DRM_MODE_OBJECT_CONNECTOR);
        }
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Err(KernelError::Abi(Errno::ENOENT))
}
