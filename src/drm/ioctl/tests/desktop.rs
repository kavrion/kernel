//! Host tests for desktop-enabling DRM features: syncobj, cursor plane,
//! gamma LUT, IN_FORMATS/EDID blobs, queue-sequence events and master
//! revocation on VT switch.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::CharDevice;
use kernel_gfx::drm::*;

use super::super::dispatch_with;
use super::support::*;
use crate::drm::backend::DrmBackend;
use crate::drm::file::DrmFile;
use crate::drm::props::{
    CURSOR_PLANE_ID, GAMMA_LUT_BYTES, PRIMARY_PLANE_ID, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
    PROP_CRTC_X, PROP_CRTC_Y, PROP_EDID, PROP_FB_ID, PROP_GAMMA_LUT, PROP_IN_FORMATS, PROP_SRC_H,
    PROP_SRC_W,
};

fn ioctl(file: &DrmFile, request: u32, offset: usize, user: &mut FakeUser) -> KernelResult<i64> {
    let arg = user.ptr(offset);
    dispatch_with(file, request, arg, user)
}

#[test]
fn syncobj_create_signal_query_wait_and_timeline_roundtrip() {
    let file = file();
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmSyncobjCreate {
            handle: 0,
            flags: DRM_SYNCOBJ_CREATE_SIGNALED,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_CREATE, 0, &mut user), Ok(0));
    let handle = user.read_struct::<DrmSyncobjCreate>(0).handle;
    assert!(handle != 0);

    // A signaled syncobj satisfies a zero-timeout wait immediately.
    let handles_ptr = user.ptr(128);
    user.write_u64s(128, &[u64::from(handle)]);
    user.write_struct(
        0,
        DrmSyncobjWait {
            handles: handles_ptr,
            timeout_nsec: 0,
            count_handles: 1,
            flags: DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL,
            first_signaled: 0,
            pad: 0,
            deadline_nsec: 0,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_WAIT, 0, &mut user), Ok(0));
    assert_eq!(user.read_struct::<DrmSyncobjWait>(0).first_signaled, 0);

    // Reset and query point 0, then timeline-signal point 7.
    user.write_struct(
        0,
        DrmSyncobjArray {
            handles: handles_ptr,
            count_handles: 1,
            pad: 0,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_RESET, 0, &mut user), Ok(0));
    let points_ptr = user.ptr(256);
    user.write_u64s(256, &[7]);
    user.write_struct(
        0,
        DrmSyncobjTimelineArray {
            handles: handles_ptr,
            points: points_ptr,
            count_handles: 1,
            flags: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, 0, &mut user),
        Ok(0)
    );
    user.write_u64s(256, &[0]);
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_QUERY, 0, &mut user), Ok(0));
    assert_eq!(user.read_u64s(256, 1), vec![7]);

    // Timeline wait for point 7 succeeds, point 8 times out.
    user.write_u64s(256, &[7]);
    user.write_struct(
        0,
        DrmSyncobjTimelineWait {
            handles: handles_ptr,
            points: points_ptr,
            timeout_nsec: 0,
            count_handles: 1,
            flags: DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL,
            first_signaled: 0,
            pad: 0,
            deadline_nsec: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, 0, &mut user),
        Ok(0)
    );
    user.write_u64s(256, &[8]);
    assert_eq!(
        ioctl(&file, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, 0, &mut user),
        Err(KernelError::Abi(Errno::ETIMEDOUT))
    );

    // Unsynchronized transfer to a second syncobj.
    user.write_struct(
        0,
        DrmSyncobjCreate {
            handle: 0,
            flags: 0,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_CREATE, 0, &mut user), Ok(0));
    let second = user.read_struct::<DrmSyncobjCreate>(0).handle;
    user.write_struct(
        0,
        DrmSyncobjTransfer {
            src_handle: handle,
            dst_handle: second,
            src_point: 5,
            dst_point: 4,
            flags: 0,
            pad: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_SYNCOBJ_TRANSFER, 0, &mut user),
        Ok(0)
    );
    user.write_u64s(128, &[u64::from(second)]);
    user.write_u64s(256, &[0]);
    user.write_struct(
        0,
        DrmSyncobjTimelineArray {
            handles: handles_ptr,
            points: points_ptr,
            count_handles: 1,
            flags: 0,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_QUERY, 0, &mut user), Ok(0));
    assert_eq!(user.read_u64s(256, 1), vec![4]);

    // Syncobj sync_file export is recognized but unsupported.
    user.write_struct(
        0,
        DrmSyncobjHandle {
            handle,
            flags: 0,
            fd: 0,
            pad: 0,
            point: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, 0, &mut user),
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    );

    for target in [handle, second] {
        user.write_struct(
            0,
            DrmSyncobjDestroy {
                handle: target,
                pad: 0,
            },
        );
        assert_eq!(ioctl(&file, DRM_IOCTL_SYNCOBJ_DESTROY, 0, &mut user), Ok(0));
    }
}

fn atomic_objects(
    file: &DrmFile,
    user: &mut FakeUser,
    objects: &[(u32, &[(u32, u64)])],
    flags: u32,
) -> KernelResult<i64> {
    let count = objects.len();
    let objs = user.ptr(2048);
    let counts = user.ptr(2304);
    let props = user.ptr(2560);
    let values = user.ptr(3072);
    let mut prop_ids = Vec::new();
    let mut prop_values = Vec::new();
    let mut object_ids = Vec::new();
    let mut object_counts = Vec::new();
    for (obj, entries) in objects {
        object_ids.push(*obj);
        object_counts.push(entries.len() as u32);
        for &(prop, value) in *entries {
            prop_ids.push(prop);
            prop_values.push(value);
        }
    }
    assert!(prop_ids.len() <= 32);
    user.write_u32s(2048, &object_ids);
    user.write_u32s(2304, &object_counts);
    user.write_u32s(2560, &prop_ids);
    user.write_u64s(3072, &prop_values);
    user.write_struct(
        0,
        DrmModeAtomic {
            flags,
            count_objs: count as u32,
            objs_ptr: objs,
            count_props_ptr: counts,
            props_ptr: props,
            prop_values_ptr: values,
            reserved: 0,
            user_data: 0,
        },
    );
    ioctl(file, DRM_IOCTL_MODE_ATOMIC, 0, user)
}

#[test]
fn cursor_plane_gamma_lut_and_in_formats_are_accepted() {
    let file = file();
    let mut user = FakeUser::new();
    // Enable a 64x64 primary scanout first.
    let primary = create_dumb(&file, 64, 64);
    let primary_fb = add_fb2(&file, &primary);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    // Build SETCRTC request directly.
    let conns = user.ptr(128);
    user.write_u32s(128, &[MOCK_CONNECTOR_ID]);
    user.write_struct(
        0,
        DrmModeCrtc {
            set_connectors_ptr: conns,
            count_connectors: 1,
            crtc_id: MOCK_CRTC_ID,
            fb_id: primary_fb,
            x: 0,
            y: 0,
            gamma_size: 0,
            mode_valid: 1,
            mode,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_MODE_SETCRTC, 0, &mut user), Ok(0));

    file.set_client_cap(DRM_CLIENT_CAP_ATOMIC, 1).unwrap();
    // Cursor plane with a 16x16 ARGB buffer.
    let cursor = create_dumb(&file, 16, 16);
    let cursor_fb = add_fb2(&file, &cursor);
    let commit = [
        (PROP_CRTC_ID, u64::from(MOCK_CRTC_ID)),
        (PROP_FB_ID, u64::from(cursor_fb)),
        (PROP_CRTC_X, 4),
        (PROP_CRTC_Y, 5),
        (PROP_CRTC_W, 16),
        (PROP_CRTC_H, 16),
        (PROP_SRC_W, 16 << 16),
        (PROP_SRC_H, 16 << 16),
    ];
    assert_eq!(
        atomic_objects(
            &file,
            &mut user,
            &[(CURSOR_PLANE_ID, &commit)],
            DRM_MODE_ATOMIC_ALLOW_MODESET
        ),
        Ok(0)
    );
    let (ids, values, _) = object_properties(&file, CURSOR_PLANE_ID, DRM_MODE_OBJECT_PLANE);
    let type_index = ids
        .iter()
        .position(|id| *id == crate::drm::props::PROP_TYPE)
        .unwrap();
    assert_eq!(values[type_index], 2);
    let fb_index = ids.iter().position(|id| *id == PROP_FB_ID).unwrap();
    assert_eq!(values[fb_index], u64::from(cursor_fb));

    // IN_FORMATS blob is advertised on the primary plane.
    let (ids, values, _) = object_properties(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE);
    let index = ids.iter().position(|id| *id == PROP_IN_FORMATS).unwrap();
    let blob_id = values[index] as u32;
    assert!(blob_id != 0);
    user.write_struct(
        0,
        DrmModeGetBlob {
            blob_id,
            length: 0,
            data: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_MODE_GETPROPBLOB, 0, &mut user),
        Ok(0)
    );
    let blob_len = user.read_struct::<DrmModeGetBlob>(0).length as usize;
    let data_ptr = user.ptr(1024);
    user.write_struct(
        0,
        DrmModeGetBlob {
            blob_id,
            length: blob_len as u32,
            data: data_ptr,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_MODE_GETPROPBLOB, 0, &mut user),
        Ok(0)
    );
    let formats = user.read_bytes(1024, blob_len);
    assert_eq!(blob_len, 56);
    assert_eq!(u32::from_le_bytes(formats[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(formats[8..12].try_into().unwrap()), 2);

    // Connector EDID blob.
    let (ids, values, _) = object_properties(&file, MOCK_CONNECTOR_ID, DRM_MODE_OBJECT_CONNECTOR);
    let edid_index = ids.iter().position(|id| *id == PROP_EDID).unwrap();
    assert!(values[edid_index] != 0);

    // Gamma LUT: valid 1536-byte blob accepted, wrong length rejected.
    let lut = vec![0u8; GAMMA_LUT_BYTES];
    user.write_bytes(1024, &lut);
    let data = user.ptr(1024);
    user.write_struct(
        0,
        DrmModeCreateBlob {
            data,
            length: GAMMA_LUT_BYTES as u32,
            blob_id: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_MODE_CREATEPROPBLOB, 0, &mut user),
        Ok(0)
    );
    let lut_blob = user.read_struct::<DrmModeCreateBlob>(0).blob_id;
    assert_eq!(
        atomic_objects(
            &file,
            &mut user,
            &[(MOCK_CRTC_ID, &[(PROP_GAMMA_LUT, u64::from(lut_blob))])],
            0
        ),
        Ok(0)
    );
    assert_eq!(
        property_value(&file, MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC, PROP_GAMMA_LUT),
        u64::from(lut_blob)
    );
    user.write_struct(
        0,
        DrmModeCreateBlob {
            data,
            length: 4,
            blob_id: 0,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_MODE_CREATEPROPBLOB, 0, &mut user),
        Ok(0)
    );
    let bad_blob = user.read_struct::<DrmModeCreateBlob>(0).blob_id;
    assert_eq!(
        atomic_objects(
            &file,
            &mut user,
            &[(MOCK_CRTC_ID, &[(PROP_GAMMA_LUT, u64::from(bad_blob))])],
            0
        ),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn vt_switch_revokes_drm_master_and_allows_reacquisition() {
    let backend = alloc::sync::Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend.clone());
    assert!(first.is_master());
    assert!(!second.is_master());
    backend.revoke_master();
    assert!(!first.is_master());
    let mut user = FakeUser::new();
    assert_eq!(ioctl(&second, DRM_IOCTL_SET_MASTER, 0, &mut user), Ok(0));
    assert!(second.is_master());
    // The old session can reacquire after the new master drops it.
    assert_eq!(ioctl(&second, DRM_IOCTL_DROP_MASTER, 0, &mut user), Ok(0));
    assert_eq!(ioctl(&first, DRM_IOCTL_SET_MASTER, 0, &mut user), Ok(0));
    assert!(first.is_master());

    // Queue-sequence completes immediately with a CRTC_SEQUENCE event.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmCrtcQueueSequence {
            crtc_id: MOCK_CRTC_ID,
            flags: 0,
            sequence: 1,
            user_data: 0x55,
        },
    );
    assert_eq!(
        ioctl(&first, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, 0, &mut user),
        Ok(0)
    );
    let mut buffer = [0u8; 32];
    let read = CharDevice::read(&first, 0, &mut buffer).unwrap();
    assert_eq!(read, 32);
    assert_eq!(u32::from_le_bytes(buffer[0..4].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(buffer[4..8].try_into().unwrap()), 32);
    assert_eq!(u64::from_le_bytes(buffer[8..16].try_into().unwrap()), 0x55);
}

#[test]
fn legacy_gamma_get_and_set_roundtrip() {
    let file = file();
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeCrtcLut {
            crtc_id: MOCK_CRTC_ID,
            gamma_size: 0,
            red: 0,
            green: 0,
            blue: 0,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_MODE_GETGAMMA, 0, &mut user), Ok(0));
    assert_eq!(
        user.read_struct::<DrmModeCrtcLut>(0).gamma_size,
        crate::drm::props::GAMMA_LUT_SIZE
    );

    let red_ptr = user.ptr(512);
    let green_ptr = user.ptr(1024);
    let blue_ptr = user.ptr(1536);
    for index in 0..256usize {
        let value = (index as u16).to_le_bytes();
        user.write_bytes(512 + index * 2, &value);
        user.write_bytes(1024 + index * 2, &value);
        user.write_bytes(1536 + index * 2, &value);
    }
    user.write_struct(
        0,
        DrmModeCrtcLut {
            crtc_id: MOCK_CRTC_ID,
            gamma_size: 256,
            red: red_ptr,
            green: green_ptr,
            blue: blue_ptr,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_MODE_SETGAMMA, 0, &mut user), Ok(0));

    let out_red = user.ptr(2560);
    let out_green = user.ptr(2576);
    let out_blue = user.ptr(2592);
    user.write_struct(
        0,
        DrmModeCrtcLut {
            crtc_id: MOCK_CRTC_ID,
            gamma_size: 4,
            red: out_red,
            green: out_green,
            blue: out_blue,
        },
    );
    assert_eq!(ioctl(&file, DRM_IOCTL_MODE_GETGAMMA, 0, &mut user), Ok(0));
    let values = user.read_bytes(2560, 8);
    assert_eq!(u16::from_le_bytes([values[0], values[1]]), 0);
    assert_eq!(u16::from_le_bytes([values[6], values[7]]), 3);
    // Wrong gamma size is rejected.
    user.write_struct(
        0,
        DrmModeCrtcLut {
            crtc_id: MOCK_CRTC_ID,
            gamma_size: 128,
            red: red_ptr,
            green: green_ptr,
            blue: blue_ptr,
        },
    );
    assert_eq!(
        ioctl(&file, DRM_IOCTL_MODE_SETGAMMA, 0, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}
