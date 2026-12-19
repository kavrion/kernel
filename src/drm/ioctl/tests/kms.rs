//! Host tests for KMS resource, property, mode, plane and event ioctls.

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use crate::drm::props::{
    PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_ID, PROP_CRTC_X, PROP_DEGAMMA_LUT_SIZE, PROP_DPMS,
    PROP_FB_ID, PROP_GAMMA_LUT_SIZE, PROP_MODE_ID, PROP_TYPE,
};

use super::super::dispatch_with;
use super::super::user::Wire;
use super::support::*;

#[test]
fn resources_connector_planes_and_properties_are_exposed() {
    let file = file();
    let mut user = FakeUser::new();
    let fb_ptr = user.ptr(128);
    let crtc_ptr = user.ptr(192);
    let conn_ptr = user.ptr(256);
    let enc_ptr = user.ptr(320);
    user.write_struct(0, DrmModeCardRes::default());
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETRESOURCES, arg, &mut user),
        Ok(0)
    );
    let first = user.read_struct::<DrmModeCardRes>(0);
    assert_eq!(first.count_crtcs, 1);
    assert_eq!(first.count_connectors, 1);
    assert_eq!(first.count_encoders, 1);
    assert_eq!(first.max_width, DRM_MAX_DUMB_WIDTH);
    user.write_struct(
        0,
        DrmModeCardRes {
            fb_id_ptr: fb_ptr,
            crtc_id_ptr: crtc_ptr,
            connector_id_ptr: conn_ptr,
            encoder_id_ptr: enc_ptr,
            count_fbs: 2,
            count_crtcs: 2,
            count_connectors: 2,
            count_encoders: 2,
            ..DrmModeCardRes::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETRESOURCES, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_u32s(192, 1), vec![MOCK_CRTC_ID]);
    assert_eq!(user.read_u32s(256, 1), vec![MOCK_CONNECTOR_ID]);
    assert_eq!(user.read_u32s(320, 1), vec![MOCK_ENCODER_ID]);

    // GETENCODER / GETCRTC basics.
    user.write_struct(
        0,
        DrmModeGetEncoder {
            encoder_id: MOCK_ENCODER_ID,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETENCODER, arg, &mut user),
        Ok(0)
    );
    let encoder = user.read_struct::<DrmModeGetEncoder>(0);
    assert_eq!(encoder.encoder_type, DRM_MODE_ENCODER_VIRTUAL);
    assert_eq!(encoder.crtc_id, 0);
    user.write_struct(
        0,
        DrmModeCrtc {
            crtc_id: MOCK_CRTC_ID,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETCRTC, arg, &mut user),
        Ok(0)
    );
    let crtc = user.read_struct::<DrmModeCrtc>(0);
    assert_eq!(crtc.fb_id, 0);
    assert_eq!(crtc.mode_valid, 0);

    // GETCONNECTOR two-call with properties.
    let modes = user.ptr(512);
    let encoders = user.ptr(768);
    let props = user.ptr(832);
    let values = user.ptr(960);
    user.write_struct(
        0,
        DrmModeGetConnector {
            connector_id: MOCK_CONNECTOR_ID,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETCONNECTOR, arg, &mut user),
        Ok(0)
    );
    let first = user.read_struct::<DrmModeGetConnector>(0);
    assert_eq!(first.connector_type, DRM_MODE_CONNECTOR_VIRTUAL);
    assert_eq!(first.connection, DRM_MODE_CONNECTED);
    assert_eq!(first.count_modes, 1);
    assert_eq!(first.count_encoders, 1);
    assert_eq!(first.count_props, 3);
    user.write_struct(
        0,
        DrmModeGetConnector {
            encoders_ptr: encoders,
            modes_ptr: modes,
            props_ptr: props,
            prop_values_ptr: values,
            count_modes: 1,
            count_props: 3,
            count_encoders: 1,
            connector_id: MOCK_CONNECTOR_ID,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETCONNECTOR, arg, &mut user),
        Ok(0)
    );
    let second = user.read_struct::<DrmModeGetConnector>(0);
    assert_eq!(second.encoder_id, MOCK_ENCODER_ID);
    assert_eq!(user.read_u32s(768, 1), vec![MOCK_ENCODER_ID]);
    let mode =
        DrmModeModeInfo::decode(&user.read_bytes(512, core::mem::size_of::<DrmModeModeInfo>()));
    assert_eq!(mode.geometry(), (1024, 768, 60));
    assert_eq!(
        user.read_u32s(832, 3),
        vec![PROP_DPMS, PROP_CRTC_ID, crate::drm::props::PROP_EDID]
    );
    let properties = user.read_u64s(960, 3);
    assert_eq!(&properties[..2], &[0, 0]);
    assert!(properties[2] != 0);

    // GETPLANERESOURCES / GETPLANE with a primary plane.
    user.write_struct(
        0,
        DrmModeGetPlaneRes {
            plane_id_ptr: 0,
            count_planes: 0,
            pad: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPLANERESOURCES, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_struct::<DrmModeGetPlaneRes>(0).count_planes, 2);
    let planes = user.ptr(1024);
    user.write_struct(
        0,
        DrmModeGetPlaneRes {
            plane_id_ptr: planes,
            count_planes: 2,
            pad: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPLANERESOURCES, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        user.read_u32s(1024, 2),
        vec![PRIMARY_PLANE_ID, crate::drm::props::CURSOR_PLANE_ID]
    );
    let formats = user.ptr(1088);
    user.write_struct(
        0,
        DrmModeGetPlane {
            plane_id: PRIMARY_PLANE_ID,
            format_type_ptr: formats,
            count_format_types: 4,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPLANE, arg, &mut user),
        Ok(0)
    );
    let plane = user.read_struct::<DrmModeGetPlane>(0);
    assert_eq!(plane.possible_crtcs, 1);
    assert_eq!(plane.count_format_types, 2);
    assert_eq!(
        user.read_u32s(1088, 2),
        vec![DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888]
    );
    user.write_struct(
        0,
        DrmModeGetPlane {
            plane_id: 99,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPLANE, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );

    // GETPROPERTY metadata for enum, blob, range, signed range and object.
    user.write_struct(
        0,
        DrmModeGetProperty {
            prop_id: PROP_DPMS,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user),
        Ok(0)
    );
    let dpms = user.read_struct::<DrmModeGetProperty>(0);
    assert_eq!(dpms.flags, DRM_MODE_PROP_ENUM);
    assert_eq!(dpms.name[..5], *b"DPMS\0");
    assert_eq!(dpms.count_values, 4);
    assert_eq!(dpms.count_enum_blobs, 4);
    let vals = user.ptr(2048);
    let enums = user.ptr(2304);
    user.write_struct(
        0,
        DrmModeGetProperty {
            values_ptr: vals,
            enum_blob_ptr: enums,
            prop_id: PROP_DPMS,
            count_values: 4,
            count_enum_blobs: 4,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_u64s(2048, 4), vec![0, 1, 2, 3]);
    let enum_bytes = user.read_bytes(2304, 4 * 40);
    assert_eq!(&enum_bytes[8..11], b"On\0");
    assert_eq!(&enum_bytes[40 + 8..40 + 18], b"Standby\0\0\0");

    user.write_struct(
        0,
        DrmModeGetProperty {
            prop_id: PROP_MODE_ID,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user),
        Ok(0)
    );
    let mode_id = user.read_struct::<DrmModeGetProperty>(0);
    assert_eq!(mode_id.flags, DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC);
    assert_eq!(mode_id.count_values, 0);
    assert_eq!(&mode_id.name[..8], b"MODE_ID\0");

    user.write_struct(
        0,
        DrmModeGetProperty {
            prop_id: PROP_CRTC_X,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user),
        Ok(0)
    );
    let cx = user.read_struct::<DrmModeGetProperty>(0);
    assert_eq!(cx.flags, DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC);
    assert_eq!(cx.count_values, 2);
    let vals = user.ptr(2048);
    user.write_struct(
        0,
        DrmModeGetProperty {
            values_ptr: vals,
            prop_id: PROP_CRTC_X,
            count_values: 2,
            ..Default::default()
        },
    );
    dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user).unwrap();
    assert_eq!(
        user.read_u64s(2048, 2),
        vec![(i32::MIN as i64) as u64, i32::MAX as u64]
    );

    user.write_struct(
        0,
        DrmModeGetProperty {
            prop_id: PROP_FB_ID,
            ..Default::default()
        },
    );
    dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user).unwrap();
    let fb_prop = user.read_struct::<DrmModeGetProperty>(0);
    assert_eq!(fb_prop.flags, DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC);
    assert_eq!(fb_prop.count_values, 1);
    let vals = user.ptr(2048);
    user.write_struct(
        0,
        DrmModeGetProperty {
            values_ptr: vals,
            prop_id: PROP_FB_ID,
            count_values: 1,
            ..Default::default()
        },
    );
    dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user).unwrap();
    assert_eq!(user.read_u64s(2048, 1), vec![u64::from(DRM_MODE_OBJECT_FB)]);

    user.write_struct(
        0,
        DrmModeGetProperty {
            prop_id: 0xdead,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPERTY, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );

    // OBJ_GETPROPERTIES initial values.
    let (ids, values, count) = object_properties(&file, MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC);
    assert_eq!(count, 6);
    assert_eq!(
        ids,
        vec![
            PROP_ACTIVE,
            PROP_MODE_ID,
            PROP_GAMMA_LUT_SIZE,
            PROP_DEGAMMA_LUT_SIZE,
            crate::drm::props::PROP_GAMMA_LUT,
            crate::drm::props::PROP_DEGAMMA_LUT
        ]
    );
    assert_eq!(values, vec![0, 0, 0, 0, 0, 0]);
    let (ids, values, _) = object_properties(&file, MOCK_CONNECTOR_ID, DRM_MODE_OBJECT_CONNECTOR);
    assert_eq!(
        ids,
        vec![PROP_DPMS, PROP_CRTC_ID, crate::drm::props::PROP_EDID]
    );
    assert_eq!(&values[..2], &[0, 0]);
    assert!(values[2] != 0);
    let (ids, _, count) = object_properties(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE);
    assert_eq!(count, 12);
    assert!(ids.contains(&PROP_TYPE));
    assert!(ids.contains(&PROP_FB_ID));
    // Any-typed queries used by libdrm/Aquamarine's getDRMProp resolve the
    // object id across CRTC, connector, encoder and plane. The legacy ids
    // collide on 1, so CRTC and connector properties are merged.
    let (ids, values, count) = object_properties(&file, MOCK_CRTC_ID, DRM_MODE_OBJECT_ANY);
    assert_eq!(count, 9);
    assert!(ids.contains(&PROP_ACTIVE));
    assert!(ids.contains(&PROP_MODE_ID));
    assert!(ids.contains(&PROP_DPMS));
    assert!(ids.contains(&PROP_CRTC_ID));
    assert!(ids.contains(&PROP_GAMMA_LUT_SIZE));
    assert!(ids.contains(&PROP_DEGAMMA_LUT_SIZE));
    assert_eq!(&values[..8], &[0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(values[8] != 0);
    let (ids, values_plane, _) = object_properties(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_ANY);
    let type_index = ids.iter().position(|id| *id == PROP_TYPE).unwrap();
    assert_eq!(values_plane[type_index], 1);

    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            obj_id: 99,
            obj_type: DRM_MODE_OBJECT_ANY,
            ..Default::default()
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            obj_id: 99,
            obj_type: DRM_MODE_OBJECT_CRTC,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    user.write_struct(
        0,
        DrmModeObjGetProperties {
            obj_id: MOCK_CRTC_ID,
            obj_type: 0xdead,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}
