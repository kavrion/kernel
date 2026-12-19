//! Extended backend tests: master, properties, blobs, atomic and GEM sharing.

use super::*;
use alloc::sync::Arc;
use kernel_gfx::drm::*;

fn backend() -> Arc<DrmBackend> {
    Arc::new(DrmBackend::new())
}

#[test]
fn caps_report_only_supported_features() {
    let device = backend();
    assert_eq!(device.get_cap(DRM_CAP_DUMB_BUFFER), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_TIMESTAMP_MONOTONIC), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_CRTC_IN_VBLANK_EVENT), Ok(1));
    assert_eq!(
        device.get_cap(DRM_CAP_PRIME),
        Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT)
    );
    assert_eq!(device.get_cap(DRM_CAP_ASYNC_PAGE_FLIP), Ok(0));
    assert_eq!(device.get_cap(DRM_CAP_SYNCOBJ), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_SYNCOBJ_TIMELINE), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_ADDFB2_MODIFIERS), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_CURSOR_WIDTH), Ok(64));
    assert_eq!(device.get_cap(DRM_CAP_CURSOR_HEIGHT), Ok(64));
}

#[test]
fn master_is_exclusive_and_releasable() {
    let device = backend();
    assert!(!device.is_master(1));
    assert_eq!(device.acquire_master(1), Ok(()));
    assert!(device.is_master(1));
    assert_eq!(device.acquire_master(1), Ok(()));
    assert_eq!(device.acquire_master(2), Err(DrmError::AccessDenied));
    assert!(!device.is_master(2));
    assert_eq!(device.release_master(2), Err(DrmError::AccessDenied));
    assert_eq!(device.release_master(1), Ok(()));
    assert_eq!(device.acquire_master(2), Ok(()));
    assert!(device.is_master(2));
}

#[test]
fn connector_properties_and_plane_metadata_are_coherent() {
    let device = backend();
    let props = device
        .object_properties(MOCK_CONNECTOR_ID, DRM_MODE_OBJECT_CONNECTOR)
        .unwrap();
    assert_eq!(props.len(), 3);
    assert_eq!(props[0], (crate::drm::props::PROP_DPMS, 0));
    assert_eq!(props[1], (crate::drm::props::PROP_CRTC_ID, 0));
    assert_eq!(props[2].0, crate::drm::props::PROP_EDID);
    assert!(props[2].1 != 0);
    let edid = device.get_blob(props[2].1 as u32).unwrap();
    assert_eq!(edid.len(), 128);
    assert_eq!(
        &edid[..8],
        &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
    );

    let crtc_props = device
        .object_properties(MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC)
        .unwrap();
    assert_eq!(crtc_props.len(), 6);
    assert_eq!(crtc_props[0], (crate::drm::props::PROP_ACTIVE, 0));
    assert_eq!(crtc_props[1], (crate::drm::props::PROP_MODE_ID, 0));
    assert_eq!(crtc_props[2], (crate::drm::props::PROP_GAMMA_LUT_SIZE, 0));
    assert_eq!(crtc_props[3], (crate::drm::props::PROP_DEGAMMA_LUT_SIZE, 0));
    assert_eq!(crtc_props[4], (crate::drm::props::PROP_GAMMA_LUT, 0));
    assert_eq!(crtc_props[5], (crate::drm::props::PROP_DEGAMMA_LUT, 0));

    let plane = device
        .plane_info(crate::drm::props::PRIMARY_PLANE_ID)
        .unwrap();
    assert_eq!(plane.crtc_id, 0);
    assert_eq!(plane.fb_id, 0);
    assert_eq!(plane.possible_crtcs, 1);
    let cursor = device
        .plane_info(crate::drm::props::CURSOR_PLANE_ID)
        .unwrap();
    assert_eq!(cursor.id, crate::drm::props::CURSOR_PLANE_ID);
    assert_eq!(device.plane_info(99), Err(DrmError::NotFound));
}

#[test]
fn object_properties_any_resolves_crtc_connector_and_plane() {
    let device = backend();
    let crtc = device
        .object_properties(MOCK_CRTC_ID, DRM_MODE_OBJECT_ANY)
        .unwrap();
    assert!(crtc.contains(&(crate::drm::props::PROP_ACTIVE, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_MODE_ID, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_CRTC_ID, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_DPMS, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_GAMMA_LUT_SIZE, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_DEGAMMA_LUT_SIZE, 0)));

    let plane = device
        .object_properties(crate::drm::props::PRIMARY_PLANE_ID, DRM_MODE_OBJECT_ANY)
        .unwrap();
    assert_eq!(
        plane
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_TYPE)
            .map(|(_, value)| *value),
        Some(1)
    );
    assert!(plane.contains(&(crate::drm::props::PROP_FB_ID, 0)));
    assert!(plane.contains(&(crate::drm::props::PROP_CRTC_W, 0)));

    assert_eq!(
        device.object_properties(99, DRM_MODE_OBJECT_ANY),
        Err(DrmError::NotFound)
    );
    assert_eq!(
        device.object_properties(99, 0xdead),
        Err(DrmError::InvalidArgument)
    );
}

#[test]
fn add_fb2_accepts_linear_modifier_flag_and_ignores_unflagged_modifiers() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(1280, 800, 32)).unwrap();
    let base = DrmModeFbCmd2 {
        width: 1280,
        height: 800,
        pixel_format: DRM_FORMAT_XRGB8888,
        handles: [dumb.handle, 0, 0, 0],
        pitches: [dumb.pitch, 0, 0, 0],
        ..DrmModeFbCmd2::default()
    };
    // GBM/Mesa may pass DRM_MODE_FB_MODIFIERS with LINEAR (0).
    let mut linear = base;
    linear.flags = DRM_MODE_FB_MODIFIERS;
    let fb = device.add_fb2(linear).unwrap();
    assert_eq!(device.get_fb2(fb).unwrap().fb_id, fb);
    device.remove_fb(fb).unwrap();

    // Non-linear modifiers are rejected when the modifiers flag is set.
    let mut tiled = base;
    tiled.flags = DRM_MODE_FB_MODIFIERS;
    tiled.modifier[0] = 1;
    assert_eq!(device.add_fb2(tiled), Err(DrmError::InvalidArgument));

    // Without the modifiers flag Linux ignores modifier[].
    let mut ignored = base;
    ignored.modifier[0] = 1;
    device.add_fb2(ignored).unwrap();

    let mut interlaced = base;
    interlaced.flags = DRM_MODE_FB_INTERLACED;
    assert_eq!(device.add_fb2(interlaced), Err(DrmError::InvalidArgument));
    let mut unknown = base;
    unknown.flags = 0x10;
    assert_eq!(device.add_fb2(unknown), Err(DrmError::InvalidArgument));
}

#[test]
fn blobs_are_refcounted_against_mode_state() {
    let device = backend();
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let data = crate::drm::props::encode_mode_info(&mode);
    let blob = device.create_blob(data.clone()).unwrap();
    assert_eq!(device.get_blob(blob).unwrap(), data);
    assert_eq!(device.destroy_blob(blob), Ok(()));
    assert_eq!(device.get_blob(blob), Err(DrmError::NotFound));
    assert_eq!(device.destroy_blob(blob), Err(DrmError::NotFound));
}

#[test]
fn atomic_commit_activates_disables_and_flips() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(DrmModeFbCmd2 {
            width: 64,
            height: 64,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let mode_blob = device
        .create_blob(crate::drm::props::encode_mode_info(&mode))
        .unwrap();
    let props = [
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: crate::drm::props::PROP_ACTIVE,
            value: 1,
        },
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: crate::drm::props::PROP_MODE_ID,
            value: u64::from(mode_blob),
        },
        AtomicProp {
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: DRM_MODE_OBJECT_CONNECTOR,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_FB_ID,
            value: u64::from(fb),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_W,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_H,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_SRC_W,
            value: 64 << 16,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_SRC_H,
            value: 64 << 16,
        },
    ];
    let checked = device.atomic_commit(&props, true).unwrap();
    assert!(!checked.changed);
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());

    let applied = device.atomic_commit(&props, false).unwrap();
    assert!(applied.active);
    assert_eq!(applied.fb_id, fb);
    assert_eq!(device.get_crtc(MOCK_CRTC_ID).unwrap().fb_id, fb);
    assert_eq!(device.vblank_sequence(), 1);
    assert_eq!(
        device
            .object_properties(MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC)
            .unwrap()[0]
            .1,
        1
    );
    assert_eq!(
        device
            .object_properties(crate::drm::props::PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE)
            .unwrap()
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_FB_ID)
            .unwrap()
            .1,
        u64::from(fb)
    );
    // Disabling clears the pipeline coherently.
    let disable = [AtomicProp {
        obj_id: MOCK_CRTC_ID,
        obj_type: DRM_MODE_OBJECT_CRTC,
        prop_id: crate::drm::props::PROP_ACTIVE,
        value: 0,
    }];
    device.atomic_commit(&disable, false).unwrap();
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(device.vblank_sequence(), 1);
    assert_eq!(
        device
            .object_properties(crate::drm::props::PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE)
            .unwrap()
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_FB_ID)
            .unwrap()
            .1,
        0
    );
    assert_eq!(device.destroy_blob(mode_blob), Ok(()));
}

#[test]
fn atomic_rejects_scaled_or_partial_plane_geometry() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(DrmModeFbCmd2 {
            width: 64,
            height: 64,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let mode_blob = device
        .create_blob(crate::drm::props::encode_mode_info(&mode))
        .unwrap();
    let props = [
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: crate::drm::props::PROP_ACTIVE,
            value: 1,
        },
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: crate::drm::props::PROP_MODE_ID,
            value: u64::from(mode_blob),
        },
        AtomicProp {
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: DRM_MODE_OBJECT_CONNECTOR,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_FB_ID,
            value: u64::from(fb),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_W,
            value: 32,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_CRTC_H,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_SRC_W,
            value: 64 << 16,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: crate::drm::props::PROP_SRC_H,
            value: 64 << 16,
        },
    ];
    assert_eq!(
        device.atomic_commit(&props, false).err(),
        Some(DrmError::InvalidArgument)
    );
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(device.destroy_blob(mode_blob), Ok(()));
}

#[test]
fn simple_framebuffer_backend_keeps_memory_semantics_and_dpms_state() {
    let device: Arc<dyn DrmBackendOps> = Arc::new(SimpleFramebufferBackend::new(128, 96));
    assert_eq!(device.kind(), BackendKind::SimpleFramebuffer);
    assert_eq!(device.kind().name(), "simpledrm");
    let mut modes = [DrmModeModeInfo::default(); 2];
    let mut encoders = [0u32; 2];
    let connector = device
        .get_connector(MOCK_CONNECTOR_ID, &mut encoders, &mut modes)
        .unwrap();
    assert_eq!(modes[0].geometry(), (128, 96, 60));
    assert_eq!(connector.mode_count, 1);
    assert_eq!(device.connector_dpms(), DRM_MODE_DPMS_ON);

    let dumb = device.create_dumb(DumbBuffer::new(128, 96, 32)).unwrap();
    let fb = device
        .add_fb2(DrmModeFbCmd2 {
            width: 128,
            height: 96,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = KmsMode::new(128, 96, 60);
    let connectors = [MOCK_CONNECTOR_ID];
    assert_eq!(
        device.set_crtc(&SetCrtcRequest::new(
            MOCK_CRTC_ID,
            fb,
            Some(mode),
            &connectors
        )),
        Ok(())
    );
    assert!(device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(
        device.set_object_property(
            MOCK_CONNECTOR_ID,
            DRM_MODE_OBJECT_CONNECTOR,
            crate::drm::props::PROP_DPMS,
            u64::from(DRM_MODE_DPMS_OFF),
        ),
        Ok(())
    );
    assert_eq!(device.connector_dpms(), DRM_MODE_DPMS_OFF);
    assert_eq!(device.page_flip(PageFlip::new(MOCK_CRTC_ID, fb, 0)), Ok(()));
    let edid = device.connector_edid().unwrap();
    assert_eq!(edid.len(), 128);
}
