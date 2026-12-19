//! Modeset, blob, page-flip, event and plane ioctl tests.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use crate::drm::props::{
    PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_ID, PROP_CRTC_W, PROP_DPMS, PROP_FB_ID, PROP_MODE_ID,
    PROP_SRC_W,
};

use super::super::dispatch_with;
use super::support::*;

#[test]
fn modeset_blob_getcrtc_page_flip_and_events() {
    let file = file();
    let dumb = create_dumb(&file, 64, 64);
    let fb = add_fb2(&file, &dumb);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let blob = create_mode_blob(&file, &mode);

    // GETPROPBLOB two-call and DESTROYPROPBLOB.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeGetBlob {
            blob_id: blob,
            length: 0,
            data: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPBLOB, arg, &mut user),
        Ok(0)
    );
    let first = user.read_struct::<DrmModeGetBlob>(0);
    assert_eq!(
        first.length as usize,
        crate::drm::props::encode_mode_info(&mode).len()
    );
    let data_ptr = user.ptr(512);
    user.write_struct(
        0,
        DrmModeGetBlob {
            blob_id: blob,
            length: first.length,
            data: data_ptr,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPBLOB, arg, &mut user),
        Ok(0)
    );
    let raw = user.read_bytes(512, first.length as usize);
    assert_eq!(crate::drm::props::decode_mode_info(&raw), Some(mode));
    user.write_struct(
        0,
        DrmModeGetBlob {
            blob_id: 99,
            length: 0,
            data: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_GETPROPBLOB, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );

    // SETCRTC with connector array.
    let connectors = user.ptr(1024);
    user.write_u32s(1024, &[MOCK_CONNECTOR_ID]);
    user.write_struct(
        0,
        DrmModeCrtc {
            set_connectors_ptr: connectors,
            count_connectors: 1,
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            mode_valid: 1,
            mode,
            ..Default::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETCRTC, arg, &mut user),
        Ok(0)
    );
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
    assert_eq!(crtc.fb_id, fb);
    assert_eq!(crtc.mode_valid, 1);
    assert_eq!(crtc.mode.geometry(), (64, 64, 60));

    assert_eq!(
        property_value(&file, MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC, PROP_ACTIVE),
        1
    );
    let active_blob = property_value(&file, MOCK_CRTC_ID, DRM_MODE_OBJECT_CRTC, PROP_MODE_ID);
    assert_ne!(active_blob, 0);
    assert_eq!(
        property_value(
            &file,
            MOCK_CONNECTOR_ID,
            DRM_MODE_OBJECT_CONNECTOR,
            PROP_CRTC_ID
        ),
        u64::from(MOCK_CRTC_ID)
    );
    assert_eq!(
        property_value(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE, PROP_CRTC_ID),
        u64::from(MOCK_CRTC_ID)
    );
    assert_eq!(
        property_value(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE, PROP_FB_ID),
        u64::from(fb)
    );
    assert_eq!(
        property_value(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE, PROP_CRTC_W),
        64
    );
    assert_eq!(
        property_value(&file, PRIMARY_PLANE_ID, DRM_MODE_OBJECT_PLANE, PROP_SRC_W),
        64 << 16
    );

    // PAGE_FLIP synchronous without event.
    user.write_struct(
        0,
        DrmModeCrtcPageFlip {
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: 0,
            reserved: 0,
            user_data: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_PAGE_FLIP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(file.poll_events(0x0001), 0);
    assert!(matches!(
        file.read_events(&mut [0u8; 64]),
        Err(KernelError::WouldBlock)
    ));

    // PAGE_FLIP with EVENT queues a 32-byte FLIP_COMPLETE event.
    user.write_struct(
        0,
        DrmModeCrtcPageFlip {
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: DRM_MODE_PAGE_FLIP_EVENT,
            reserved: 0,
            user_data: 0x1234,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_PAGE_FLIP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(file.poll_events(0x0001), 0x0001);
    let mut events = [0u8; 64];
    let read = file.read_events(&mut events).unwrap();
    assert_eq!(read, 32);
    assert_eq!(
        u32::from_le_bytes(events[0..4].try_into().unwrap()),
        DRM_EVENT_FLIP_COMPLETE
    );
    assert_eq!(u32::from_le_bytes(events[4..8].try_into().unwrap()), 32);
    assert_eq!(
        u64::from_le_bytes(events[8..16].try_into().unwrap()),
        0x1234
    );
    assert!(u32::from_le_bytes(events[24..28].try_into().unwrap()) >= 1);
    assert_eq!(
        u32::from_le_bytes(events[28..32].try_into().unwrap()),
        MOCK_CRTC_ID
    );
    assert_eq!(file.poll_events(0x0001), 0);

    // Unsupported flip flags and reserved validation.
    user.write_struct(
        0,
        DrmModeCrtcPageFlip {
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: DRM_MODE_PAGE_FLIP_ASYNC,
            reserved: 0,
            user_data: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_PAGE_FLIP, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmModeCrtcPageFlip {
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: 0,
            reserved: 1,
            user_data: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_PAGE_FLIP, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // WAIT_VBLANK relative with EVENT.
    user.write_struct(
        0,
        DrmWaitVblankRequest {
            type_: DRM_VBLANK_RELATIVE | DRM_VBLANK_EVENT,
            sequence: 1,
            signal: 0x55,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_WAIT_VBLANK, arg, &mut user),
        Ok(0)
    );
    let reply = user.read_struct::<DrmWaitVblankReply>(0);
    assert_eq!(reply.type_, DRM_VBLANK_RELATIVE | DRM_VBLANK_EVENT);
    assert!(reply.sequence >= 1);
    let mut events = [0u8; 32];
    assert_eq!(file.read_events(&mut events).unwrap(), 32);
    assert_eq!(
        u32::from_le_bytes(events[0..4].try_into().unwrap()),
        DRM_EVENT_VBLANK
    );
    assert_eq!(u64::from_le_bytes(events[8..16].try_into().unwrap()), 0x55);
    user.write_struct(
        0,
        DrmWaitVblankRequest {
            type_: 0x1000_0000,
            sequence: 0,
            signal: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_WAIT_VBLANK, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // DIRTYFB validation.
    let clips = user.ptr(1280);
    user.write_bytes(1280, &[0u8; 8]);
    user.write_struct(
        0,
        DrmModeFbDirtyCmd {
            fb_id: fb,
            flags: 0,
            color: 0,
            num_clips: 1,
            clips_ptr: clips,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DIRTYFB, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmModeFbDirtyCmd {
            fb_id: fb,
            flags: 0,
            color: 0,
            num_clips: 257,
            clips_ptr: clips,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DIRTYFB, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmModeFbDirtyCmd {
            fb_id: 99,
            flags: 0,
            color: 0,
            num_clips: 0,
            clips_ptr: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DIRTYFB, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    user.write_struct(
        0,
        DrmModeFbDirtyCmd {
            fb_id: fb,
            flags: 0,
            color: 0,
            num_clips: 1,
            clips_ptr: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DIRTYFB, arg, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );

    // Legacy SETPROPERTY for DPMS.
    user.write_struct(
        0,
        DrmModeConnectorSetProperty {
            value: 3,
            prop_id: PROP_DPMS,
            connector_id: MOCK_CONNECTOR_ID,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETPROPERTY, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        property_value(
            &file,
            MOCK_CONNECTOR_ID,
            DRM_MODE_OBJECT_CONNECTOR,
            PROP_DPMS
        ),
        3
    );
    user.write_struct(
        0,
        DrmModeConnectorSetProperty {
            value: 9,
            prop_id: PROP_DPMS,
            connector_id: MOCK_CONNECTOR_ID,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETPROPERTY, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // SETPLANE coherent primary-plane updates.
    user.write_struct(
        0,
        DrmModeSetPlane {
            plane_id: PRIMARY_PLANE_ID,
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: 0,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: 64,
            crtc_h: 64,
            src_x: 0,
            src_y: 0,
            src_h: 64 << 16,
            src_w: 64 << 16,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETPLANE, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmModeSetPlane {
            plane_id: PRIMARY_PLANE_ID,
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb,
            flags: 0,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: 32,
            crtc_h: 64,
            src_x: 0,
            src_y: 0,
            src_h: 64 << 16,
            src_w: 64 << 16,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETPLANE, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmModeSetPlane {
            plane_id: PRIMARY_PLANE_ID,
            crtc_id: 0,
            fb_id: 0,
            flags: 0,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: 0,
            crtc_h: 0,
            src_x: 0,
            src_y: 0,
            src_h: 0,
            src_w: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETPLANE, arg, &mut user),
        Ok(0)
    );

    // Internal legacy mode blobs are not owned by userland.
    user.write_struct(
        0,
        DrmModeDestroyBlob {
            blob_id: active_blob as u32,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DESTROYPROPBLOB, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    user.write_struct(0, DrmModeDestroyBlob { blob_id: blob });
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DESTROYPROPBLOB, arg, &mut user),
        Ok(0)
    );
    user.write_struct(0, DrmModeDestroyBlob { blob_id: blob });
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_DESTROYPROPBLOB, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
}

#[test]
fn legacy_page_flips_queue_events_without_waiting_for_reads() {
    let file = file();
    let first = create_dumb(&file, 64, 64);
    let fb_first = add_fb2(&file, &first);
    let second = create_dumb(&file, 64, 64);
    let fb_second = add_fb2(&file, &second);
    let mode = DrmModeModeInfo::new(64, 64, 60);
    let mut user = FakeUser::new();
    let connectors = user.ptr(1024);
    user.write_u32s(1024, &[MOCK_CONNECTOR_ID]);
    user.write_struct(
        0,
        DrmModeCrtc {
            set_connectors_ptr: connectors,
            count_connectors: 1,
            crtc_id: MOCK_CRTC_ID,
            fb_id: fb_first,
            mode_valid: 1,
            mode,
            ..Default::default()
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_SETCRTC, arg, &mut user),
        Ok(0)
    );

    // Two flips are issued back-to-back while the first event is still
    // unread. Neither may fail with EBUSY; both completion events stay in
    // FIFO order with increasing sequence numbers.
    for (fb, cookie) in [(fb_second, 0x11u64), (fb_first, 0x22u64)] {
        user.write_struct(
            0,
            DrmModeCrtcPageFlip {
                crtc_id: MOCK_CRTC_ID,
                fb_id: fb,
                flags: DRM_MODE_PAGE_FLIP_EVENT,
                reserved: 0,
                user_data: cookie,
            },
        );
        assert_eq!(
            dispatch_with(&file, DRM_IOCTL_MODE_PAGE_FLIP, arg, &mut user),
            Ok(0)
        );
    }
    assert_eq!(file.poll_events(0x0001), 0x0001);

    let mut events = [0u8; 64];
    assert_eq!(file.read_events(&mut events).unwrap(), 64);
    let cookies: Vec<u64> = [0usize, 32]
        .into_iter()
        .map(|offset| u64::from_le_bytes(events[offset + 8..offset + 16].try_into().unwrap()))
        .collect();
    let sequences: Vec<u32> = [0usize, 32]
        .into_iter()
        .map(|offset| u32::from_le_bytes(events[offset + 24..offset + 28].try_into().unwrap()))
        .collect();
    assert_eq!(cookies, vec![0x11, 0x22]);
    assert!(sequences[1] > sequences[0]);
    for offset in [0usize, 32] {
        assert_eq!(
            u32::from_le_bytes(events[offset..offset + 4].try_into().unwrap()),
            DRM_EVENT_FLIP_COMPLETE
        );
        assert_eq!(
            u32::from_le_bytes(events[offset + 28..offset + 32].try_into().unwrap()),
            MOCK_CRTC_ID
        );
    }
    assert_eq!(file.poll_events(0x0001), 0);
}
