use super::*;
use kernel_drivers::virtio_gpu::{MockGpu, cmd};
use kernel_gfx::drm::{DRM_FORMAT_XRGB8888, KmsMode, MOCK_CONNECTOR_ID, MOCK_CRTC_ID};

fn backend() -> VirtioGpuBackend<MockGpu> {
    let gpu = VirtioGpu2D::new(MockGpu::new(), 1).expect("mock gpu");
    VirtioGpuBackend::new(gpu, 1024, 768)
}

fn fb_request(handle: u32, width: u32, height: u32, pitch: u32) -> DrmModeFbCmd2 {
    DrmModeFbCmd2 {
        width,
        height,
        pixel_format: DRM_FORMAT_XRGB8888,
        handles: [handle, 0, 0, 0],
        pitches: [pitch, 0, 0, 0],
        ..DrmModeFbCmd2::default()
    }
}

#[test]
fn create_scanout_flip_and_destroy_use_the_device() {
    let device = backend();
    assert_eq!(device.kind(), BackendKind::VirtioGpu);

    let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
    assert_eq!(device.inner.dumb_count(), 1);
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 0);

    let fb = device
        .add_fb2(fb_request(dumb.handle, 256, 128, dumb.pitch))
        .unwrap();
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 1);
    let connectors = [MOCK_CONNECTOR_ID];
    let mode = KmsMode::new(256, 128, 60);
    let set = SetCrtcRequest::new(MOCK_CRTC_ID, fb, Some(mode), &connectors);
    device.set_crtc(&set).unwrap();
    let scanout = device.state.lock().gpu.scanout(SCANOUT_ID);
    assert!(scanout.is_some());
    assert_eq!(
        device.state.lock().gpu.queue().scanout_resource(SCANOUT_ID),
        scanout
    );

    device
        .page_flip(PageFlip::new(MOCK_CRTC_ID, fb, 0))
        .unwrap();

    let disable = SetCrtcRequest::new(MOCK_CRTC_ID, 0, None, &[]);
    device.set_crtc(&disable).unwrap();
    assert_eq!(device.state.lock().gpu.scanout(SCANOUT_ID), None);

    device.remove_fb(fb).unwrap();
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 0);
    device.destroy_dumb(dumb.handle).unwrap();
    assert_eq!(device.inner.dumb_count(), 0);
}

#[test]
fn add_fb_recreates_a_released_resource() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(fb_request(dumb.handle, 64, 64, dumb.pitch))
        .unwrap();
    device.remove_fb(fb).unwrap();
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 0);

    let add = DrmModeFbCmd {
        width: 64,
        height: 64,
        pitch: dumb.pitch,
        bpp: 32,
        depth: 24,
        handle: dumb.handle,
        fb_id: 0,
    };
    let fb = device.add_fb(add).unwrap();
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 1);
    device.remove_fb(fb).unwrap();
    device.destroy_dumb(dumb.handle).unwrap();
}

#[test]
fn mapping_hooks_delegate_to_the_guest_frames() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
    let (base, length) = device.acquire_pages(dumb.handle, 32).unwrap();
    assert_eq!(length, 131_072);
    assert_ne!(base, 0);
    device.retain_pages(dumb.handle, 1);
    device.release_pages(dumb.handle, 33);
    device.mark_destroy_on_unmap(dumb.handle);
    device.destroy_dumb(dumb.handle).unwrap();
    assert_eq!(device.inner.dumb_count(), 0);
}

#[test]
fn destroy_is_busy_while_mapped_or_scanned_out() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(fb_request(dumb.handle, 64, 64, dumb.pitch))
        .unwrap();
    assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));
    device.remove_fb(fb).unwrap();
    device.destroy_dumb(dumb.handle).unwrap();
}

#[test]
fn error_mapping_is_stable() {
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Busy),
        DrmError::Busy
    );
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::NoFreeResource),
        DrmError::NoSpace
    );
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Timeout),
        DrmError::NotSupported
    );
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::Device(ResponseError::OutOfMemory)),
        DrmError::OutOfMemory
    );
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::InvalidRect),
        DrmError::InvalidArgument
    );
    assert_eq!(
        VirtioGpuBackend::<MockGpu>::drm_error(GpuError::ResourceNotFound(7)),
        DrmError::NotFound
    );
}

#[test]
fn atomic_commit_and_argb_framebuffer_program_scanout() {
    use crate::drm::backend::AtomicProp;
    use crate::drm::props::{
        PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W, PROP_FB_ID,
        PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W,
    };
    use kernel_gfx::drm::{
        DRM_FORMAT_ARGB8888, DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJECT_CRTC,
        DRM_MODE_OBJECT_PLANE, MOCK_CONNECTOR_ID,
    };

    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let mut request = fb_request(dumb.handle, 64, 64, dumb.pitch);
    request.pixel_format = DRM_FORMAT_ARGB8888;
    let fb = device.add_fb2(request).unwrap();
    assert_eq!(device.state.lock().gpu.queue().resource_count(), 1);

    let mode = DrmModeModeInfo::new(64, 64, 60);
    let blob = device
        .create_blob(crate::drm::props::encode_mode_info(&mode))
        .unwrap();
    let props = [
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: PROP_ACTIVE,
            value: 1,
        },
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: DRM_MODE_OBJECT_CRTC,
            prop_id: PROP_MODE_ID,
            value: u64::from(blob),
        },
        AtomicProp {
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: DRM_MODE_OBJECT_CONNECTOR,
            prop_id: PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_FB_ID,
            value: u64::from(fb),
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_CRTC_W,
            value: 64,
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_CRTC_H,
            value: 64,
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_SRC_W,
            value: 64 << 16,
        },
        AtomicProp {
            obj_id: PRIMARY_PLANE_ID,
            obj_type: DRM_MODE_OBJECT_PLANE,
            prop_id: PROP_SRC_H,
            value: 64 << 16,
        },
    ];
    let result = device.atomic_commit(&props, false).unwrap();
    assert!(result.active);
    let (scanout, resource) = {
        let state = device.state.lock();
        (
            state.gpu.scanout(SCANOUT_ID),
            state.gpu.queue().scanout_resource(SCANOUT_ID),
        )
    };
    assert!(scanout.is_some());
    assert_eq!(resource, scanout);
    let disable = [AtomicProp {
        obj_id: MOCK_CRTC_ID,
        obj_type: DRM_MODE_OBJECT_CRTC,
        prop_id: PROP_ACTIVE,
        value: 0,
    }];
    device.atomic_commit(&disable, false).unwrap();
    assert_eq!(device.state.lock().gpu.scanout(SCANOUT_ID), None);
    assert_eq!(device.destroy_blob(blob), Ok(()));
    device.remove_fb(fb).unwrap();
    device.destroy_dumb(dumb.handle).unwrap();
}

#[test]
fn active_atomic_commit_reflushes_same_framebuffer() {
    use crate::drm::backend::AtomicProp;
    use crate::drm::props::{PRIMARY_PLANE_ID, PROP_FB_ID};
    use kernel_gfx::drm::DRM_MODE_OBJECT_PLANE;

    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(fb_request(dumb.handle, 64, 64, dumb.pitch))
        .unwrap();
    let connectors = [MOCK_CONNECTOR_ID];
    let mode = KmsMode::new(64, 64, 60);
    device
        .set_crtc(&SetCrtcRequest::new(
            MOCK_CRTC_ID,
            fb,
            Some(mode),
            &connectors,
        ))
        .unwrap();

    let before = device.state.lock().gpu.queue().command_count();
    let props = [AtomicProp {
        obj_id: PRIMARY_PLANE_ID,
        obj_type: DRM_MODE_OBJECT_PLANE,
        prop_id: PROP_FB_ID,
        value: u64::from(fb),
    }];
    let result = device.atomic_commit(&props, false).unwrap();
    assert!(result.active);
    assert!(!result.changed);
    let state = device.state.lock();
    let queue = state.gpu.queue();
    assert!(queue.command_count() >= before + 2);
    assert_eq!(queue.last_type(), cmd::RESOURCE_FLUSH);
    assert_eq!(
        state.gpu.scanout(SCANOUT_ID),
        Some(queue.scanout_resource(SCANOUT_ID).unwrap())
    );

    drop(state);
    let disable = SetCrtcRequest::new(MOCK_CRTC_ID, 0, None, &[]);
    device.set_crtc(&disable).unwrap();
    device.remove_fb(fb).unwrap();
    device.destroy_dumb(dumb.handle).unwrap();
}
