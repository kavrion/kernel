//! Host tests for the memory DRM backend.

use super::*;
use crate::drm::file::DumbMapping;
use alloc::sync::Arc;
use kernel_fs::char::DeviceMapping;
use kernel_gfx::drm::KmsMode;

fn backend() -> Arc<DrmBackend> {
    Arc::new(DrmBackend::new())
}

fn ops(backend: &Arc<DrmBackend>) -> Arc<dyn DrmBackendOps> {
    let cloned: Arc<dyn DrmBackendOps> = backend.clone();
    cloned
}

#[test]
fn caps_ids_and_resources_match_the_mock_contract() {
    let device = backend();
    assert_eq!(device.version(), DriverVersion::KAVRION);
    assert_eq!(device.get_cap(DRM_CAP_DUMB_BUFFER), Ok(1));
    assert_eq!(device.get_cap(DRM_CAP_DUMB_PREFERRED_DEPTH), Ok(24));
    assert_eq!(
        device.get_cap(DRM_CAP_PRIME),
        Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT)
    );
    assert_eq!(device.get_cap(u64::MAX), Err(DrmError::InvalidArgument));

    let mut fbs = [0u32; 2];
    let mut crtcs = [0u32; 2];
    let mut connectors = [0u32; 2];
    let mut encoders = [0u32; 2];
    let info = device.get_resources(&mut fbs, &mut crtcs, &mut connectors, &mut encoders);
    assert_eq!(info.count_crtcs, 1);
    assert_eq!(info.count_connectors, 1);
    assert_eq!(crtcs[0], MOCK_CRTC_ID);
    assert_eq!(connectors[0], MOCK_CONNECTOR_ID);
    assert_eq!(encoders[0], MOCK_ENCODER_ID);
    assert_eq!(device.get_crtc(MOCK_CRTC_ID).unwrap().id, MOCK_CRTC_ID);
    assert_eq!(
        device.get_encoder(MOCK_ENCODER_ID).unwrap().id,
        MOCK_ENCODER_ID
    );
    assert_eq!(device.get_magic(), MOCK_MAGIC);
}

#[test]
fn dumb_creation_validates_geometry_and_tracks_the_budget() {
    let device = backend();
    assert_eq!(
        device.create_dumb(DumbBuffer::new(0, 16, 32)),
        Err(DrmError::InvalidArgument)
    );
    assert_eq!(
        device.create_dumb(DumbBuffer::new(16, 16, 24)),
        Err(DrmError::InvalidArgument)
    );
    assert_eq!(
        device.create_dumb(DumbBuffer::new(DRM_MAX_DUMB_WIDTH + 1, 16, 32)),
        Err(DrmError::InvalidArgument)
    );

    let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
    assert_eq!(dumb.handle, 1);
    assert_eq!(dumb.pitch, 1024);
    assert_eq!(dumb.size, 131_072);
    assert_eq!(device.dumb_count(), 1);
    assert_eq!(device.total_bytes(), 131_072);
    assert_eq!(device.map_offset(1), Ok(4096));
    assert_eq!(device.map_offset(2), Err(DrmError::NotFound));
}

#[test]
fn mapping_lifecycle_blocks_destroy_until_released() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
    let (base, length) = device.acquire_pages(dumb.handle, 32).unwrap();
    assert_eq!(length, 131_072);
    assert_ne!(base, 0);
    assert_eq!(device.mapping_pages(dumb.handle), Some(32));
    assert_eq!(
        device.acquire_pages(dumb.handle, 33),
        Err(DrmError::InvalidArgument)
    );
    assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));

    let mapping = DumbMapping::new(ops(&device), dumb.handle, 32, base);
    assert_eq!(mapping.len(), 131_072);
    assert_eq!(mapping.len_pages(), 32);
    assert_eq!(mapping.page_physical(0), Some(base));
    assert_eq!(mapping.page_physical(1), Some(base + PAGE));
    assert_eq!(mapping.page_physical(32), None);

    mapping.release(0, 16);
    assert_eq!(device.mapping_pages(dumb.handle), Some(16));
    assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));
    mapping.release(16, 16);
    assert_eq!(device.mapping_pages(dumb.handle), Some(0));
    device.destroy_dumb(dumb.handle).unwrap();
    assert_eq!(device.dumb_count(), 0);
    assert_eq!(device.total_bytes(), 0);
}

#[test]
fn framebuffer_lifecycle_and_scanout_flip() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(256, 128, 32)).unwrap();
    let mut add = DrmModeFbCmd2 {
        width: 256,
        height: 128,
        pixel_format: DRM_FORMAT_XRGB8888,
        handles: [dumb.handle, 0, 0, 0],
        pitches: [dumb.pitch, 0, 0, 0],
        ..DrmModeFbCmd2::default()
    };
    add.handles[0] = dumb.handle + 1;
    assert_eq!(device.add_fb2(add), Err(DrmError::NotFound));
    add.handles[0] = dumb.handle;
    let fb_id = device.add_fb2(add).unwrap();
    assert_eq!(device.fb_count(), 1);
    assert_eq!(device.get_fb2(fb_id).unwrap().fb_id, fb_id);
    assert_eq!(device.get_fb(fb_id).unwrap().handle, dumb.handle);
    assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));

    let mode = KmsMode::new(256, 128, 60);
    let connectors = [MOCK_CONNECTOR_ID];
    let request = SetCrtcRequest::new(MOCK_CRTC_ID, fb_id, Some(mode), &connectors);
    device.set_crtc(&request).unwrap();
    assert!(device.scanout().enabled);
    assert_eq!(device.scanout().fb_id, fb_id);

    device
        .page_flip(PageFlip::new(MOCK_CRTC_ID, fb_id, 7))
        .unwrap();
    assert_eq!(device.page_flip_fence(), 1);
    assert_eq!(device.remove_fb(fb_id), Err(DrmError::Busy));
}

#[test]
fn drm_device_adapter_matches_the_inherent_backend() {
    use kernel_gfx::drm::DrmDevice;

    let mut device = DrmBackend::new();
    assert_eq!(DrmDevice::version(&device), DriverVersion::KAVRION);
    assert_eq!(DrmDevice::get_cap(&device, DRM_CAP_DUMB_BUFFER), Ok(1));
    let dumb = DrmDevice::create_dumb(&mut device, DumbBuffer::new(16, 16, 32)).unwrap();
    assert_eq!(
        DrmDevice::map_dumb(&mut device, dumb.handle),
        Ok(u64::from(dumb.handle) * PAGE)
    );
    assert_eq!(DrmDevice::destroy_dumb(&mut device, dumb.handle), Ok(()));
    assert!(DrmDevice::dumb_limits(&device).max_handles > 0);
}
