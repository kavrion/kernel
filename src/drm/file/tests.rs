//! Host tests for per-open DRM file state.

use super::super::backend::DrmBackend;
use super::*;
use kernel_abi::Errno;
use kernel_gfx::drm::{DrmModeFbCmd2, DumbBuffer, SetCrtcRequest};

fn device() -> Arc<DrmBackend> {
    Arc::new(DrmBackend::new())
}

fn ops(backend: &Arc<DrmBackend>) -> Arc<dyn DrmBackendOps> {
    let cloned: Arc<dyn DrmBackendOps> = backend.clone();
    cloned
}

#[test]
fn handles_are_owned_by_the_opening_file() {
    let backend = device();
    let first = DrmFile::new(ops(&backend));
    let second = DrmFile::new(ops(&backend));
    let dumb = first.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    assert_eq!(second.map_dumb(dumb.handle), Err(DrmError::NotFound));
    assert_eq!(second.destroy_dumb(dumb.handle), Err(DrmError::NotFound));
    assert_eq!(
        first.map_dumb(dumb.handle).unwrap(),
        u64::from(dumb.handle) * PAGE
    );
    first.destroy_dumb(dumb.handle).unwrap();
    assert_eq!(backend.dumb_count(), 0);
}

#[test]
fn mmap_offsets_accept_handle_and_legacy_zero() {
    assert_eq!(mmap_handle(0), Some(1));
    assert_eq!(mmap_handle(PAGE), Some(1));
    assert_eq!(mmap_handle(3 * PAGE), Some(3));
    assert_eq!(mmap_handle(1), None);
    assert_eq!(mmap_handle(u64::MAX), None);

    let backend = device();
    let file = DrmFile::new(ops(&backend));
    let dumb = file.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    assert_eq!(file.map_dumb(dumb.handle).unwrap(), PAGE);

    let mapping = file.mmap_mapping(PAGE, dumb.size).unwrap().unwrap();
    assert_eq!(mapping.len_pages(), 4);
    assert_eq!(backend.mapping_pages(dumb.handle), Some(4));
    mapping.release(0, 4);
    assert_eq!(backend.mapping_pages(dumb.handle), Some(0));
    assert!(matches!(
        file.mmap_mapping(PAGE, dumb.size + 1),
        Err(KernelError::Abi(Errno::EINVAL))
    ));
    assert!(matches!(
        file.mmap_mapping(2 * PAGE, dumb.size),
        Err(KernelError::Abi(Errno::ENOENT))
    ));
}

#[test]
fn closing_the_file_releases_mappings_after_unmap() {
    let backend = device();
    let file = DrmFile::new(ops(&backend));
    let dumb = file.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let mapping = file.mmap_mapping(0, dumb.size).unwrap().unwrap();
    assert_eq!(backend.dumb_count(), 1);

    drop(file);
    // The VMA still owns the pages, so the buffer survives the close.
    assert_eq!(backend.dumb_count(), 1);
    mapping.release(0, 4);
    assert_eq!(backend.dumb_count(), 0);
    assert_eq!(backend.total_bytes(), 0);
}

#[test]
fn framebuffer_handles_are_file_scoped() {
    let backend = device();
    let first = DrmFile::new(ops(&backend));
    let second = DrmFile::new(ops(&backend));
    let dumb = first.create_dumb(DumbBuffer::new(32, 32, 32)).unwrap();
    let add = DrmModeFbCmd2 {
        width: 32,
        height: 32,
        pixel_format: kernel_gfx::drm::DRM_FORMAT_XRGB8888,
        handles: [dumb.handle, 0, 0, 0],
        pitches: [dumb.pitch, 0, 0, 0],
        ..DrmModeFbCmd2::default()
    };
    let fb = first.add_fb2(add).unwrap();
    assert_eq!(second.remove_fb(fb), Err(DrmError::NotFound));
    let mode = kernel_gfx::drm::KmsMode::new(32, 32, 60);
    let connectors = [kernel_gfx::drm::MOCK_CONNECTOR_ID];
    let request = SetCrtcRequest::new(kernel_gfx::drm::MOCK_CRTC_ID, fb, Some(mode), &connectors);
    assert_eq!(second.set_crtc(&request), Err(DrmError::NotFound));
    first.set_crtc(&request).unwrap();
    first.remove_fb(fb).unwrap_err();
    // Clear scanout before removing the framebuffer.
    let disable = SetCrtcRequest::new(kernel_gfx::drm::MOCK_CRTC_ID, 0, None, &[]);
    first.set_crtc(&disable).unwrap();
    first.remove_fb(fb).unwrap();
    first.destroy_dumb(dumb.handle).unwrap();
}
