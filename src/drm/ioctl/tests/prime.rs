//! PRIME dma-buf, CLOSEFB, lease-list and CRTC sequence ioctl tests.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use crate::drm::backend::DrmBackend;
use crate::drm::file::DrmFile;

use super::super::dispatch_with;
use super::support::*;

const PAGE: u64 = kernel_core::mem::PAGE_SIZE as u64;

fn setup() -> Arc<DrmBackend> {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(0).unwrap();
    Arc::new(DrmBackend::new())
}

fn cleanup() {
    crate::fd::fd_close_all(0);
    crate::fd::fd_init(0).unwrap();
}

#[test]
fn prime_export_import_mmap_and_scanout_share_object() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let backend = setup();
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend.clone());
    let dumb = create_dumb(&first, 64, 64);
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: dumb.handle,
            flags: DRM_CLOEXEC,
            fd: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_HANDLE_TO_FD, arg, &mut user),
        Ok(0)
    );
    let exported = user.read_struct::<DrmPrimeHandle>(0);
    assert!(exported.fd >= 3);
    let fd = exported.fd as u64;
    assert!(crate::fd::fd_get_cloexec(0, fd).unwrap());
    assert_eq!(crate::fd::fd_is_dma_buf(0, fd), Some(true));

    // The dma-buf descriptor maps the same contiguous frame run.
    let mapping = crate::fd::fd_char_mmap(0, fd, 0, dumb.size)
        .unwrap()
        .unwrap();
    let pages = dumb.size.div_ceil(PAGE);
    assert_eq!(mapping.len_pages(), pages);
    assert_eq!(backend.mapping_pages(dumb.handle), Some(pages));
    mapping.release(0, pages);
    assert_eq!(backend.mapping_pages(dumb.handle), Some(0));

    // A second DRM file imports the descriptor into a usable handle.
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: exported.fd,
        },
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Ok(0)
    );
    let imported = user.read_struct::<DrmPrimeHandle>(0);
    assert_eq!(imported.handle, dumb.handle);
    assert_eq!(
        second.map_dumb(imported.handle).unwrap(),
        u64::from(dumb.handle) * PAGE
    );

    let fb = {
        let mut add = FakeUser::new();
        add.write_struct(
            0,
            DrmModeFbCmd2 {
                width: 64,
                height: 64,
                pixel_format: DRM_FORMAT_XRGB8888,
                handles: [imported.handle, 0, 0, 0],
                pitches: [dumb.pitch, 0, 0, 0],
                ..DrmModeFbCmd2::default()
            },
        );
        let arg = add.ptr(0);
        assert_eq!(
            dispatch_with(&second, DRM_IOCTL_MODE_ADDFB2, arg, &mut add),
            Ok(0)
        );
        add.read_struct::<DrmModeFbCmd2>(0).fb_id
    };
    let mode = KmsMode::new(64, 64, 60);
    let connectors = [MOCK_CONNECTOR_ID];
    let set = SetCrtcRequest::new(MOCK_CRTC_ID, fb, Some(mode), &connectors);
    second.set_crtc(&set).unwrap();
    assert_eq!(first.get_crtc(MOCK_CRTC_ID).unwrap().fb_id, fb);

    // Closing the dma-buf fd leaves the imported handle/framebuffer alive.
    crate::fd::fd_close(0, fd).unwrap();
    assert_eq!(backend.dumb_count(), 1);
    drop(second);
    assert_eq!(backend.dumb_count(), 1);
    drop(first);
    assert_eq!(backend.dumb_count(), 0);
    cleanup();
}

#[test]
fn prime_refcounts_release_on_close_and_reject_foreign_fds() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let backend = setup();
    let first = DrmFile::new(backend.clone());
    let other = DrmFile::new(Arc::new(DrmBackend::new()));
    let dumb = create_dumb(&first, 64, 64);
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: dumb.handle,
            flags: 0,
            fd: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_HANDLE_TO_FD, arg, &mut user),
        Ok(0)
    );
    let exported = user.read_struct::<DrmPrimeHandle>(0);
    let fd = exported.fd as u64;

    // Unsupported flags and unknown handles fail cleanly.
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: dumb.handle,
            flags: 0x20,
            fd: 0,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_HANDLE_TO_FD, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 999,
            flags: 0,
            fd: 0,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_HANDLE_TO_FD, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );

    // A different DRM backend rejects the descriptor and bad fds are EINVAL/
    // EBADF.
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: exported.fd,
        },
    );
    assert_eq!(
        dispatch_with(&other, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: 0,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: -1,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Err(KernelError::Abi(Errno::EBADF))
    );
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: 400,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Err(KernelError::Abi(Errno::EBADF))
    );

    // Dropping the file handle while the dma-buf fd is open keeps the object;
    // closing the fd releases the final reference.
    first.gem_close(dumb.handle).unwrap();
    assert_eq!(backend.dumb_count(), 1);
    crate::fd::fd_close(0, fd).unwrap();
    assert_eq!(backend.dumb_count(), 0);
    cleanup();
}

#[test]
fn close_fb_is_deferred_until_scanout_moves_and_leases_are_empty() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let backend = setup();
    let file = DrmFile::new(backend.clone());
    let dumb = create_dumb(&file, 64, 64);
    let fb = add_fb2(&file, &dumb);
    let mode = KmsMode::new(64, 64, 60);
    let connectors = [MOCK_CONNECTOR_ID];
    let set = SetCrtcRequest::new(MOCK_CRTC_ID, fb, Some(mode), &connectors);
    file.set_crtc(&set).unwrap();

    let mut user = FakeUser::new();
    user.write_struct(0, DrmModeCloseFb { fb_id: fb, pad: 0 });
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_CLOSEFB, arg, &mut user),
        Ok(0)
    );
    // Still referenced by scanout.
    assert_eq!(backend.fb_count(), 1);
    let disable = SetCrtcRequest::new(MOCK_CRTC_ID, 0, None, &[]);
    file.set_crtc(&disable).unwrap();
    assert_eq!(backend.fb_count(), 0);

    // LIST_LESSEES succeeds with an empty list; CREATE_LEASE reports
    // EOPNOTSUPP so clients fall back to reopening the primary node.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmModeListLessees {
            count_lessees: 0,
            pad: 0,
            lessees_ptr: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_LIST_LESSEES, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_struct::<DrmModeListLessees>(0).count_lessees, 0);
    let lessees_ptr = user.ptr(256);
    user.write_struct(
        0,
        DrmModeListLessees {
            count_lessees: 0,
            pad: 0,
            lessees_ptr,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_LIST_LESSEES, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmModeCreateLease {
            object_ids: 0,
            object_count: 0,
            flags: DRM_CLOEXEC,
            lessee_id: 0,
            fd: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_MODE_CREATE_LEASE, arg, &mut user),
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    );

    user.write_struct(
        0,
        DrmCrtcGetSequence {
            crtc_id: MOCK_CRTC_ID,
            active: 0,
            sequence: 0,
            sequence_ns: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_CRTC_GET_SEQUENCE, arg, &mut user),
        Ok(0)
    );
    let sequence = user.read_struct::<DrmCrtcGetSequence>(0);
    assert_eq!(sequence.active, 0);
    user.write_struct(
        0,
        DrmCrtcGetSequence {
            crtc_id: 99,
            active: 0,
            sequence: 0,
            sequence_ns: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_CRTC_GET_SEQUENCE, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    cleanup();
}

#[test]
fn gbm_style_imported_dumb_addfb2_matches_direct_dumb() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let backend = setup();
    let owner = DrmFile::new(backend.clone());
    let compositor = DrmFile::new(backend.clone());
    let dumb = create_dumb(&owner, 1280, 800);
    assert_eq!(dumb.pitch, 5120);
    assert_eq!(dumb.size, 4_096_000);

    // GBM exports the scanout bo as a dma-buf and the compositor imports it
    // into its own DRM file before AddFB2.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: dumb.handle,
            flags: DRM_CLOEXEC | DRM_RDWR,
            fd: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&owner, DRM_IOCTL_PRIME_HANDLE_TO_FD, arg, &mut user),
        Ok(0)
    );
    let exported = user.read_struct::<DrmPrimeHandle>(0);
    user.write_struct(
        0,
        DrmPrimeHandle {
            handle: 0,
            flags: DRM_CLOEXEC,
            fd: exported.fd,
        },
    );
    assert_eq!(
        dispatch_with(&compositor, DRM_IOCTL_PRIME_FD_TO_HANDLE, arg, &mut user),
        Ok(0)
    );
    let imported = user.read_struct::<DrmPrimeHandle>(0);

    let add_fb = |handle: u32, pitch: u32, flags: u32, modifier: u64| -> Result<u32, KernelError> {
        let mut add = FakeUser::new();
        add.write_struct(
            0,
            DrmModeFbCmd2 {
                width: 1280,
                height: 800,
                pixel_format: DRM_FORMAT_XRGB8888,
                flags,
                handles: [handle, 0, 0, 0],
                pitches: [pitch, 0, 0, 0],
                modifier: [modifier, 0, 0, 0],
                ..DrmModeFbCmd2::default()
            },
        );
        let arg = add.ptr(0);
        dispatch_with(&compositor, DRM_IOCTL_MODE_ADDFB2, arg, &mut add)?;
        Ok(add.read_struct::<DrmModeFbCmd2>(0).fb_id)
    };

    let imported_fb = add_fb(imported.handle, dumb.pitch, DRM_MODE_FB_MODIFIERS, 0).unwrap();
    let direct_dumb = create_dumb(&compositor, 1280, 800);
    let direct_fb = add_fb(direct_dumb.handle, direct_dumb.pitch, 0, 0).unwrap();
    assert_ne!(imported_fb, direct_fb);
    // A short pitch or non-linear modifier is still rejected.
    assert!(matches!(
        add_fb(imported.handle, 4096, 0, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    ));
    assert!(matches!(
        add_fb(imported.handle, dumb.pitch, DRM_MODE_FB_MODIFIERS, 1),
        Err(KernelError::Abi(Errno::EINVAL))
    ));

    crate::fd::fd_close(0, exported.fd as u64).unwrap();
    drop(compositor);
    drop(owner);
    cleanup();
}
