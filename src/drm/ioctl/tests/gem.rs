//! GEM flink/open/close ioctl tests.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use super::super::dispatch_with;
use super::support::*;
use crate::drm::backend::DrmBackend;
use crate::drm::file::DrmFile;

#[test]
fn gem_flink_open_close_and_ownership() {
    let backend = Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend);
    let dumb = create_dumb(&first, 64, 64);
    assert!(dumb.handle != 0);
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmGemFlink {
            handle: dumb.handle,
            name: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_GEM_FLINK, arg, &mut user),
        Ok(0)
    );
    let name = user.read_struct::<DrmGemFlink>(0).name;
    assert_ne!(name, 0);

    // Second file (not master) may open the name but cannot flink.
    user.write_struct(
        0,
        DrmGemOpen {
            name,
            handle: 0,
            size: 0,
        },
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_GEM_OPEN, arg, &mut user),
        Ok(0)
    );
    let opened = user.read_struct::<DrmGemOpen>(0);
    assert_eq!(opened.handle, dumb.handle);
    assert_eq!(opened.size, dumb.size);

    user.write_struct(
        0,
        DrmGemFlink {
            handle: opened.handle,
            name: 0,
        },
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_GEM_FLINK, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );

    // Both files can map the shared handle; closing one keeps the other alive.
    user.write_struct(
        0,
        DrmModeMapDumb {
            handle: opened.handle,
            pad: 0,
            offset: 0,
        },
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_MODE_MAP_DUMB, arg, &mut user),
        Ok(0)
    );
    assert_ne!(user.read_struct::<DrmModeMapDumb>(0).offset, 0);
    user.write_struct(
        0,
        DrmGemClose {
            handle: opened.handle,
            pad: 0,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_GEM_CLOSE, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmModeMapDumb {
            handle: opened.handle,
            pad: 0,
            offset: 0,
        },
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_MODE_MAP_DUMB, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_MODE_MAP_DUMB, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmGemClose {
            handle: opened.handle,
            pad: 0,
        },
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_GEM_CLOSE, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_GEM_CLOSE, arg, &mut user),
        Err(KernelError::Abi(Errno::ENOENT))
    );
}
