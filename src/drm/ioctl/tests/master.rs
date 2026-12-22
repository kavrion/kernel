//! DRM master and render-node permission ioctl tests.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use super::super::dispatch_with;
use super::support::*;
use crate::drm::backend::DrmBackend;
use crate::drm::file::DrmFile;

#[test]
fn master_semantics_and_render_node_permissions() {
    let backend = Arc::new(DrmBackend::new());
    let first = DrmFile::new(backend.clone());
    let second = DrmFile::new(backend);
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&second, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&first, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );

    let backend = Arc::new(DrmBackend::new());
    let render = DrmFile::new_render(backend.clone());
    let card = DrmFile::new(backend);
    assert!(card.is_master());
    assert!(!render.is_master());
    let mut user = FakeUser::new();
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_MODE_GETRESOURCES, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_MODE_SETCRTC, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
    let dumb = create_dumb(&render, 64, 64);
    assert!(dumb.handle != 0);
    let fb = add_fb2(&render, &dumb);
    assert!(fb != 0);
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmVersion {
            ..DrmVersion::default()
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&render, DRM_IOCTL_VERSION, arg, &mut user),
        Ok(0)
    );
}

#[test]
fn auth_magic_tracks_master_state_like_linux() {
    let backend = Arc::new(DrmBackend::new());
    let master = DrmFile::new(backend.clone());
    let client = DrmFile::new(backend);
    let mut user = FakeUser::new();
    let arg = user.ptr(0);

    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_GET_MAGIC, arg, &mut user),
        Ok(0)
    );
    let magic = user.read_struct::<DrmAuth>(0).magic;
    assert_eq!(magic, MOCK_MAGIC);

    // libdrm's drmIsMaster() calls AUTH_MAGIC with magic 0 and treats
    // -EACCES as "not master": only the master must reach the zero-magic
    // validation (EINVAL), every other file gets EACCES.
    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );

    user.write_struct(0, DrmAuth { magic });
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );

    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_DROP_MASTER, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_SET_MASTER, arg, &mut user),
        Ok(0)
    );
    user.write_struct(0, DrmAuth { magic: 0 });
    assert_eq!(
        dispatch_with(&client, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        dispatch_with(&master, DRM_IOCTL_AUTH_MAGIC, arg, &mut user),
        Err(KernelError::Abi(Errno::EACCES))
    );
}
