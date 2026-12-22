//! Client capability, unique-id and version ioctl tests.

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use super::super::dispatch_with;
use super::support::*;

#[test]
fn version_cap_unique_and_client_state_roundtrip() {
    let file = file();
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmVersion {
            name_len: 32,
            name: user.ptr(128),
            date_len: 32,
            date: user.ptr(192),
            desc_len: 64,
            desc: user.ptr(256),
            ..DrmVersion::default()
        },
    );
    let arg = user.ptr(0);
    let ptr128 = user.ptr(128);
    let ptr192 = user.ptr(192);
    let ptr256 = user.ptr(256);
    user.write_struct(
        0,
        DrmVersion {
            name_len: 32,
            name: ptr128,
            date_len: 32,
            date: ptr192,
            desc_len: 64,
            desc: ptr256,
            ..DrmVersion::default()
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_VERSION, arg, &mut user),
        Ok(0)
    );
    let version = user.read_struct::<DrmVersion>(0);
    assert!(version.version_major >= 1);
    assert_eq!(&user.bytes[128..128 + 7], b"kavrion");
    assert!(!user.bytes[192..192 + 8].iter().all(|b| *b == 0));
    assert_eq!(version.name_len, DRM_DRIVER_NAME.len() as u64);

    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmGetCap {
            capability: DRM_CAP_DUMB_BUFFER,
            value: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_CAP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_struct::<DrmGetCap>(0).value, 1);
    user.write_struct(
        0,
        DrmGetCap {
            capability: DRM_CAP_PRIME,
            value: 9,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_CAP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        user.read_struct::<DrmGetCap>(0).value,
        DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
    );
    user.write_struct(
        0,
        DrmGetCap {
            capability: 0xdead,
            value: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_CAP, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // GET_UNIQUE two-call pattern.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmUnique {
            unique_len: 0,
            unique: 0,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_UNIQUE, arg, &mut user),
        Ok(0)
    );
    let first = user.read_struct::<DrmUnique>(0);
    assert_eq!(first.unique_len, "kavrion:card0".len() as u64 + 1);
    let ptr64 = user.ptr(128);
    user.write_struct(
        0,
        DrmUnique {
            unique_len: 64,
            unique: ptr64,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_UNIQUE, arg, &mut user),
        Ok(0)
    );
    assert_eq!(&user.bytes[128..128 + 14], b"kavrion:card0\0");
    user.write_struct(
        0,
        DrmUnique {
            unique_len: 0,
            unique: 0,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_UNIQUE, arg, &mut user),
        Ok(0)
    );
    user.write_struct(
        0,
        DrmUnique {
            unique_len: 3,
            unique: ptr64,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_UNIQUE, arg, &mut user),
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    );

    // Client caps and name.
    let mut user = FakeUser::new();
    user.write_struct(
        0,
        DrmSetClientCap {
            capability: DRM_CLIENT_CAP_ATOMIC,
            value: 1,
        },
    );
    let arg = user.ptr(0);
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_CAP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_GET_CLIENT_CAP, arg, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_struct::<DrmSetClientCap>(0).value, 1);
    user.write_struct(
        0,
        DrmSetClientCap {
            capability: DRM_CLIENT_CAP_ATOMIC,
            value: 2,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_CAP, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmSetClientCap {
            capability: DRM_CLIENT_CAP_STEREO_3D,
            value: 1,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_CAP, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    user.write_bytes(256, b"wlroots-test");
    let ptr256 = user.ptr(256);
    user.write_struct(
        0,
        DrmSetClientName {
            name_len: 12,
            name: ptr256,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_NAME, arg, &mut user),
        Ok(0)
    );
    assert_eq!(file.client_name(), b"wlroots-test".to_vec());
    user.write_bytes(256, b"bad name");
    user.write_struct(
        0,
        DrmSetClientName {
            name_len: 8,
            name: ptr256,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_NAME, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    user.write_struct(
        0,
        DrmSetClientName {
            name_len: 65,
            name: ptr256,
        },
    );
    assert_eq!(
        dispatch_with(&file, DRM_IOCTL_SET_CLIENT_NAME, arg, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}
