//! Host tests for DRM ioctl dispatch with an in-memory user window.

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_gfx::drm::*;

use super::super::kernel_error;
use super::*;
use support::*;

mod atomic;
mod client;
mod desktop;
mod events;
mod gem;
mod kms;
mod master;
mod prime;
mod support;

#[test]
fn kernel_error_maps_every_drm_error() {
    assert_eq!(
        kernel_error(DrmError::NotFound),
        KernelError::Abi(Errno::ENOENT)
    );
    assert_eq!(
        kernel_error(DrmError::OutOfMemory),
        KernelError::Abi(Errno::ENOMEM)
    );
    assert_eq!(kernel_error(DrmError::Busy), KernelError::Abi(Errno::EBUSY));
    assert_eq!(
        kernel_error(DrmError::InvalidArgument),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        kernel_error(DrmError::NotSupported),
        KernelError::Abi(Errno::ENOTTY)
    );
    assert_eq!(
        kernel_error(DrmError::NoSpace),
        KernelError::Abi(Errno::ENOSPC)
    );
    assert_eq!(
        kernel_error(DrmError::AccessDenied),
        KernelError::Abi(Errno::EACCES)
    );
    assert_eq!(
        kernel_error(DrmError::OperationNotSupported),
        KernelError::Abi(Errno::EOPNOTSUPP)
    );
}

#[test]
fn wire_codecs_match_struct_sizes() {
    macro_rules! check {
        ($($ty:ty),* $(,)?) => {
            $(
                assert_eq!(
                    <$ty as user::Wire>::SIZE,
                    core::mem::size_of::<$ty>(),
                    stringify!($ty)
                );
            )*
        };
    }
    check!(
        u32,
        DrmVersion,
        DrmUnique,
        DrmAuth,
        DrmGetCap,
        DrmSetClientCap,
        DrmSetClientName,
        DrmGemClose,
        DrmGemFlink,
        DrmGemOpen,
        DrmPrimeHandle,
        DrmModeCardRes,
        DrmModeModeInfo,
        DrmModeCrtc,
        DrmModeGetEncoder,
        DrmModeGetConnector,
        DrmModeFbCmd,
        DrmModeFbCmd2,
        DumbBuffer,
        DrmModeMapDumb,
        DrmModeDestroyDumb,
        DrmModeCrtcPageFlip,
        DrmWaitVblankRequest,
        DrmWaitVblankReply,
        DrmModeFbDirtyCmd,
        DrmModeGetPlaneRes,
        DrmModeGetPlane,
        DrmModeSetPlane,
        DrmModeGetProperty,
        DrmModeGetBlob,
        DrmModeCreateBlob,
        DrmModeDestroyBlob,
        DrmModeObjGetProperties,
        DrmModeObjSetProperty,
        DrmModeConnectorSetProperty,
        DrmModeAtomic,
        DrmModeCloseFb,
        DrmCrtcGetSequence,
        DrmCrtcQueueSequence,
        DrmModeCreateLease,
        DrmModeListLessees,
        DrmModeGetLease,
        DrmModeRevokeLease,
    );
}

#[test]
fn unsupported_requests_report_enotty() {
    let file = file();
    assert_eq!(
        dispatch(&file, 0xdead_beef, 0),
        Err(KernelError::Abi(Errno::ENOTTY))
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_MODE_ATOMIC, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_SET_CLIENT_CAP, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        dispatch(&file, DRM_IOCTL_PRIME_HANDLE_TO_FD, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
}

#[test]
fn null_user_pointers_report_efault() {
    let file = file();
    for request in [
        DRM_IOCTL_VERSION,
        DRM_IOCTL_GET_CAP,
        DRM_IOCTL_GET_UNIQUE,
        DRM_IOCTL_SET_UNIQUE,
        DRM_IOCTL_SET_CLIENT_CAP,
        DRM_IOCTL_GET_CLIENT_CAP,
        DRM_IOCTL_SET_CLIENT_NAME,
        DRM_IOCTL_GEM_CLOSE,
        DRM_IOCTL_GEM_FLINK,
        DRM_IOCTL_GEM_OPEN,
        DRM_IOCTL_PRIME_HANDLE_TO_FD,
        DRM_IOCTL_PRIME_FD_TO_HANDLE,
        DRM_IOCTL_MODE_GETRESOURCES,
        DRM_IOCTL_MODE_GETCRTC,
        DRM_IOCTL_MODE_SETCRTC,
        DRM_IOCTL_MODE_CREATE_DUMB,
        DRM_IOCTL_MODE_MAP_DUMB,
        DRM_IOCTL_MODE_ADDFB2,
        DRM_IOCTL_MODE_PAGE_FLIP,
        DRM_IOCTL_MODE_DIRTYFB,
        DRM_IOCTL_MODE_GETPROPERTY,
        DRM_IOCTL_MODE_GETPROPBLOB,
        DRM_IOCTL_MODE_CREATEPROPBLOB,
        DRM_IOCTL_MODE_DESTROYPROPBLOB,
        DRM_IOCTL_MODE_CLOSEFB,
        DRM_IOCTL_MODE_CREATE_LEASE,
        DRM_IOCTL_MODE_LIST_LESSEES,
        DRM_IOCTL_MODE_GET_LEASE,
        DRM_IOCTL_MODE_REVOKE_LEASE,
        DRM_IOCTL_CRTC_GET_SEQUENCE,
        DRM_IOCTL_MODE_GETPLANERESOURCES,
        DRM_IOCTL_MODE_GETPLANE,
        DRM_IOCTL_MODE_SETPLANE,
        DRM_IOCTL_MODE_OBJ_GETPROPERTIES,
        DRM_IOCTL_MODE_OBJ_SETPROPERTY,
        DRM_IOCTL_MODE_SETPROPERTY,
        DRM_IOCTL_MODE_ATOMIC,
        DRM_IOCTL_WAIT_VBLANK,
    ] {
        assert_eq!(
            dispatch(&file, request, 0),
            Err(KernelError::Abi(Errno::EFAULT)),
            "{request:#x}"
        );
    }
}

#[test]
fn version_constants_and_sizes_match_the_uapi() {
    assert_eq!(DRM_IOCTL_VERSION, 0xc040_6400);
    assert_eq!(
        kernel_gfx::drm::ioc_size(DRM_IOCTL_MODE_CREATE_DUMB),
        core::mem::size_of::<DumbBuffer>()
    );
    assert_eq!(kernel_gfx::drm::ioc_size(DRM_IOCTL_MODE_PAGE_FLIP), 24);
    assert_eq!(DRM_IOCTL_MODE_GETPROPERTY, 0xc040_64aa);
    assert_eq!(DRM_IOCTL_MODE_ATOMIC, 0xc038_64bc);
}
