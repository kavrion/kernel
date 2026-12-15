//! Host tests for the DRM node registration and descriptor routing.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFCHR;
use kernel_gfx::drm::{
    DRM_IOCTL_MODE_ATOMIC, DRM_IOCTL_MODE_GETRESOURCES, DRM_IOCTL_SET_MASTER, DrmError,
};

use super::*;

fn setup() {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
}

fn cleanup() {
    crate::fd::fd_close_all(0);
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
}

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
fn init_publishes_a_root_only_card_node() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    init().unwrap();
    let metadata = crate::vfs::stat_path(DRM_CARD_PATH).unwrap();
    assert_eq!(metadata.mode, S_IFCHR | 0o600);
    assert_eq!(metadata.size, 0);
    let entry = devfs::char_device("dri/card0").unwrap();
    assert!(!entry.is_tty());

    let fd = crate::fd::fd_open(0, DRM_CARD_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
    let stat = crate::fd::fd_stat(0, fd).unwrap();
    assert_eq!(stat.mode, S_IFCHR | 0o600);
    assert_eq!(crate::fd::fd_is_tty(0, fd), Some(false));
    assert_eq!(crate::fd::fd_access(0, fd), Some((true, true)));
    assert_eq!(
        crate::fd::fd_lseek(0, fd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );

    assert_eq!(
        crate::fd::fd_char_ioctl(0, fd, DRM_IOCTL_MODE_ATOMIC, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        crate::fd::fd_char_ioctl(0, fd, 0xdead_beef, 0),
        Err(KernelError::Abi(Errno::ENOTTY))
    );
    assert!(devfs::char_device("dri/renderD128").is_ok());
    let render_meta = crate::vfs::stat_path(DRM_RENDER_PATH).unwrap();
    assert_eq!(render_meta.mode, S_IFCHR | 0o600);
    let render_fd =
        crate::fd::fd_open(0, DRM_RENDER_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
    assert_eq!(
        crate::fd::fd_char_ioctl(0, render_fd, DRM_IOCTL_SET_MASTER, 0),
        Err(KernelError::Abi(Errno::EACCES))
    );
    assert_eq!(
        crate::fd::fd_char_ioctl(0, render_fd, DRM_IOCTL_MODE_GETRESOURCES, 0),
        Err(KernelError::Abi(Errno::EACCES))
    );
    crate::fd::fd_close(0, render_fd).unwrap();
    assert!(matches!(
        crate::fd::fd_char_mmap(0, fd, 0, 4096),
        Err(KernelError::Abi(Errno::ENOENT))
    ));
    assert!(matches!(
        crate::fd::fd_char_mmap(0, fd, 1, 4096),
        Err(KernelError::Abi(Errno::EINVAL))
    ));
    crate::fd::fd_close(0, fd).unwrap();

    cleanup();
}

#[test]
fn init_is_idempotent_only_until_unregister() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    init().unwrap();
    assert_eq!(init().err(), Some(KernelError::AlreadyExists));
    devfs::unregister_char_device("dri/card0").unwrap();
    devfs::unregister_char_device("dri/renderD128").unwrap();
    assert_eq!(
        devfs::char_device("dri/card0").err(),
        Some(KernelError::NotFound)
    );
    assert!(init().is_ok());
    cleanup();
}

#[test]
fn backend_selection_keeps_memory_and_accepts_virtio() {
    use kernel_drivers::virtio_gpu::{MockGpu, VirtioGpu2D};

    let memory = choose_backend(None);
    assert_eq!(memory.kind(), BackendKind::Memory);

    let gpu = VirtioGpu2D::new(MockGpu::new(), 1).unwrap();
    let virtio: Arc<dyn DrmBackendOps> = Arc::new(VirtioGpuBackend::new(gpu, 1024, 768));
    let selected = choose_backend(Some(virtio));
    assert_eq!(selected.kind(), BackendKind::VirtioGpu);
}
