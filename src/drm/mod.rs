//! `/dev/dri/card0`: DRM/KMS with memory and virtio-gpu backends.
//!
//! The module composes four layers:
//!
//! 1. [`backend`] defines the [`DrmBackendOps`] seam, the memory fallback and
//!    the shared dumb-buffer/framebuffer bookkeeping.
//! 2. [`file`] holds per-open handle ownership and implements [`CharDevice`].
//! 3. [`ioctl`] validates user pointers and dispatches the supported uAPI.
//! 4. [`init`] probes the modern virtio-gpu device, selects virtio-gpu or the
//!    memory backend and publishes `dri/card0` in devtmpfs.
//!
//! Both backends serve the same dumb-scanout uAPI. The guest frames behind a
//! dumb buffer are the same frames the device reads through the attached
//! virtio-gpu backing, so `mmap` keeps working unchanged.
//!
//! `mmap` uses `handle << PAGE_SHIFT` offsets (with `0` accepted as the
//! legacy handle-1 alias). The descriptor layer resolves those through
//! [`kernel_fs::char::DeviceMapping`]; the process VMA layer stores a token
//! and releases it on `munmap`, `exec` and `exit`.

pub(crate) mod backend;
mod dma_buf;
pub(crate) mod events;
pub(crate) mod file;
pub(crate) mod ioctl;
mod memory;
pub(crate) mod props;
mod sysfs_hooks;
mod virtio;

#[cfg(test)]
mod tests;

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::CharDevice;
use kernel_fs::devfs;
use kernel_gfx::drm::DrmError;

use backend::{BackendKind, DrmBackend, DrmBackendOps};
use file::DrmNode;
use virtio::VirtioGpuBackend;

/// Devtmpfs path published by [`init`].
pub const DRM_CARD_PATH: &str = "/dev/dri/card0";
/// Devtmpfs render-node path published by [`init`].
pub const DRM_RENDER_PATH: &str = "/dev/dri/renderD128";
/// DRM major used by `card0`/`renderD128` (Linux `drm` major).
pub const DRM_MAJOR: u32 = 226;
/// `card0` minor.
pub const DRM_MINOR: u32 = 0;
/// First render-node minor (`128` for `renderD128`).
pub const DRM_RENDER_MINOR: u32 = 128;

/// Publish `/dev/dri/card0` behind the selected backend.
///
/// The node is root-only (`0o600`) and becomes visible in every mounted
/// devtmpfs immediately. `init` runs after `paging active` and after the
/// virtio/VFS subsystems, so the virtio-gpu probe can map BARs into the active
/// page tables. Without a modern device the memory backend is kept and the
/// boot path continues unchanged. A second call returns
/// [`KernelError::AlreadyExists`] from the devfs registry.
pub fn init() -> KernelResult<()> {
    let backend = select_backend();
    log_kind(backend.kind());
    let node: Arc<dyn CharDevice> = Arc::new(DrmNode::new(Arc::clone(&backend)));
    devfs::register_char_device("dri/card0", DRM_MAJOR, DRM_MINOR, node)?;
    let render: Arc<dyn CharDevice> = Arc::new(DrmNode::new_render(Arc::clone(&backend)));
    if let Err(error) =
        devfs::register_char_device("dri/renderD128", DRM_MAJOR, DRM_RENDER_MINOR, render)
    {
        let _ = devfs::unregister_char_device("dri/card0");
        return Err(error);
    }
    sysfs_hooks::install(&backend);
    Ok(())
}

/// Fall back to the firmware GOP/simple-framebuffer backend when no
/// virtio-gpu device exists (real UEFI hardware, bochs/VGA firmware scanout).
#[cfg(all(target_arch = "x86_64", not(test)))]
fn select_framebuffer_backend() -> Arc<dyn DrmBackendOps> {
    use kernel_core::console::Console;
    match crate::gfx::fbcon::scanout_geometry() {
        Some((width, height, _stride)) => {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: simpledrm ok width=");
            console.write_u64(u64::from(width));
            console.write_str(" height=");
            console.write_u64(u64::from(height));
            console.write_str("\n");
            Arc::new(backend::SimpleFramebufferBackend::new(width, height))
        }
        None => choose_backend(None),
    }
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
#[allow(dead_code)]
fn select_framebuffer_backend() -> Arc<dyn DrmBackendOps> {
    choose_backend(None)
}

/// Selection result independent from the probe: a missing device keeps the
/// memory backend.
fn choose_backend(probed: Option<Arc<dyn DrmBackendOps>>) -> Arc<dyn DrmBackendOps> {
    probed.unwrap_or_else(|| Arc::new(DrmBackend::new()))
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn select_backend() -> Arc<dyn DrmBackendOps> {
    use kernel_core::console::Console;

    match crate::virtio_gpu::probe() {
        Ok((gpu, (width, height))) => {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: virtio-gpu ok width=");
            console.write_u64(u64::from(width));
            console.write_str(" height=");
            console.write_u64(u64::from(height));
            console.write_str("\n");
            Arc::new(VirtioGpuBackend::new(gpu, width, height))
        }
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: virtio-gpu none\n");
            select_framebuffer_backend()
        }
        Err(_) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: virtio-gpu error\n");
            select_framebuffer_backend()
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
fn select_backend() -> Arc<dyn DrmBackendOps> {
    choose_backend(None)
}

/// Log the selected backend on the kernel console.
///
/// The detailed `virtio-gpu ok`/`none`/`error` line is emitted by the probe;
/// this line only records which backend is actually serving the node.
fn log_kind(kind: BackendKind) {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        use kernel_core::console::Console;
        crate::console::EARLY_CONSOLE.write_str("kernel: drm backend=");
        crate::console::EARLY_CONSOLE.write_str(kind.name());
        crate::console::EARLY_CONSOLE.write_str("\n");
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        let _ = kind.name();
    }
}

/// Translate the kernel-gfx DRM error into the kernel error vocabulary.
pub(crate) fn kernel_error(error: DrmError) -> KernelError {
    KernelError::Abi(match error {
        DrmError::NotFound => Errno::ENOENT,
        DrmError::OutOfMemory => Errno::ENOMEM,
        DrmError::Busy => Errno::EBUSY,
        DrmError::InvalidArgument => Errno::EINVAL,
        DrmError::NotSupported => Errno::ENOTTY,
        DrmError::NoSpace => Errno::ENOSPC,
        DrmError::AccessDenied => Errno::EACCES,
        DrmError::OperationNotSupported => Errno::EOPNOTSUPP,
    })
}
