//! kernel: composition root of the Kavrion kernel.
//!
//! Wires the trusted core (`kernel-core`), neutral services (`kernel-services`)
//! and the ABI personalities. Native KNA-1 is always available and default;
//! the Linux compatibility personality is compiled only with the `abi-linux`
//! feature.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod abi;
pub mod init;
pub mod native;

#[cfg(target_os = "none")]
mod panic;

pub use init::kernel_main;

/// Re-exported neutral service modules.
pub use kernel_services::{
    acpi, ahci, console, crypto, drm, dynamic, e1000e, exec, fd, gfx, input, iommu, kma,
    loop_device, mmio_mapper, net, nvme, page_cache, pci, proc_backend, process, pty, sched,
    signals, smp, tpm, user, user_mem, vfs, virtio_9p, virtio_blk, virtio_gpu, virtio_modern,
    virtio_net, virtio_rng,
};

pub use kernel_services::drivers;
pub use kernel_services::fs;
pub use kernel_services::gfx_api;
pub use kernel_services::net_api;

/// Kernel identity reported by `uname`.
pub const KERNEL_NAME: &str = kavrion_abi::identity::PRODUCT;
pub const KERNEL_RELEASE: &str = kavrion_abi::identity::RELEASE;
