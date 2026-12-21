//! kernel: composition root of the kernel.
//!
//! This crate wires `kernel-core` (TCB) with services (`kernel-fs`, `kernel-net`,
//! `kernel-drivers`, `kernel-gfx`) and exposes the syscall dispatcher.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod acpi;
pub mod ahci;
pub mod console;
pub mod crypto;
pub mod drm;
mod dynamic;
pub mod e1000e;
pub mod exec;
pub mod fd;
pub mod gfx;
pub mod init;
pub(crate) mod input;
pub(crate) mod iommu;
mod kma;
pub mod loop_device;
pub(crate) mod mmio_mapper;
pub mod net;
pub mod nvme;
pub mod page_cache;
mod pci;
pub mod proc_backend;
pub mod process;
pub mod pty;
pub mod sched;
pub mod signals;
pub mod smp;
pub mod syscall;
pub mod tpm;
pub mod user;
pub mod vfs;
pub mod virtio_9p;
pub mod virtio_blk;
pub(crate) mod virtio_gpu;
mod virtio_modern;
pub mod virtio_net;
pub mod virtio_rng;

#[cfg(target_os = "none")]
mod panic;

pub use init::kernel_main;

/// Service crates composed by the kernel.
pub use kernel_drivers as drivers;
pub use kernel_fs as fs;
pub use kernel_gfx as gfx_api;
pub use kernel_net as net_api;

/// Kernel identity reported by `uname`.
pub const KERNEL_NAME: &str = kernel_abi::identity::PRODUCT;
pub const KERNEL_RELEASE: &str = kernel_abi::identity::RELEASE;
