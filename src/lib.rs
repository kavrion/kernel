//! kernel: composition root of the kernel.
//!
//! This crate wires `kernel-core` (TCB) with services (`kernel-fs`, `kernel-net`,
//! `kernel-drivers`, `kernel-gfx`) and exposes the syscall dispatcher.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod console;
mod dynamic;
pub mod exec;
pub mod fd;
pub mod init;
pub mod net;
pub mod page_cache;
pub mod proc_backend;
pub mod process;
pub mod pty;
pub mod sched;
pub mod signals;
pub mod syscall;
pub mod user;
pub mod vfs;
pub mod virtio_9p;
pub mod virtio_blk;
pub mod virtio_net;
pub mod virtio_rng;

#[cfg(target_os = "none")]
mod panic;

pub use init::kernel_main;

/// Service crates composed by the kernel.
pub use kernel_drivers as drivers;
pub use kernel_fs as fs;
pub use kernel_gfx as gfx;
pub use kernel_net as net_api;

/// Kernel identity reported by `uname`.
pub const KERNEL_NAME: &str = "kernel";
pub const KERNEL_RELEASE: &str = env!("CARGO_PKG_VERSION");
