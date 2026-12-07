//! kernel: composition root of the kernel.
//!
//! This crate wires `kernel-core` (TCB) with services (`kernel-fs`, `kernel-net`,
//! `kernel-drivers`, `kernel-gfx`) and exposes the syscall dispatcher.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod console;
pub mod init;
pub mod sched;
pub mod syscall;

#[cfg(target_os = "none")]
mod panic;

pub use init::kernel_main;

/// Service crates composed by the kernel.
pub use kernel_drivers as drivers;
pub use kernel_fs as fs;
pub use kernel_gfx as gfx;
pub use kernel_net as net;

/// Kernel identity reported by `uname`.
pub const KERNEL_NAME: &str = "kernel";
pub const KERNEL_RELEASE: &str = env!("CARGO_PKG_VERSION");
