//! Kernel-level random helpers built on the TCB CSPRNG.
//!
//! `kernel-fs` and other service crates depend on `kernel-core`, so the
//! reusable primitive is [`kernel_core::rand`]. This module wraps it with the
//! convenience shapes the kernel composition root needs (`AT_RANDOM`, UUID
//! formatting, boot entropy mixing).

pub mod random;
