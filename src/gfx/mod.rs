//! Kernel graphics integration.
//!
//! The reusable drawing primitives live in the `kernel-gfx` service crate
//! (re-exported as [`crate::gfx_api`]). This module hosts the local glue that
//! binds those primitives to the firmware framebuffer owned by the kernel.

pub mod fbcon;
