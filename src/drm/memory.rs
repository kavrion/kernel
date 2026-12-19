//! Frame storage for DRM dumb buffers.
//!
//! Bare-metal and UEFI builds allocate physically contiguous frames from the
//! boot allocator, zero them through the identity map and return them when the
//! owning dumb buffer is dropped. Host tests (and host `clippy` builds) only
//! track page-aligned fake physical ranges because they cannot touch RAM.

#[cfg(not(all(target_arch = "x86_64", not(test))))]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_core::mem::Frame;

use kernel_core::mem::PAGE_SIZE;

/// Size of one page.
const PAGE: u64 = PAGE_SIZE as u64;

/// Host-only fake physical base for a dumb buffer.
#[cfg(not(all(target_arch = "x86_64", not(test))))]
static NEXT_FAKE_PHYS: AtomicU64 = AtomicU64::new(0x0000_0100_0000_0000);

/// Physically contiguous frame run owned by one dumb buffer.
#[cfg(all(target_arch = "x86_64", not(test)))]
#[derive(Clone, Copy)]
struct FrameRun {
    first: Frame,
    count: usize,
}

/// Memory behind one dumb buffer.
pub(super) struct DumbMemory {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    frames: FrameRun,
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    base: u64,
}

impl DumbMemory {
    /// Allocate and zero a frame run for `byte_len` bytes.
    pub(super) fn alloc(byte_len: u64) -> Option<Self> {
        let pages = byte_len.div_ceil(PAGE);
        if pages == 0 {
            return None;
        }
        let _count = usize::try_from(pages).ok()?;
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            let first = crate::init::with_frames(|frames| frames.alloc_contiguous(_count))?;
            let length = _count.checked_mul(kernel_core::mem::PAGE_SIZE)?;
            // SAFETY: the allocator returned `count` contiguous Conventional
            // frames, the boot identity map covers all of them, and this run
            // is dedicated to the new dumb buffer. No other reference to the
            // frames exists yet.
            unsafe {
                core::ptr::write_bytes(first.start().get() as *mut u8, 0, length);
            }
            Some(Self {
                frames: FrameRun {
                    first,
                    count: _count,
                },
            })
        }
        #[cfg(not(all(target_arch = "x86_64", not(test))))]
        {
            let size = pages.checked_mul(PAGE)?;
            let base = NEXT_FAKE_PHYS.fetch_add(size, Ordering::Relaxed);
            if base == 0 || base.checked_add(size).is_none() || !base.is_multiple_of(PAGE) {
                return None;
            }
            Some(Self { base })
        }
    }

    /// Physical address of the first page.
    pub(super) fn base_phys(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            self.frames.first.start().get()
        }
        #[cfg(not(all(target_arch = "x86_64", not(test))))]
        {
            self.base
        }
    }

    /// Byte slice over the buffer's frame run (bare metal) or an empty slice
    /// on host builds where frames have no backing memory.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    pub(super) fn as_slice(&self) -> &[u8] {
        let length = self
            .frames
            .count
            .saturating_mul(kernel_core::mem::PAGE_SIZE);
        // SAFETY: the frame run was allocated contiguously for this buffer,
        // the boot identity map covers all Conventional RAM for the kernel
        // lifetime, and the immutable slice is only read while the caller
        // holds the backend state lock (no device can write to dumb frames).
        unsafe { core::slice::from_raw_parts(self.frames.first.start().get() as *const u8, length) }
    }

    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    pub(super) fn as_slice(&self) -> &[u8] {
        &[]
    }
}

impl Drop for DumbMemory {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            let frames = self.frames;
            crate::init::with_frames(|allocator| {
                for offset in 0..frames.count {
                    allocator.free_frame(Frame::from_number(
                        frames.first.number().saturating_add(offset as u64),
                    ));
                }
            });
        }
    }
}
