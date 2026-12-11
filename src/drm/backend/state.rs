//! Shared dumb-buffer/framebuffer bookkeeping.
//!
//! Both backends use the same handle ids, limits, framebuffer validation and
//! scanout state. Only the memory backend is defined here; the virtio-gpu
//! backend wraps this state and adds device resources around it.

use alloc::collections::BTreeMap;

use kernel_gfx::drm::{
    DRM_MAX_DUMB_HANDLES, DRM_MAX_DUMB_HEIGHT, DRM_MAX_DUMB_WIDTH, DRM_MAX_FRAMEBUFFERS, DrmError,
    DrmModeModeInfo, DumbBuffer, ScanoutInfo, dumb_pitch,
};

use super::super::memory::DumbMemory;

/// Default connector mode.
pub(super) const DEFAULT_WIDTH: u32 = 1024;
pub(super) const DEFAULT_HEIGHT: u32 = 768;
pub(super) const DEFAULT_REFRESH_HZ: u32 = 60;

/// One live dumb buffer.
pub(super) struct DumbEntry {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) pitch: u32,
    pub(super) size: u64,
    pub(super) memory: DumbMemory,
    /// Pages currently referenced by process VMAs, including fork copies.
    pub(super) mapping_pages: u64,
    /// A closing descriptor asked to free the buffer once mappings drain.
    pub(super) destroy_on_unmap: bool,
}

/// One framebuffer object.
#[derive(Clone, Copy)]
pub(super) struct FbEntry {
    pub(super) id: u32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) pitch: u32,
    pub(super) format: u32,
    pub(super) handle: u32,
}

pub(super) struct BackendState {
    pub(super) mode: DrmModeModeInfo,
    pub(super) dumbs: BTreeMap<u32, DumbEntry>,
    pub(super) fbs: BTreeMap<u32, FbEntry>,
    pub(super) scanout: ScanoutInfo,
    pub(super) next_handle: u32,
    pub(super) next_fb: u32,
    pub(super) total_bytes: u64,
    pub(super) page_flip_fence: u64,
    pub(super) vblank_sequence: u64,
    pub(super) master: bool,
}

impl BackendState {
    pub(super) fn new() -> Self {
        Self {
            mode: DrmModeModeInfo::new(DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_REFRESH_HZ),
            dumbs: BTreeMap::new(),
            fbs: BTreeMap::new(),
            scanout: ScanoutInfo::default(),
            next_handle: 1,
            next_fb: 1,
            total_bytes: 0,
            page_flip_fence: 0,
            vblank_sequence: 0,
            master: false,
        }
    }

    pub(super) fn allocate_handle(&mut self) -> Option<u32> {
        for _ in 0..=DRM_MAX_DUMB_HANDLES {
            let handle = self.next_handle.max(1);
            self.next_handle = handle.checked_add(1).unwrap_or(1);
            if !self.dumbs.contains_key(&handle) {
                return Some(handle);
            }
        }
        None
    }

    pub(super) fn allocate_fb(&mut self) -> Option<u32> {
        for _ in 0..=DRM_MAX_FRAMEBUFFERS {
            let id = self.next_fb.max(1);
            self.next_fb = id.checked_add(1).unwrap_or(1);
            if !self.fbs.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    pub(super) fn validate_fb_geometry(
        &self,
        width: u32,
        height: u32,
        pitch: u32,
        handle: u32,
    ) -> Result<(), DrmError> {
        if width == 0 || height == 0 || width > DRM_MAX_DUMB_WIDTH || height > DRM_MAX_DUMB_HEIGHT {
            return Err(DrmError::InvalidArgument);
        }
        let dumb = self.dumbs.get(&handle).ok_or(DrmError::NotFound)?;
        if dumb.width != width || dumb.height != height || dumb.pitch != pitch {
            return Err(DrmError::InvalidArgument);
        }
        Ok(())
    }

    pub(super) fn push_fb(
        &mut self,
        width: u32,
        height: u32,
        pitch: u32,
        format: u32,
        handle: u32,
    ) -> Result<u32, DrmError> {
        if self.fbs.len() >= DRM_MAX_FRAMEBUFFERS {
            return Err(DrmError::NoSpace);
        }
        let id = self.allocate_fb().ok_or(DrmError::NoSpace)?;
        self.fbs.insert(
            id,
            FbEntry {
                id,
                width,
                height,
                pitch,
                format,
                handle,
            },
        );
        Ok(id)
    }

    /// Validate `request` and allocate a dumb entry backed by `memory`.
    pub(super) fn push_dumb(
        &mut self,
        request: DumbBuffer,
        pitch: u32,
        size: u64,
        memory: DumbMemory,
    ) -> Result<DumbBuffer, DrmError> {
        let handle = self.allocate_handle().ok_or(DrmError::NoSpace)?;
        self.dumbs.insert(
            handle,
            DumbEntry {
                width: request.width,
                height: request.height,
                pitch,
                size,
                memory,
                mapping_pages: 0,
                destroy_on_unmap: false,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(size);
        Ok(DumbBuffer {
            height: request.height,
            width: request.width,
            bpp: 32,
            flags: 0,
            handle,
            pitch,
            size,
        })
    }
}

/// Validate a `CREATE_DUMB` request against `limits`.
pub(super) fn validate_dumb(
    request: DumbBuffer,
    limits: kernel_gfx::drm::DumbLimits,
) -> Result<(u32, u64), DrmError> {
    if request.bpp != 32 || request.flags != 0 {
        return Err(DrmError::InvalidArgument);
    }
    if request.width == 0
        || request.height == 0
        || request.width > limits.max_width
        || request.height > limits.max_height
    {
        return Err(DrmError::InvalidArgument);
    }
    let pitch = dumb_pitch(request.width).ok_or(DrmError::InvalidArgument)?;
    if pitch > limits.max_pitch {
        return Err(DrmError::InvalidArgument);
    }
    let size = u64::from(pitch)
        .checked_mul(u64::from(request.height))
        .ok_or(DrmError::InvalidArgument)?;
    if size > limits.max_buffer_bytes {
        return Err(DrmError::NoSpace);
    }
    Ok((pitch, size))
}
