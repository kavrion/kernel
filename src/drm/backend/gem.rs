//! GEM handle reference counting and flink name table.
//!
//! Dumb buffers are the device's GEM objects. A per-file handle set lives in
//! `DrmFile`; this module tracks how many files reference each object, assigns
//! global names for `GEM_FLINK`/`GEM_OPEN`, and frees an object once its last
//! handle is closed and no framebuffer or VMA still needs it.

use kernel_gfx::drm::DrmError;

use super::DrmBackend;

impl DrmBackend {
    /// `DRM_IOCTL_GEM_FLINK`: return (or allocate) the global name of `handle`.
    pub(crate) fn gem_flink(&self, handle: u32) -> Result<u32, DrmError> {
        let mut state = self.state.lock();
        if !state.dumbs.contains_key(&handle) {
            return Err(DrmError::NotFound);
        }
        if let Some(name) = state.flink_by_handle.get(&handle) {
            return Ok(*name);
        }
        let name = state.allocate_flink().ok_or(DrmError::NoSpace)?;
        state.flink_names.insert(name, handle);
        state.flink_by_handle.insert(handle, name);
        Ok(name)
    }

    /// Resolve a flink name to `(handle, size)` without taking a new reference.
    pub(crate) fn gem_open_lookup(&self, name: u32) -> Result<(u32, u64), DrmError> {
        let state = self.state.lock();
        let handle = *state.flink_names.get(&name).ok_or(DrmError::NotFound)?;
        let entry = state.dumbs.get(&handle).ok_or(DrmError::NotFound)?;
        Ok((handle, entry.size))
    }

    /// Take one additional file reference to an existing GEM object.
    pub(crate) fn gem_retain(&self, handle: u32) -> Result<u64, DrmError> {
        let mut state = self.state.lock();
        let entry = state.dumbs.get_mut(&handle).ok_or(DrmError::NotFound)?;
        entry.handle_refs = entry.handle_refs.checked_add(1).ok_or(DrmError::NoSpace)?;
        entry.destroy_on_unmap = false;
        Ok(entry.size)
    }

    /// Drop one file reference to a GEM object.
    ///
    /// Returns `true` when the object was freed immediately. When framebuffers
    /// or VMAs still reference the object it is marked idle-pending and freed
    /// by `remove_fb`/`release_pages` once those users drain.
    pub(crate) fn gem_release(&self, handle: u32) -> Result<bool, DrmError> {
        let mut state = self.state.lock();
        let entry = state.dumbs.get_mut(&handle).ok_or(DrmError::NotFound)?;
        if entry.handle_refs > 0 {
            entry.handle_refs -= 1;
        }
        if entry.handle_refs != 0 {
            return Ok(false);
        }
        entry.destroy_on_unmap = true;
        Ok(state.cleanup_handle(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::super::DrmBackend;
    use alloc::sync::Arc;
    use kernel_gfx::drm::{DRM_MAX_DUMB_BYTES, DrmError, DumbBuffer};

    fn backend() -> Arc<DrmBackend> {
        Arc::new(DrmBackend::new())
    }

    #[test]
    fn flink_names_are_stable_and_openable() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        let name = device.gem_flink(dumb.handle).unwrap();
        assert_eq!(device.gem_flink(dumb.handle), Ok(name));
        let (handle, size) = device.gem_open_lookup(name).unwrap();
        assert_eq!(handle, dumb.handle);
        assert_eq!(size, dumb.size);
        assert_eq!(device.gem_open_lookup(name + 1), Err(DrmError::NotFound));
        assert_eq!(device.gem_flink(999), Err(DrmError::NotFound));
    }

    #[test]
    fn handle_refcount_defers_free_until_last_release() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        assert_eq!(device.gem_retain(dumb.handle).unwrap(), dumb.size);
        assert_eq!(device.destroy_dumb(dumb.handle), Err(DrmError::Busy));
        assert!(!device.gem_release(dumb.handle).unwrap());
        assert_eq!(device.state.lock().dumbs.len(), 1);
        assert!(device.gem_release(dumb.handle).unwrap());
        assert_eq!(device.state.lock().dumbs.len(), 0);
        assert_eq!(device.gem_release(dumb.handle), Err(DrmError::NotFound));
    }

    #[test]
    fn release_keeps_object_alive_while_mapped_or_used_by_fb() {
        let device = backend();
        let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
        let _ = device.acquire_pages(dumb.handle, 1).unwrap();
        assert!(!device.gem_release(dumb.handle).unwrap());
        assert_eq!(device.state.lock().dumbs.len(), 1);
        device.release_pages(dumb.handle, 1);
        assert_eq!(device.state.lock().dumbs.len(), 0);
        assert!(dumb.size <= DRM_MAX_DUMB_BYTES);
    }
}
