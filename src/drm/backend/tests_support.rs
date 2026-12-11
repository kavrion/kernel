//! Host-test accessors for the memory backend.
//!
//! These methods expose the internal counters without changing production
//! visibility. They are compiled only for `cfg(test)`.

use kernel_gfx::drm::ScanoutInfo;

use super::DrmBackend;

impl DrmBackend {
    pub(crate) fn dumb_count(&self) -> usize {
        self.state.lock().dumbs.len()
    }

    pub(crate) fn fb_count(&self) -> usize {
        self.state.lock().fbs.len()
    }

    pub(crate) fn mapping_pages(&self, handle: u32) -> Option<u64> {
        self.state
            .lock()
            .dumbs
            .get(&handle)
            .map(|entry| entry.mapping_pages)
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        self.state.lock().total_bytes
    }

    pub(crate) fn scanout(&self) -> ScanoutInfo {
        self.state.lock().scanout
    }

    pub(crate) fn page_flip_fence(&self) -> u64 {
        self.state.lock().page_flip_fence
    }
}
