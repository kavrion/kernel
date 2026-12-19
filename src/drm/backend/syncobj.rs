//! DRM syncobj create/destroy/signal/wait/query state.
//!
//! Sync objects are represented by a single monotonic 64-bit point per object.
//! Binary syncobjs map unsignaled/signaled to points 0/1; timeline syncobjs
//! use arbitrary points raised by `SIGNAL`/`TIMELINE_SIGNAL`. There are no
//! asynchronous GPU fences in the software backends, so wait operations
//! succeed immediately when the requested point is already reached and return
//! `ETIMEDOUT` (mapped by the ioctl layer) otherwise.

use kernel_gfx::drm::DrmError;

use super::DrmBackend;
use super::state::SyncobjEntry;

impl DrmBackend {
    /// Create a syncobj handle, signaled when requested.
    pub(crate) fn syncobj_create(&self, signaled: bool) -> Result<u32, DrmError> {
        let mut state = self.state.lock();
        let handle = state.allocate_syncobj().ok_or(DrmError::NoSpace)?;
        state.syncobjs.insert(
            handle,
            SyncobjEntry {
                point: u64::from(signaled),
            },
        );
        Ok(handle)
    }

    /// Destroy a syncobj handle.
    pub(crate) fn syncobj_destroy(&self, handle: u32) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        if state.syncobjs.remove(&handle).is_none() {
            return Err(DrmError::NotFound);
        }
        Ok(())
    }

    /// Raise a binary (point 1) or timeline point of a syncobj.
    pub(crate) fn syncobj_signal(&self, handle: u32, point: Option<u64>) -> Result<(), DrmError> {
        let raise = match point {
            Some(0) => return Err(DrmError::InvalidArgument),
            Some(point) => point,
            None => 1,
        };
        let mut state = self.state.lock();
        let entry = state.syncobjs.get_mut(&handle).ok_or(DrmError::NotFound)?;
        entry.point = entry.point.max(raise);
        Ok(())
    }

    /// Reset a syncobj to the unsignaled point 0.
    pub(crate) fn syncobj_reset(&self, handle: u32) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        let entry = state.syncobjs.get_mut(&handle).ok_or(DrmError::NotFound)?;
        entry.point = 0;
        Ok(())
    }

    /// Current point of a syncobj (0 when unsignaled).
    pub(crate) fn syncobj_point(&self, handle: u32) -> Result<u64, DrmError> {
        let state = self.state.lock();
        let entry = state.syncobjs.get(&handle).ok_or(DrmError::NotFound)?;
        Ok(entry.point)
    }

    /// Transfer a reached point from one syncobj to another.
    pub(crate) fn syncobj_transfer(
        &self,
        src_handle: u32,
        src_point: u64,
        dst_handle: u32,
        dst_point: u64,
    ) -> Result<(), DrmError> {
        let mut state = self.state.lock();
        let src = *state.syncobjs.get(&src_handle).ok_or(DrmError::NotFound)?;
        if !state.syncobjs.contains_key(&dst_handle) {
            return Err(DrmError::NotFound);
        }
        let reached = if src_point == 0 {
            src.point >= 1
        } else {
            src.point >= src_point
        };
        if reached {
            let raise = if dst_point == 0 { 1 } else { dst_point };
            if let Some(dst) = state.syncobjs.get_mut(&dst_handle) {
                dst.point = dst.point.max(raise);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn binary_syncobj_signal_reset_and_destroy() {
        let backend = Arc::new(DrmBackend::new());
        let handle = backend.syncobj_create(false).unwrap();
        assert_eq!(backend.syncobj_point(handle), Ok(0));
        backend.syncobj_signal(handle, None).unwrap();
        assert_eq!(backend.syncobj_point(handle), Ok(1));
        backend.syncobj_reset(handle).unwrap();
        assert_eq!(backend.syncobj_point(handle), Ok(0));
        backend.syncobj_destroy(handle).unwrap();
        assert_eq!(backend.syncobj_point(handle), Err(DrmError::NotFound));
        assert_eq!(backend.syncobj_destroy(handle), Err(DrmError::NotFound));
        let signaled = backend.syncobj_create(true).unwrap();
        assert_eq!(backend.syncobj_point(signaled), Ok(1));
    }

    #[test]
    fn timeline_points_and_transfer_are_monotonic() {
        let backend = Arc::new(DrmBackend::new());
        let src = backend.syncobj_create(false).unwrap();
        let dst = backend.syncobj_create(false).unwrap();
        assert_eq!(
            backend.syncobj_signal(src, Some(0)),
            Err(DrmError::InvalidArgument)
        );
        backend.syncobj_signal(src, Some(7)).unwrap();
        assert_eq!(backend.syncobj_point(src), Ok(7));
        backend.syncobj_signal(src, Some(3)).unwrap();
        assert_eq!(backend.syncobj_point(src), Ok(7));
        backend.syncobj_transfer(src, 5, dst, 4).unwrap();
        assert_eq!(backend.syncobj_point(dst), Ok(4));
        backend.syncobj_transfer(src, 8, dst, 9).unwrap();
        assert_eq!(backend.syncobj_point(dst), Ok(4));
        assert_eq!(
            backend.syncobj_transfer(src, 1, 999, 1),
            Err(DrmError::NotFound)
        );
    }
}
