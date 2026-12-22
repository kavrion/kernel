//! Per-file KMS modeset, page flip, vblank and atomic operations.

use alloc::vec::Vec;

use kernel_gfx::drm::{
    DRM_CRTC_SEQUENCE_NEXT_ON_MISS, DRM_CRTC_SEQUENCE_RELATIVE, DRM_EVENT_FLIP_COMPLETE,
    DRM_EVENT_VBLANK, DRM_MODE_PAGE_FLIP_EVENT, DRM_VBLANK_EVENT, DrmCrtcQueueSequence, DrmError,
    DrmEventVblank, DrmModeSetPlane, DrmWaitVblankReply, DrmWaitVblankRequest, MOCK_CRTC_ID,
    PageFlip, SetCrtcRequest,
};

use super::super::backend::AtomicProp;
use super::super::events::{crtc_sequence_event, monotonic_timestamp_u32, vblank_event};
use super::DrmFile;

impl DrmFile {
    fn push_event(&self, event: DrmEventVblank) {
        let _ = self.events.lock().push(event);
        crate::process::wake_poll_waiters();
    }

    fn now_timestamp() -> (u32, u32) {
        monotonic_timestamp_u32(kernel_core::arch::monotonic_nanos())
    }

    /// Signal completion of the flip just applied by the backend.
    ///
    /// The memory and virtio-gpu 2D backends program (and for virtio-gpu,
    /// transfer and flush) the new scanout synchronously inside the commit, so
    /// the flip is complete when the ioctl reaches this point. Queueing the
    /// event here is therefore equivalent to Linux's vblank delivery for a
    /// synchronous flip, and a later commit never sees `EBUSY` because an
    /// earlier flip event is still unread: each commit completes its own flip
    /// and appends a `FLIP_COMPLETE` record to the file's FIFO event queue.
    fn complete_flip(&self, user_data: u64, crtc_id: u32) {
        let sequence = self.backend.vblank_sequence();
        let (tv_sec, tv_usec) = Self::now_timestamp();
        self.push_event(vblank_event(
            DRM_EVENT_FLIP_COMPLETE,
            user_data,
            tv_sec,
            tv_usec,
            sequence,
            crtc_id,
        ));
    }

    /// `MODE_SETCRTC`.
    pub(crate) fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        if request.fb_id != 0 && !self.owned.lock().fbs.contains(&request.fb_id) {
            return Err(DrmError::NotFound);
        }
        let result = self.backend.set_crtc(request);
        if result.is_ok() {
            self.flush_closing_fbs();
        }
        result
    }

    /// `MODE_PAGE_FLIP`; an `EVENT` flag queues a synchronous flip-complete
    /// event for `read()` and `poll(POLLIN)`.
    pub(crate) fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        if !self.owned.lock().fbs.contains(&flip.fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.page_flip(flip)?;
        self.flush_closing_fbs();
        if flip.flags & DRM_MODE_PAGE_FLIP_EVENT != 0 {
            self.complete_flip(flip.user_data, flip.crtc_id);
        }
        Ok(())
    }

    /// `WAIT_VBLANK`; synchronous or event-queued when `DRM_VBLANK_EVENT` is
    /// set in the request type.
    pub(crate) fn wait_vblank(
        &self,
        request: DrmWaitVblankRequest,
    ) -> Result<DrmWaitVblankReply, DrmError> {
        let kind = request.type_ & 1;
        let flags = request.type_ & !1;
        if flags & !DRM_VBLANK_EVENT != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let masked = DrmWaitVblankRequest {
            type_: kind,
            sequence: request.sequence,
            signal: request.signal,
        };
        let mut reply = self.backend.wait_vblank(masked)?;
        reply.type_ = request.type_;
        if flags & DRM_VBLANK_EVENT != 0 {
            let (tv_sec, tv_usec) = Self::now_timestamp();
            self.push_event(vblank_event(
                DRM_EVENT_VBLANK,
                request.signal,
                tv_sec,
                tv_usec,
                reply.sequence,
                MOCK_CRTC_ID,
            ));
        }
        Ok(reply)
    }

    /// `MODE_SETPLANE` for the primary plane.
    pub(crate) fn set_plane(&self, request: &DrmModeSetPlane) -> Result<(), DrmError> {
        if request.fb_id != 0 && !self.owned.lock().fbs.contains(&request.fb_id) {
            return Err(DrmError::NotFound);
        }
        if request.fb_id == 0 && request.crtc_id != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let result = self.backend.set_plane(request);
        if result.is_ok() {
            self.flush_closing_fbs();
        }
        result
    }

    /// `MODE_ATOMIC`: validate ownership, run the backend commit and queue a
    /// flip-complete event when requested.
    pub(crate) fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
        page_flip_event: bool,
        user_data: u64,
    ) -> Result<(), DrmError> {
        self.check_atomic_ownership(props)?;
        let result = self.backend.atomic_commit(props, test_only)?;
        if !test_only {
            self.flush_closing_fbs();
        }
        if !test_only && page_flip_event {
            self.complete_flip(user_data, MOCK_CRTC_ID);
        }
        let _ = result;
        Ok(())
    }

    /// `CRTC_GET_SEQUENCE`: `(active, vblank sequence, monotonic ns)`.
    pub(crate) fn crtc_sequence(&self, crtc_id: u32) -> Result<(u32, u64, i64), DrmError> {
        let crtc = self.backend.get_crtc(crtc_id)?;
        let sequence = u64::from(self.backend.vblank_sequence());
        let nanos = kernel_core::arch::monotonic_nanos();
        let nanos = i64::try_from(nanos).unwrap_or(i64::MAX);
        Ok((u32::from(crtc.is_enabled()), sequence, nanos))
    }

    /// Legacy `MODE_GETGAMMA` CRTC ramp.
    pub(crate) fn gamma_ramp(&self, crtc_id: u32) -> Result<Vec<u16>, DrmError> {
        let _ = self.backend.get_crtc(crtc_id)?;
        Ok(self.backend.gamma_ramp())
    }

    /// Legacy `MODE_SETGAMMA` CRTC ramp.
    pub(crate) fn set_gamma_ramp(&self, crtc_id: u32, ramp: Vec<u16>) -> Result<(), DrmError> {
        let _ = self.backend.get_crtc(crtc_id)?;
        self.backend.set_gamma_ramp(ramp)
    }

    /// `CRTC_QUEUE_SEQUENCE`: synchronous software flips complete immediately,
    /// so the sequence event is queued as soon as the target is reached.
    pub(crate) fn queue_sequence(&self, request: &DrmCrtcQueueSequence) -> Result<(), DrmError> {
        let allowed = DRM_CRTC_SEQUENCE_RELATIVE | DRM_CRTC_SEQUENCE_NEXT_ON_MISS;
        if request.flags & !allowed != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let _crtc = self.backend.get_crtc(request.crtc_id)?;
        let current = u64::from(self.backend.vblank_sequence());
        let target = if request.flags & DRM_CRTC_SEQUENCE_RELATIVE != 0 {
            current.saturating_add(request.sequence)
        } else {
            request.sequence
        };
        let sequence = target.max(current);
        let nanos = kernel_core::arch::monotonic_nanos();
        let time_ns = i64::try_from(nanos).unwrap_or(i64::MAX);
        self.push_event(crtc_sequence_event(request.user_data, time_ns, sequence));
        Ok(())
    }
}
