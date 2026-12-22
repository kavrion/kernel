//! Per-open DRM event queue (flip completion and vblank events).
//!
//! Linux delivers DRM events to userland through `read()` on the DRM file
//! descriptor, where every event is a complete `struct drm_event` record and
//! `poll(POLLIN)` wakes when one is queued. The queue is bounded and never
//! blocks: a full queue drops the new event and counts the drop.

use kernel_gfx::drm::{DRM_EVENT_VBLANK_BYTES, DrmEventVblank};

/// Maximum queued events per open DRM file (32 bytes each).
pub(crate) const EVENT_QUEUE_CAPACITY: usize = 32;

/// Bounded flip/vblank event ring.
pub(crate) struct EventQueue {
    slots: [DrmEventVblank; EVENT_QUEUE_CAPACITY],
    head: usize,
    len: usize,
    dropped: u64,
}

impl EventQueue {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [DrmEventVblank {
                type_: 0,
                length: 0,
                user_data: 0,
                tv_sec: 0,
                tv_usec: 0,
                sequence: 0,
                crtc_id: 0,
            }; EVENT_QUEUE_CAPACITY],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    #[cfg(test)]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub(crate) const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Queue one event; drops the newest event when the ring is full.
    pub(crate) fn push(&mut self, event: DrmEventVblank) -> bool {
        if self.len >= EVENT_QUEUE_CAPACITY {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let index = (self.head + self.len) % EVENT_QUEUE_CAPACITY;
        self.slots[index] = event;
        self.len += 1;
        true
    }

    /// Pop one event for encoding into a user buffer.
    pub(crate) fn pop(&mut self) -> Option<DrmEventVblank> {
        if self.len == 0 {
            return None;
        }
        let event = self.slots[self.head];
        self.head = (self.head + 1) % EVENT_QUEUE_CAPACITY;
        self.len -= 1;
        Some(event)
    }
}

/// Build a flip/vblank event record with a 32-byte payload length.
pub(crate) const fn vblank_event(
    type_: u32,
    user_data: u64,
    tv_sec: u32,
    tv_usec: u32,
    sequence: u32,
    crtc_id: u32,
) -> DrmEventVblank {
    DrmEventVblank {
        type_,
        length: DRM_EVENT_VBLANK_BYTES as u32,
        user_data,
        tv_sec,
        tv_usec,
        sequence,
        crtc_id,
    }
}

/// Build a `CRTC_SEQUENCE` event using the 32-byte vblank slot layout.
///
/// On the wire the tail fields are a 64-bit `time_ns` followed by a 64-bit
/// `sequence`; writing them as little-endian 32-bit halves through the vblank
/// layout produces exactly the `drm_event_crtc_sequence` byte order.
pub(crate) const fn crtc_sequence_event(
    user_data: u64,
    time_ns: i64,
    sequence: u64,
) -> DrmEventVblank {
    let time = time_ns as u64;
    DrmEventVblank {
        type_: kernel_gfx::drm::DRM_EVENT_CRTC_SEQUENCE,
        length: DRM_EVENT_VBLANK_BYTES as u32,
        user_data,
        tv_sec: (time & 0xffff_ffff) as u32,
        tv_usec: (time >> 32) as u32,
        sequence: (sequence & 0xffff_ffff) as u32,
        crtc_id: (sequence >> 32) as u32,
    }
}

/// Encode one event into the 32-byte x86_64 `struct drm_event_vblank` layout.
pub(crate) fn encode_event(event: &DrmEventVblank, out: &mut [u8]) -> bool {
    if out.len() < DRM_EVENT_VBLANK_BYTES {
        return false;
    }
    out[0..4].copy_from_slice(&event.type_.to_le_bytes());
    out[4..8].copy_from_slice(&event.length.to_le_bytes());
    out[8..16].copy_from_slice(&event.user_data.to_le_bytes());
    out[16..20].copy_from_slice(&event.tv_sec.to_le_bytes());
    out[20..24].copy_from_slice(&event.tv_usec.to_le_bytes());
    out[24..28].copy_from_slice(&event.sequence.to_le_bytes());
    out[28..32].copy_from_slice(&event.crtc_id.to_le_bytes());
    true
}

/// Convert monotonic nanoseconds into event timestamp fields.
pub(crate) fn monotonic_timestamp_u32(nanos: u64) -> (u32, u32) {
    let seconds = nanos / 1_000_000_000;
    let micros = (nanos % 1_000_000_000) / 1_000;
    (
        u32::try_from(seconds).unwrap_or(u32::MAX),
        u32::try_from(micros).unwrap_or(0),
    )
}

/// Copy as many complete events as fit in `buffer`; returns bytes written.
pub(crate) fn read_events(queue: &mut EventQueue, buffer: &mut [u8]) -> usize {
    let mut offset = 0usize;
    while buffer.len().saturating_sub(offset) >= DRM_EVENT_VBLANK_BYTES {
        let Some(event) = queue.pop() else {
            break;
        };
        if !encode_event(&event, &mut buffer[offset..offset + DRM_EVENT_VBLANK_BYTES]) {
            break;
        }
        offset += DRM_EVENT_VBLANK_BYTES;
    }
    offset
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_gfx::drm::{DRM_EVENT_FLIP_COMPLETE, DRM_EVENT_VBLANK};

    #[test]
    fn queue_is_fifo_and_bounded() {
        let mut queue = EventQueue::new();
        assert!(queue.is_empty());
        for index in 0..EVENT_QUEUE_CAPACITY {
            assert!(queue.push(vblank_event(
                DRM_EVENT_FLIP_COMPLETE,
                index as u64,
                1,
                2,
                index as u32,
                1
            )));
        }
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY);
        assert!(!queue.push(vblank_event(DRM_EVENT_VBLANK, 99, 0, 0, 0, 1)));
        assert_eq!(queue.dropped(), 1);
        let first = queue.pop().unwrap();
        assert_eq!(first.user_data, 0);
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY - 1);
    }

    #[test]
    fn encode_event_matches_drm_event_vblank_layout() {
        let event = vblank_event(DRM_EVENT_FLIP_COMPLETE, 0x1122_3344_5566_7788, 7, 8, 9, 1);
        let mut bytes = [0u8; DRM_EVENT_VBLANK_BYTES];
        assert!(encode_event(&event, &mut bytes));
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 32);
        assert_eq!(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            0x1122_3344_5566_7788
        );
        assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 7);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 9);
        assert_eq!(u32::from_le_bytes(bytes[28..32].try_into().unwrap()), 1);
        assert!(!encode_event(&event, &mut [0u8; 31]));
    }

    #[test]
    fn read_events_returns_only_complete_records() {
        let mut queue = EventQueue::new();
        queue.push(vblank_event(DRM_EVENT_VBLANK, 1, 0, 0, 1, 1));
        queue.push(vblank_event(DRM_EVENT_FLIP_COMPLETE, 2, 0, 0, 2, 1));
        let mut buffer = [0u8; 40];
        assert_eq!(read_events(&mut queue, &mut buffer), 32);
        assert_eq!(queue.len(), 1);
        let mut small = [0u8; 16];
        assert_eq!(read_events(&mut queue, &mut small), 0);
        let mut full = [0u8; 64];
        assert_eq!(read_events(&mut queue, &mut full), 32);
        assert_eq!(read_events(&mut queue, &mut full), 0);
    }

    #[test]
    fn crtc_sequence_event_encodes_two_64_bit_fields() {
        let event = crtc_sequence_event(0x55, 0x0000_0001_0000_0002, 0x0000_0003_0000_0004);
        let mut bytes = [0u8; DRM_EVENT_VBLANK_BYTES];
        assert!(encode_event(&event, &mut bytes));
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 32);
        assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 0x55);
        assert_eq!(
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            0x0000_0001_0000_0002
        );
        assert_eq!(
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            0x0000_0003_0000_0004
        );
    }

    #[test]
    fn monotonic_timestamp_conversion_is_exact() {
        assert_eq!(monotonic_timestamp_u32(0), (0, 0));
        assert_eq!(monotonic_timestamp_u32(1_500_999), (0, 1500));
        assert_eq!(monotonic_timestamp_u32(3_000_000_000), (3, 0));
    }
}
