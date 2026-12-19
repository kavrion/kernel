//! Explicit little-endian ABI wire codecs for DRM ioctl structs.
//!
//! Each `repr(C)` uAPI struct is encoded/decoded field by field so implicit
//! padding (for example in `drm_version` and `drm_mode_fb_cmd2`) is explicit
//! and host tests can use an in-memory byte window without `unsafe`.

use kernel_gfx::drm::*;

pub(crate) trait Wire: Sized {
    const SIZE: usize;
    fn encode(&self, out: &mut [u8]);
    fn decode(data: &[u8]) -> Self;
}

/// Codec for one field type used by [`wire_fields!`].
trait WireField: Sized {
    const SIZE: usize;
    fn encode_field(&self, out: &mut [u8]);
    fn decode_field(data: &[u8]) -> Self;
}

impl WireField for u16 {
    const SIZE: usize = 2;
    fn encode_field(&self, out: &mut [u8]) {
        out[..2].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_field(data: &[u8]) -> Self {
        u16::from_le_bytes([data[0], data[1]])
    }
}

impl WireField for u32 {
    const SIZE: usize = 4;
    fn encode_field(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_field(data: &[u8]) -> Self {
        u32::from_le_bytes([data[0], data[1], data[2], data[3]])
    }
}

impl WireField for i32 {
    const SIZE: usize = 4;
    fn encode_field(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_field(data: &[u8]) -> Self {
        i32::from_le_bytes([data[0], data[1], data[2], data[3]])
    }
}

impl WireField for u64 {
    const SIZE: usize = 8;
    fn encode_field(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_field(data: &[u8]) -> Self {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&data[..8]);
        u64::from_le_bytes(chunk)
    }
}

impl WireField for i64 {
    const SIZE: usize = 8;
    fn encode_field(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_field(data: &[u8]) -> Self {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&data[..8]);
        i64::from_le_bytes(chunk)
    }
}

impl<const N: usize> WireField for [u8; N] {
    const SIZE: usize = N;
    fn encode_field(&self, out: &mut [u8]) {
        out[..N].copy_from_slice(self);
    }
    fn decode_field(data: &[u8]) -> Self {
        let mut value = [0u8; N];
        value.copy_from_slice(&data[..N]);
        value
    }
}

impl<const N: usize> WireField for [u32; N] {
    const SIZE: usize = N * 4;
    fn encode_field(&self, out: &mut [u8]) {
        for (index, value) in self.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    fn decode_field(data: &[u8]) -> Self {
        let mut value = [0u32; N];
        for (index, slot) in value.iter_mut().enumerate() {
            let offset = index * 4;
            *slot = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
        }
        value
    }
}

impl<const N: usize> WireField for [u64; N] {
    const SIZE: usize = N * 8;
    fn encode_field(&self, out: &mut [u8]) {
        for (index, value) in self.iter().enumerate() {
            out[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    fn decode_field(data: &[u8]) -> Self {
        let mut value = [0u64; N];
        for (index, slot) in value.iter_mut().enumerate() {
            let offset = index * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&data[offset..offset + 8]);
            *slot = u64::from_le_bytes(chunk);
        }
        value
    }
}

impl WireField for DrmModeModeInfo {
    const SIZE: usize = core::mem::size_of::<DrmModeModeInfo>();
    fn encode_field(&self, out: &mut [u8]) {
        self.encode(out);
    }
    fn decode_field(data: &[u8]) -> Self {
        <Self as Wire>::decode(data)
    }
}

macro_rules! wire_fields {
    ($ty:ty { $($field:ident : $fty:ty),* $(,)? }) => {
        impl Wire for $ty {
            const SIZE: usize = 0 $(+ <$fty as WireField>::SIZE)*;
            #[allow(unused_assignments)]
            fn encode(&self, out: &mut [u8]) {
                let mut offset = 0usize;
                $(
                    let size = <$fty as WireField>::SIZE;
                    <$fty as WireField>::encode_field(&self.$field, &mut out[offset..offset + size]);
                    offset += size;
                )*
            }
            #[allow(unused_assignments)]
            fn decode(data: &[u8]) -> Self {
                let mut offset = 0usize;
                $(
                    let size = <$fty as WireField>::SIZE;
                    let $field = <$fty as WireField>::decode_field(&data[offset..offset + size]);
                    offset += size;
                )*
                Self { $($field),* }
            }
        }
    };
}

impl Wire for u32 {
    const SIZE: usize = 4;
    fn encode(&self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn decode(data: &[u8]) -> Self {
        u32::from_le_bytes([data[0], data[1], data[2], data[3]])
    }
}

impl Wire for DrmVersion {
    const SIZE: usize = core::mem::size_of::<DrmVersion>();
    fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.version_major.to_le_bytes());
        out[4..8].copy_from_slice(&self.version_minor.to_le_bytes());
        out[8..12].copy_from_slice(&self.version_patchlevel.to_le_bytes());
        out[12..16].fill(0);
        out[16..24].copy_from_slice(&self.name_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.name.to_le_bytes());
        out[32..40].copy_from_slice(&self.date_len.to_le_bytes());
        out[40..48].copy_from_slice(&self.date.to_le_bytes());
        out[48..56].copy_from_slice(&self.desc_len.to_le_bytes());
        out[56..64].copy_from_slice(&self.desc.to_le_bytes());
    }
    fn decode(data: &[u8]) -> Self {
        let i32_at = |offset: usize| {
            i32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };
        let u64_at = |offset: usize| {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&data[offset..offset + 8]);
            u64::from_le_bytes(chunk)
        };
        Self {
            version_major: i32_at(0),
            version_minor: i32_at(4),
            version_patchlevel: i32_at(8),
            name_len: u64_at(16),
            name: u64_at(24),
            date_len: u64_at(32),
            date: u64_at(40),
            desc_len: u64_at(48),
            desc: u64_at(56),
        }
    }
}

impl Wire for DrmModeFbCmd2 {
    const SIZE: usize = core::mem::size_of::<DrmModeFbCmd2>();
    fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.fb_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.width.to_le_bytes());
        out[8..12].copy_from_slice(&self.height.to_le_bytes());
        out[12..16].copy_from_slice(&self.pixel_format.to_le_bytes());
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        for (index, value) in self.handles.iter().enumerate() {
            let offset = 20 + index * 4;
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, value) in self.pitches.iter().enumerate() {
            let offset = 36 + index * 4;
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, value) in self.offsets.iter().enumerate() {
            let offset = 52 + index * 4;
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        out[68..72].fill(0);
        for (index, value) in self.modifier.iter().enumerate() {
            let offset = 72 + index * 8;
            out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    fn decode(data: &[u8]) -> Self {
        let u32_at = |offset: usize| {
            u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };
        let mut handles = [0u32; 4];
        for (index, slot) in handles.iter_mut().enumerate() {
            *slot = u32_at(20 + index * 4);
        }
        let mut pitches = [0u32; 4];
        for (index, slot) in pitches.iter_mut().enumerate() {
            *slot = u32_at(36 + index * 4);
        }
        let mut offsets = [0u32; 4];
        for (index, slot) in offsets.iter_mut().enumerate() {
            *slot = u32_at(52 + index * 4);
        }
        let mut modifier = [0u64; 4];
        for (index, slot) in modifier.iter_mut().enumerate() {
            let offset = 72 + index * 8;
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&data[offset..offset + 8]);
            *slot = u64::from_le_bytes(chunk);
        }
        Self {
            fb_id: u32_at(0),
            width: u32_at(4),
            height: u32_at(8),
            pixel_format: u32_at(12),
            flags: u32_at(16),
            handles,
            pitches,
            offsets,
            modifier,
        }
    }
}

wire_fields!(DrmUnique {
    unique_len: u64,
    unique: u64
});
wire_fields!(DrmAuth { magic: u32 });
wire_fields!(DrmGetCap {
    capability: u64,
    value: u64
});
wire_fields!(DrmSetClientCap {
    capability: u64,
    value: u64
});
wire_fields!(DrmSetClientName {
    name_len: u64,
    name: u64
});
wire_fields!(DrmGemClose {
    handle: u32,
    pad: u32
});
wire_fields!(DrmGemFlink {
    handle: u32,
    name: u32
});
wire_fields!(DrmGemOpen {
    name: u32,
    handle: u32,
    size: u64
});
wire_fields!(DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32
});
wire_fields!(DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
});
wire_fields!(DrmModeModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    type_: u32,
    name: [u8; DRM_DISPLAY_MODE_LEN],
});
wire_fields!(DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeInfo,
});
wire_fields!(DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
});
wire_fields!(DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
});
wire_fields!(DrmModeFbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
});
wire_fields!(DumbBuffer {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
});
wire_fields!(DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64
});
wire_fields!(DrmModeDestroyDumb { handle: u32 });
wire_fields!(DrmModeCrtcPageFlip {
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    reserved: u32,
    user_data: u64,
});
wire_fields!(DrmWaitVblankRequest {
    type_: u32,
    sequence: u32,
    signal: u64
});
wire_fields!(DrmWaitVblankReply {
    type_: u32,
    sequence: u32,
    tval_sec: i64,
    tval_usec: i64,
});
wire_fields!(DrmModeFbDirtyCmd {
    fb_id: u32,
    flags: u32,
    color: u32,
    num_clips: u32,
    clips_ptr: u64,
});
wire_fields!(DrmModeGetPlaneRes {
    plane_id_ptr: u64,
    count_planes: u32,
    pad: u32
});
wire_fields!(DrmModeGetPlane {
    plane_id: u32,
    crtc_id: u32,
    fb_id: u32,
    possible_crtcs: u32,
    gamma_size: u32,
    count_format_types: u32,
    format_type_ptr: u64,
});
wire_fields!(DrmModeSetPlane {
    plane_id: u32,
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    crtc_x: i32,
    crtc_y: i32,
    crtc_w: u32,
    crtc_h: u32,
    src_x: u32,
    src_y: u32,
    src_h: u32,
    src_w: u32,
});
wire_fields!(DrmModeGetProperty {
    values_ptr: u64,
    enum_blob_ptr: u64,
    prop_id: u32,
    flags: u32,
    name: [u8; DRM_PROP_NAME_LEN],
    count_values: u32,
    count_enum_blobs: u32,
});
wire_fields!(DrmModeGetBlob {
    blob_id: u32,
    length: u32,
    data: u64
});
wire_fields!(DrmModeCreateBlob {
    data: u64,
    length: u32,
    blob_id: u32
});
wire_fields!(DrmModeDestroyBlob { blob_id: u32 });
wire_fields!(DrmModeObjGetProperties {
    props_ptr: u64,
    prop_values_ptr: u64,
    count_props: u32,
    obj_id: u32,
    obj_type: u32,
    pad: u32,
});
wire_fields!(DrmModeObjSetProperty {
    value: u64,
    prop_id: u32,
    obj_id: u32,
    obj_type: u32,
    pad: u32,
});
wire_fields!(DrmModeConnectorSetProperty {
    value: u64,
    prop_id: u32,
    connector_id: u32,
});
wire_fields!(DrmModeAtomic {
    flags: u32,
    count_objs: u32,
    objs_ptr: u64,
    count_props_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    reserved: u64,
    user_data: u64,
});
wire_fields!(DrmModeCloseFb {
    fb_id: u32,
    pad: u32,
});
wire_fields!(DrmCrtcGetSequence {
    crtc_id: u32,
    active: u32,
    sequence: u64,
    sequence_ns: i64,
});
wire_fields!(DrmCrtcQueueSequence {
    crtc_id: u32,
    flags: u32,
    sequence: u64,
    user_data: u64,
});
wire_fields!(DrmModeCreateLease {
    object_ids: u64,
    object_count: u32,
    flags: u32,
    lessee_id: u32,
    fd: u32,
});
wire_fields!(DrmModeListLessees {
    count_lessees: u32,
    pad: u32,
    lessees_ptr: u64,
});
wire_fields!(DrmModeGetLease {
    count_objects: u32,
    pad: u32,
    objects_ptr: u64,
});
wire_fields!(DrmModeRevokeLease { lessee_id: u32 });
wire_fields!(DrmSetVersion {
    drm_di_major: i32,
    drm_di_minor: i32,
    drm_dd_major: i32,
    drm_dd_minor: i32,
});
wire_fields!(DrmSyncobjCreate {
    handle: u32,
    flags: u32,
});
wire_fields!(DrmSyncobjDestroy {
    handle: u32,
    pad: u32,
});
wire_fields!(DrmSyncobjHandle {
    handle: u32,
    flags: u32,
    fd: i32,
    pad: u32,
    point: u64,
});
wire_fields!(DrmSyncobjTransfer {
    src_handle: u32,
    dst_handle: u32,
    src_point: u64,
    dst_point: u64,
    flags: u32,
    pad: u32,
});
wire_fields!(DrmSyncobjWait {
    handles: u64,
    timeout_nsec: i64,
    count_handles: u32,
    flags: u32,
    first_signaled: u32,
    pad: u32,
    deadline_nsec: u64,
});
wire_fields!(DrmSyncobjTimelineWait {
    handles: u64,
    points: u64,
    timeout_nsec: i64,
    count_handles: u32,
    flags: u32,
    first_signaled: u32,
    pad: u32,
    deadline_nsec: u64,
});
wire_fields!(DrmSyncobjEventfd {
    handle: u32,
    flags: u32,
    point: u64,
    fd: i32,
    pad: u32,
});
wire_fields!(DrmSyncobjArray {
    handles: u64,
    count_handles: u32,
    pad: u32,
});
wire_fields!(DrmSyncobjTimelineArray {
    handles: u64,
    points: u64,
    count_handles: u32,
    flags: u32,
});

wire_fields!(DrmModeCrtcLut {
    crtc_id: u32,
    gamma_size: u32,
    red: u64,
    green: u64,
    blue: u64,
});
