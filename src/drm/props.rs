//! Minimal generic KMS property catalogue for `/dev/dri/card0`.
//!
//! The device exposes one CRTC, one virtual connector and one primary plane.
//! Their property ids, names, flags, ranges and enum descriptions follow the
//! standard Linux DRM/KMS uAPI so libdrm, wlroots and other atomic clients can
//! discover and drive the pipeline without driver-specific knowledge.

use kernel_gfx::drm::*;

/// Object id of the primary plane exposed by the single-CRTC device.
///
/// The CRTC, connector and encoder keep the historical id `1` used by the F4
/// fixtures. Atomic requests carry only object ids, so the primary plane uses
/// a distinct id.
pub(crate) const PRIMARY_PLANE_ID: u32 = 2;
/// Object id of the optional software cursor plane.
pub(crate) const CURSOR_PLANE_ID: u32 = 3;
/// Number of entries in the CRTC gamma/degamma lookup tables.
pub(crate) const GAMMA_LUT_SIZE: u32 = 256;
/// Byte size of one gamma LUT blob (256 entries x 3 channels x u16).
pub(crate) const GAMMA_LUT_BYTES: usize = GAMMA_LUT_SIZE as usize * 3 * 2;

/// Property ids are allocated above the legacy object ids to avoid ambiguity.
pub(crate) const PROP_DPMS: u32 = 0x100;
pub(crate) const PROP_CRTC_ID: u32 = 0x101;
pub(crate) const PROP_ACTIVE: u32 = 0x102;
pub(crate) const PROP_MODE_ID: u32 = 0x103;
pub(crate) const PROP_TYPE: u32 = 0x104;
pub(crate) const PROP_FB_ID: u32 = 0x105;
pub(crate) const PROP_CRTC_X: u32 = 0x106;
pub(crate) const PROP_CRTC_Y: u32 = 0x107;
pub(crate) const PROP_CRTC_W: u32 = 0x108;
pub(crate) const PROP_CRTC_H: u32 = 0x109;
pub(crate) const PROP_SRC_X: u32 = 0x10a;
pub(crate) const PROP_SRC_Y: u32 = 0x10b;
pub(crate) const PROP_SRC_W: u32 = 0x10c;
pub(crate) const PROP_SRC_H: u32 = 0x10d;
pub(crate) const PROP_GAMMA_LUT_SIZE: u32 = 0x10e;
pub(crate) const PROP_DEGAMMA_LUT_SIZE: u32 = 0x10f;
pub(crate) const PROP_GAMMA_LUT: u32 = 0x110;
pub(crate) const PROP_DEGAMMA_LUT: u32 = 0x111;
pub(crate) const PROP_IN_FORMATS: u32 = 0x112;
pub(crate) const PROP_EDID: u32 = 0x113;

/// One enum value and its symbolic name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PropertyEnum {
    pub(crate) value: u64,
    pub(crate) name: &'static str,
}

/// Static metadata for one KMS property.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PropertyDef {
    pub(crate) id: u32,
    pub(crate) name: &'static str,
    pub(crate) flags: u32,
    pub(crate) values: &'static [u64],
    pub(crate) enums: &'static [PropertyEnum],
}

impl PropertyDef {
    /// Fixed 32-byte name field padded with NULs.
    pub(crate) fn name_field(&self) -> [u8; DRM_PROP_NAME_LEN] {
        let mut field = [0u8; DRM_PROP_NAME_LEN];
        let bytes = self.name.as_bytes();
        let count = bytes.len().min(DRM_PROP_NAME_LEN - 1);
        field[..count].copy_from_slice(&bytes[..count]);
        field
    }
}

const DPMS_VALUES: [u64; 4] = [0, 1, 2, 3];
const DPMS_ENUMS: [PropertyEnum; 4] = [
    PropertyEnum {
        value: 0,
        name: "On",
    },
    PropertyEnum {
        value: 1,
        name: "Standby",
    },
    PropertyEnum {
        value: 2,
        name: "Suspend",
    },
    PropertyEnum {
        value: 3,
        name: "Off",
    },
];
const OBJECT_CRTC: [u64; 1] = [DRM_MODE_OBJECT_CRTC as u64];
const OBJECT_FB: [u64; 1] = [DRM_MODE_OBJECT_FB as u64];
const BOOL_VALUES: [u64; 2] = [0, 1];
const PLANE_TYPE_VALUES: [u64; 3] = [0, 1, 2];
const PLANE_TYPE_ENUMS: [PropertyEnum; 3] = [
    PropertyEnum {
        value: 0,
        name: "Overlay",
    },
    PropertyEnum {
        value: 1,
        name: "Primary",
    },
    PropertyEnum {
        value: 2,
        name: "Cursor",
    },
];
const SIGNED_COORD_VALUES: [u64; 2] = [(i32::MIN as i64) as u64, (i32::MAX as i64) as u64];
const SIZE_VALUES: [u64; 2] = [0, i32::MAX as u64];
const SOURCE_VALUES: [u64; 2] = [0, u32::MAX as u64];
const LUT_SIZE_VALUES: [u64; 2] = [0, GAMMA_LUT_SIZE as u64];

static PROPERTIES: [PropertyDef; 20] = [
    PropertyDef {
        id: PROP_DPMS,
        name: "DPMS",
        flags: DRM_MODE_PROP_ENUM,
        values: &DPMS_VALUES,
        enums: &DPMS_ENUMS,
    },
    PropertyDef {
        id: PROP_CRTC_ID,
        name: "CRTC_ID",
        flags: DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC,
        values: &OBJECT_CRTC,
        enums: &[],
    },
    PropertyDef {
        id: PROP_ACTIVE,
        name: "ACTIVE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &BOOL_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_MODE_ID,
        name: "MODE_ID",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_TYPE,
        name: "type",
        flags: DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE,
        values: &PLANE_TYPE_VALUES,
        enums: &PLANE_TYPE_ENUMS,
    },
    PropertyDef {
        id: PROP_FB_ID,
        name: "FB_ID",
        flags: DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC,
        values: &OBJECT_FB,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_X,
        name: "CRTC_X",
        flags: DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SIGNED_COORD_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_Y,
        name: "CRTC_Y",
        flags: DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SIGNED_COORD_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_W,
        name: "CRTC_W",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_H,
        name: "CRTC_H",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_X,
        name: "SRC_X",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_Y,
        name: "SRC_Y",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_W,
        name: "SRC_W",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_H,
        name: "SRC_H",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    // The CRTC reports a 256-entry LUT size so KMS clients can query and
    // program GAMMA_LUT/DEGAMMA_LUT blobs. The LUT is validated and stored;
    // scanout compositing with it is deferred to hardware-kernel drivers.
    PropertyDef {
        id: PROP_GAMMA_LUT_SIZE,
        name: "GAMMA_LUT_SIZE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: &LUT_SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_DEGAMMA_LUT_SIZE,
        name: "DEGAMMA_LUT_SIZE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: &LUT_SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_GAMMA_LUT,
        name: "GAMMA_LUT",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_DEGAMMA_LUT,
        name: "DEGAMMA_LUT",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_IN_FORMATS,
        name: "IN_FORMATS",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_IMMUTABLE,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_EDID,
        name: "EDID",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_IMMUTABLE,
        values: &[],
        enums: &[],
    },
];

/// Property ids attached to the CRTC.
const CRTC_PROPERTIES: [u32; 6] = [
    PROP_ACTIVE,
    PROP_MODE_ID,
    PROP_GAMMA_LUT_SIZE,
    PROP_DEGAMMA_LUT_SIZE,
    PROP_GAMMA_LUT,
    PROP_DEGAMMA_LUT,
];
/// Property ids attached to the connector.
const CONNECTOR_PROPERTIES: [u32; 3] = [PROP_DPMS, PROP_CRTC_ID, PROP_EDID];
/// Property ids attached to each plane.
const PLANE_PROPERTIES: [u32; 12] = [
    PROP_TYPE,
    PROP_CRTC_ID,
    PROP_FB_ID,
    PROP_CRTC_X,
    PROP_CRTC_Y,
    PROP_CRTC_W,
    PROP_CRTC_H,
    PROP_SRC_X,
    PROP_SRC_Y,
    PROP_SRC_W,
    PROP_SRC_H,
    PROP_IN_FORMATS,
];
/// Formats accepted by the primary plane.
pub(crate) const PLANE_FORMATS: [u32; 2] = [DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888];

/// Look up property metadata by id.
pub(crate) fn property(id: u32) -> Option<&'static PropertyDef> {
    PROPERTIES.iter().find(|def| def.id == id)
}

/// `true` when `id` is a property defined by this device.
pub(crate) fn is_known_property(id: u32) -> bool {
    property(id).is_some()
}

pub(crate) fn crtc_properties() -> &'static [u32] {
    &CRTC_PROPERTIES
}

pub(crate) fn connector_properties() -> &'static [u32] {
    &CONNECTOR_PROPERTIES
}

pub(crate) fn plane_properties() -> &'static [u32] {
    &PLANE_PROPERTIES
}

/// Copy a property name into the uAPI 32-byte field.
pub(crate) fn name_field(name: &str) -> [u8; DRM_PROP_NAME_LEN] {
    let mut field = [0u8; DRM_PROP_NAME_LEN];
    let bytes = name.as_bytes();
    let count = bytes.len().min(DRM_PROP_NAME_LEN - 1);
    field[..count].copy_from_slice(&bytes[..count]);
    field
}

/// Fill the uAPI enum array for a property, up to `capacity`.
pub(crate) fn copy_enum_blob(def: &PropertyDef, capacity: usize, out: &mut [u8]) -> usize {
    let count = capacity.min(def.enums.len());
    let stride = core::mem::size_of::<DrmModePropertyEnum>();
    for (index, entry) in def.enums.iter().take(count).enumerate() {
        let mut record = [0u8; core::mem::size_of::<DrmModePropertyEnum>()];
        record[..8].copy_from_slice(&entry.value.to_le_bytes());
        let name = name_field(entry.name);
        record[8..8 + DRM_PROP_NAME_LEN].copy_from_slice(&name);
        let offset = index * stride;
        out[offset..offset + stride].copy_from_slice(&record);
    }
    count
}

/// Build the `IN_FORMATS` blob advertising the linear modifier for both
/// supported formats.
pub(crate) fn in_formats_blob() -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    const HEADER: usize = 24;
    const FORMAT_BYTES: usize = 8;
    let formats_offset = HEADER as u32;
    let modifiers_offset = (HEADER + FORMAT_BYTES) as u32;
    let mut out = Vec::with_capacity(HEADER + FORMAT_BYTES + 24);
    out.extend_from_slice(&1u32.to_le_bytes()); // version = FORMAT_BLOB_CURRENT
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&2u32.to_le_bytes()); // count_formats
    out.extend_from_slice(&formats_offset.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // count_modifiers
    out.extend_from_slice(&modifiers_offset.to_le_bytes());
    out.extend_from_slice(&DRM_FORMAT_XRGB8888.to_le_bytes());
    out.extend_from_slice(&DRM_FORMAT_ARGB8888.to_le_bytes());
    // drm_format_modifier: formats (u64), offset (u32), pad (u32), modifier (u64)
    let mask: u64 = 0b11;
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&kernel_gfx::drm::DRM_FORMAT_MOD_LINEAR.to_le_bytes());
    out
}

/// Synthesize a minimal 128-byte EDID 1.3 block for the current mode.
///
/// The block has the mandatory header, a valid checksum, a preferred detailed
/// timing descriptor for `width`x`height` at `refresh_hz` and a monitor name
/// descriptor. KMS clients that read the connector `EDID` property or sysfs
/// `edid` attribute can therefore discover the mode without hardware.
pub(crate) fn synth_edid(width: u32, height: u32, refresh_hz: u32) -> alloc::vec::Vec<u8> {
    use alloc::vec;
    let mut edid = vec![0u8; 128];
    let header = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    edid[..8].copy_from_slice(&header);
    // Manufacturer "KVR": 5-bit letters in big-endian bit order.
    let vendor: u16 = ((b'K' as u16 - b'@' as u16) << 10)
        | ((b'V' as u16 - b'@' as u16) << 5)
        | (b'R' as u16 - b'@' as u16);
    edid[8..10].copy_from_slice(&vendor.to_be_bytes());
    edid[10..12].copy_from_slice(&0x0001u16.to_le_bytes());
    edid[12..16].copy_from_slice(&0u32.to_le_bytes());
    edid[16] = 1; // manufacture week
    edid[17] = 36; // year 2026 - 1990
    edid[18] = 1; // EDID 1.3
    edid[19] = 3;
    edid[20] = 0x80; // digital input
    edid[21] = 52; // 52 cm horizontal
    edid[22] = 30; // 30 cm vertical
    edid[23] = 120; // gamma 2.2
    edid[24] = 0x0a; // RGB 4:4:4 + preferred timing in DTD1
    // Chromaticity defaults (sRGB-like).
    edid[25..35].copy_from_slice(&[0xee, 0x91, 0xa3, 0x54, 0x4c, 0x99, 0x26, 0x0f, 0x50, 0x54]);
    // Established timings: 640x480@60, 800x600@60, 1024x768@60.
    edid[35] = 0x21;
    edid[36] = 0x08;
    edid[37] = 0x00;
    // Standard timings left unused.
    for slot in 0..8 {
        let index = 38 + slot * 2;
        edid[index] = 0x01;
        edid[index + 1] = 0x01;
    }
    // Detailed timing descriptor 1 for the current mode.
    let w = width.clamp(1, 4095) as u16;
    let h = height.clamp(1, 4095) as u16;
    let refresh = refresh_hz.clamp(30, 240);
    let hblank = 160u16;
    let vblank = 30u16;
    let htotal = w.saturating_add(hblank);
    let vtotal = h.saturating_add(vblank);
    let clock_10khz = (u32::from(htotal) * u32::from(vtotal) * refresh / 1000) / 10;
    let clock_10khz = clock_10khz.clamp(1, 0xffff) as u16;
    let dtd = 54usize;
    edid[dtd..dtd + 2].copy_from_slice(&clock_10khz.to_le_bytes());
    edid[dtd + 2] = (w & 0xff) as u8;
    edid[dtd + 3] = (hblank & 0xff) as u8;
    edid[dtd + 4] = (((w >> 8) & 0x0f) << 4 | ((hblank >> 8) & 0x0f)) as u8;
    edid[dtd + 5] = (h & 0xff) as u8;
    edid[dtd + 6] = (vblank & 0xff) as u8;
    edid[dtd + 7] = (((h >> 8) & 0x0f) << 4 | ((vblank >> 8) & 0x0f)) as u8;
    edid[dtd + 8] = 24; // hsync offset
    edid[dtd + 9] = 136; // hsync width
    edid[dtd + 10] = 3; // vsync offset/width
    edid[dtd + 11] = 6;
    edid[dtd + 12] = 0x20; // digital separate, h+/v-
    edid[dtd + 13] = w as u8;
    edid[dtd + 14] = h as u8;
    edid[dtd + 15] = 0;
    edid[dtd + 16] = 0;
    edid[dtd + 17] = 0x1e;
    // Monitor name descriptor at offset 72.
    let name = b"Kavrion";
    let name_at = 72usize;
    edid[name_at] = 0;
    edid[name_at + 1] = 0;
    edid[name_at + 2] = 0;
    edid[name_at + 3] = 0xfc;
    edid[name_at + 4] = 0;
    let mut index = 0;
    while index < 13 {
        if index < name.len() {
            edid[name_at + 5 + index] = name[index];
        } else if index == name.len() {
            edid[name_at + 5 + index] = b'\n';
        } else {
            edid[name_at + 5 + index] = b' ';
        }
        index += 1;
    }
    // Remaining descriptors at 90 and 108 stay zero (dummy descriptors).
    // Extension count and checksum.
    edid[126] = 0;
    let sum: u8 = edid[..127]
        .iter()
        .fold(0u8, |acc, byte| acc.wrapping_add(*byte));
    edid[127] = 0u8.wrapping_sub(sum);
    edid
}

/// Validate that a gamma LUT blob has the expected byte length.
pub(crate) fn valid_gamma_lut(data: &[u8]) -> bool {
    data.len() == GAMMA_LUT_BYTES
}

/// Encode a `drm_mode_modeinfo` as the 68 little-endian bytes stored in a
/// `MODE_ID` property blob.
pub(crate) fn encode_mode_info(mode: &DrmModeModeInfo) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut out = Vec::with_capacity(core::mem::size_of::<DrmModeModeInfo>());
    out.extend_from_slice(&mode.clock.to_le_bytes());
    out.extend_from_slice(&mode.hdisplay.to_le_bytes());
    out.extend_from_slice(&mode.hsync_start.to_le_bytes());
    out.extend_from_slice(&mode.hsync_end.to_le_bytes());
    out.extend_from_slice(&mode.htotal.to_le_bytes());
    out.extend_from_slice(&mode.hskew.to_le_bytes());
    out.extend_from_slice(&mode.vdisplay.to_le_bytes());
    out.extend_from_slice(&mode.vsync_start.to_le_bytes());
    out.extend_from_slice(&mode.vsync_end.to_le_bytes());
    out.extend_from_slice(&mode.vtotal.to_le_bytes());
    out.extend_from_slice(&mode.vscan.to_le_bytes());
    out.extend_from_slice(&mode.vrefresh.to_le_bytes());
    out.extend_from_slice(&mode.flags.to_le_bytes());
    out.extend_from_slice(&mode.type_.to_le_bytes());
    out.extend_from_slice(&mode.name);
    out
}

/// Decode a `drm_mode_modeinfo` blob; requires at least 68 bytes.
pub(crate) fn decode_mode_info(data: &[u8]) -> Option<DrmModeModeInfo> {
    if data.len() < core::mem::size_of::<DrmModeModeInfo>() {
        return None;
    }
    let u16_at = |offset: usize| u16::from_le_bytes([data[offset], data[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ])
    };
    let mut name = [0u8; DRM_DISPLAY_MODE_LEN];
    name.copy_from_slice(&data[36..36 + DRM_DISPLAY_MODE_LEN]);
    Some(DrmModeModeInfo {
        clock: u32_at(0),
        hdisplay: u16_at(4),
        hsync_start: u16_at(6),
        hsync_end: u16_at(8),
        htotal: u16_at(10),
        hskew: u16_at(12),
        vdisplay: u16_at(14),
        vsync_start: u16_at(16),
        vsync_end: u16_at(18),
        vtotal: u16_at(20),
        vscan: u16_at(22),
        vrefresh: u32_at(24),
        flags: u32_at(28),
        type_: u32_at(32),
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_catalogue_matches_linux_names_and_flags() {
        let dpms = property(PROP_DPMS).unwrap();
        assert_eq!(dpms.name, "DPMS");
        assert_eq!(dpms.flags, DRM_MODE_PROP_ENUM);
        assert_eq!(dpms.enums.len(), 4);
        assert_eq!(dpms.enums[3].name, "Off");

        let active = property(PROP_ACTIVE).unwrap();
        assert_eq!(active.name, "ACTIVE");
        assert_eq!(active.flags, DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC);
        assert_eq!(active.values, &[0, 1]);

        let mode = property(PROP_MODE_ID).unwrap();
        assert_eq!(mode.name, "MODE_ID");
        assert_eq!(mode.flags, DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC);

        let crtc_id = property(PROP_CRTC_ID).unwrap();
        assert_eq!(crtc_id.flags, DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC);
        assert_eq!(crtc_id.values, &[u64::from(DRM_MODE_OBJECT_CRTC)]);

        let fb = property(PROP_FB_ID).unwrap();
        assert_eq!(fb.values, &[u64::from(DRM_MODE_OBJECT_FB)]);

        let signed = property(PROP_CRTC_X).unwrap();
        assert_eq!(
            signed.flags,
            DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC
        );
        assert_eq!(signed.values[0], (i32::MIN as i64) as u64);
        assert_eq!(signed.values[1], i32::MAX as u64);

        assert!(property(PROP_TYPE).is_some());
        assert!(property(0xdead).is_none());
    }

    #[test]
    fn object_property_lists_are_coherent() {
        assert_eq!(
            crtc_properties(),
            &[
                PROP_ACTIVE,
                PROP_MODE_ID,
                PROP_GAMMA_LUT_SIZE,
                PROP_DEGAMMA_LUT_SIZE,
                PROP_GAMMA_LUT,
                PROP_DEGAMMA_LUT
            ]
        );
        let gamma = property(PROP_GAMMA_LUT_SIZE).unwrap();
        assert_eq!(gamma.name, "GAMMA_LUT_SIZE");
        assert_eq!(gamma.flags, DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE);
        assert_eq!(gamma.values, &[0, u64::from(GAMMA_LUT_SIZE)]);
        assert_eq!(
            property(PROP_DEGAMMA_LUT_SIZE).unwrap().name,
            "DEGAMMA_LUT_SIZE"
        );
        assert_eq!(
            property(PROP_GAMMA_LUT).unwrap().flags,
            DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC
        );
        assert_eq!(
            connector_properties(),
            &[PROP_DPMS, PROP_CRTC_ID, PROP_EDID]
        );
        assert_eq!(plane_properties().len(), 12);
        assert!(plane_properties().contains(&PROP_FB_ID));
        assert!(plane_properties().contains(&PROP_TYPE));
        assert!(plane_properties().contains(&PROP_IN_FORMATS));
        assert_eq!(PLANE_FORMATS, [DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888]);
    }

    #[test]
    fn edid_blob_is_valid_and_in_formats_advertises_linear() {
        let edid = synth_edid(1280, 720, 60);
        assert_eq!(edid.len(), 128);
        assert_eq!(
            &edid[..8],
            &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
        let sum = edid.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte));
        assert_eq!(sum, 0);
        assert!(valid_gamma_lut(&[0u8; GAMMA_LUT_BYTES]));
        assert!(!valid_gamma_lut(&[0u8; GAMMA_LUT_BYTES - 2]));

        let formats = in_formats_blob();
        assert_eq!(formats.len(), 56);
        assert_eq!(u32::from_le_bytes(formats[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(formats[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(formats[12..16].try_into().unwrap()), 24);
        assert_eq!(u32::from_le_bytes(formats[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(formats[20..24].try_into().unwrap()), 32);
        assert_eq!(
            u32::from_le_bytes(formats[24..28].try_into().unwrap()),
            DRM_FORMAT_XRGB8888
        );
        assert_eq!(
            u32::from_le_bytes(formats[28..32].try_into().unwrap()),
            DRM_FORMAT_ARGB8888
        );
        assert_eq!(u64::from_le_bytes(formats[32..40].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(formats[48..56].try_into().unwrap()), 0);
    }

    #[test]
    fn mode_info_blob_round_trips() {
        let mode = DrmModeModeInfo::new(1280, 720, 60);
        let bytes = encode_mode_info(&mode);
        assert_eq!(bytes.len(), core::mem::size_of::<DrmModeModeInfo>());
        assert_eq!(decode_mode_info(&bytes), Some(mode));
        assert!(decode_mode_info(&bytes[..67]).is_none());
    }

    #[test]
    fn enum_blob_copy_respects_capacity() {
        let dpms = property(PROP_DPMS).unwrap();
        let mut out = [0u8; 2 * 40];
        let count = copy_enum_blob(dpms, 2, &mut out);
        assert_eq!(count, 2);
        assert_eq!(u64::from_le_bytes(out[..8].try_into().unwrap()), 0);
        assert_eq!(&out[8..10], b"On");
        assert_eq!(&out[40 + 8..40 + 15], b"Standby");
    }
}
