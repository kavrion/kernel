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
const NO_LUT_VALUES: [u64; 2] = [0, 0];

static PROPERTIES: [PropertyDef; 16] = [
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
    // The CRTC has no programmable gamma/degamma LUT. Exposing the standard
    // size properties with value 0 lets clients (Aquamarine, KMS probes) query
    // them without treating the missing property as an error and skip gamma
    // programming cleanly.
    PropertyDef {
        id: PROP_GAMMA_LUT_SIZE,
        name: "GAMMA_LUT_SIZE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: &NO_LUT_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_DEGAMMA_LUT_SIZE,
        name: "DEGAMMA_LUT_SIZE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: &NO_LUT_VALUES,
        enums: &[],
    },
];

/// Property ids attached to the CRTC.
const CRTC_PROPERTIES: [u32; 4] = [
    PROP_ACTIVE,
    PROP_MODE_ID,
    PROP_GAMMA_LUT_SIZE,
    PROP_DEGAMMA_LUT_SIZE,
];
/// Property ids attached to the connector.
const CONNECTOR_PROPERTIES: [u32; 2] = [PROP_DPMS, PROP_CRTC_ID];
/// Property ids attached to the primary plane.
const PLANE_PROPERTIES: [u32; 11] = [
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
                PROP_DEGAMMA_LUT_SIZE
            ]
        );
        let gamma = property(PROP_GAMMA_LUT_SIZE).unwrap();
        assert_eq!(gamma.name, "GAMMA_LUT_SIZE");
        assert_eq!(gamma.flags, DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE);
        assert_eq!(gamma.values, &[0, 0]);
        assert_eq!(
            property(PROP_DEGAMMA_LUT_SIZE).unwrap().name,
            "DEGAMMA_LUT_SIZE"
        );
        assert_eq!(connector_properties(), &[PROP_DPMS, PROP_CRTC_ID]);
        assert_eq!(plane_properties().len(), 11);
        assert!(plane_properties().contains(&PROP_FB_ID));
        assert!(plane_properties().contains(&PROP_TYPE));
        assert_eq!(PLANE_FORMATS, [DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888]);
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
