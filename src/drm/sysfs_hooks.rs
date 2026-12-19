//! DRM sysfs connector inventory and VT switch hooks.
//!
//! `kernel-fs` cannot depend on `kernel`, so sysfs queries the live DRM
//! backend through function-pointer hooks registered here from [`super::init`].
//! The hooks also drive DRM master revocation when the active VT changes and
//! publish the active VT number back to `/sys/class/tty/tty0/active`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_fs::sysfs::DrmConnectorInfo;
use kernel_gfx::drm::{
    DRM_MODE_DPMS_OFF, DRM_MODE_DPMS_ON, DRM_MODE_DPMS_STANDBY, DRM_MODE_DPMS_SUSPEND,
    DrmModeModeInfo, MOCK_CRTC_ID,
};

use super::backend::DrmBackendOps;

static BACKEND: SpinLock<Option<Arc<dyn DrmBackendOps>>> = SpinLock::new(None);

/// Publish `backend` to sysfs/VT hooks.
pub(crate) fn install(backend: &Arc<dyn DrmBackendOps>) {
    *BACKEND.lock() = Some(Arc::clone(backend));
    kernel_fs::sysfs::set_vt_active_hook(vt_active_hook);
    kernel_fs::sysfs::set_drm_connectors_hook(drm_connectors_hook);
    crate::console::set_vt_switch_hook(on_vt_switch);
}

fn on_vt_switch(_active: u16) {
    let backend = BACKEND.lock().clone();
    if let Some(backend) = backend {
        backend.revoke_master();
    }
}

fn vt_active_hook() -> String {
    format!("tty{}", crate::console::console_vt_active())
}

fn connector_type_name(kind: u32) -> &'static str {
    match kind {
        kernel_gfx::drm::DRM_MODE_CONNECTOR_VIRTUAL => "Virtual",
        kernel_gfx::drm::DRM_MODE_CONNECTOR_DISPLAYPORT => "DisplayPort",
        kernel_gfx::drm::DRM_MODE_CONNECTOR_HDMIA => "HDMI-A",
        kernel_gfx::drm::DRM_MODE_CONNECTOR_EDP => "eDP",
        _ => "Unknown",
    }
}

fn dpms_name(value: u32) -> String {
    String::from(match value {
        DRM_MODE_DPMS_ON => "On",
        DRM_MODE_DPMS_STANDBY => "Standby",
        DRM_MODE_DPMS_SUSPEND => "Suspend",
        DRM_MODE_DPMS_OFF => "Off",
        _ => "On",
    })
}

fn drm_connectors_hook() -> Vec<DrmConnectorInfo> {
    let Some(backend) = BACKEND.lock().clone() else {
        return Vec::new();
    };
    let mut fbs = [0u32; 4];
    let mut crtcs = [0u32; 4];
    let mut connectors = [0u32; 4];
    let mut encoders = [0u32; 4];
    let resources = backend.get_resources(&mut fbs, &mut crtcs, &mut connectors, &mut encoders);
    let crtc = backend.get_crtc(MOCK_CRTC_ID).ok();
    let mut out = Vec::new();
    let connector_count = usize::try_from(resources.count_connectors)
        .unwrap_or(0)
        .min(connectors.len());
    for &connector_id in connectors.iter().take(connector_count) {
        let mut encoder_ids = [0u32; 8];
        let mut modes = [DrmModeModeInfo::default(); 32];
        let Ok(info) = backend.get_connector(connector_id, &mut encoder_ids, &mut modes) else {
            continue;
        };
        let mode_count = usize::try_from(info.mode_count)
            .unwrap_or(0)
            .min(modes.len());
        let mut mode_names = Vec::with_capacity(mode_count);
        for mode in modes.iter().take(mode_count) {
            mode_names.push(String::from_utf8_lossy(mode.name_bytes()).into_owned());
        }
        let enabled = crtc
            .as_ref()
            .is_some_and(|crtc| crtc.is_enabled() && crtc.connector_id == info.id);
        out.push(DrmConnectorInfo {
            name: format!(
                "card0-{}-{}",
                connector_type_name(info.connector_type),
                info.connector_type_id
            ),
            status: String::from(if info.connection == kernel_gfx::drm::DRM_MODE_CONNECTED {
                "connected"
            } else if info.connection == kernel_gfx::drm::DRM_MODE_DISCONNECTED {
                "disconnected"
            } else {
                "unknown"
            }),
            modes: mode_names,
            edid: backend.connector_edid().unwrap_or_default(),
            enabled,
            dpms: dpms_name(backend.connector_dpms()),
        });
    }
    out
}
