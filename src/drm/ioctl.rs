//! DRM ioctl dispatcher for `/dev/dri/card0`.
//!
//! The descriptor layer routes `ioctl` on a dynamic character device here.
//! Every user pointer is validated by the syscall copy helpers before the
//! kernel touches it; the backend itself only sees plain `repr(C)` values and
//! caller-provided slices. Supported requests are the dumb-scanout subset
//! implemented by the memory backend; everything else returns `ENOTTY` so
//! libdrm probes fail predictably.
//!
//! The two-call `GETRESOURCES`/`GETCONNECTOR` pattern is modelled in the usual
//! way: the input counts are the user buffer capacities, the backend fills at
//! most that many ids and the output counts report the real totals. Counts are
//! capped at small compile-time limits so a hostile caller cannot force a
//! large kernel allocation.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use super::file::DrmFile;
use super::kernel_error;

use crate::syscall::user::{read_user, user_slice, user_slice_mut, write_user};

/// Maximum resource ids copied in one `GETRESOURCES` call.
const MAX_RESOURCE_IDS: usize = 64;
/// Maximum connector ids in one `GETCONNECTOR`/`SETCRTC` call.
const MAX_CONNECTOR_IDS: usize = 16;
/// Maximum modes copied in one `GETCONNECTOR` call.
const MAX_CONNECTOR_MODES: usize = 32;

/// Dispatch one DRM ioctl.
///
/// `arg` is the raw third syscall argument. The request constants already
/// encode the direction and argument size; this function matches the exact
/// x86_64 numbers from `kernel_gfx::drm::ioctl`.
pub(crate) fn dispatch(file: &DrmFile, request: u32, arg: u64) -> KernelResult<i64> {
    match request {
        DRM_IOCTL_VERSION => version(file, arg),
        DRM_IOCTL_GET_CAP => get_cap(file, arg),
        DRM_IOCTL_SET_MASTER => {
            file.set_master(true);
            Ok(0)
        }
        DRM_IOCTL_DROP_MASTER => {
            file.set_master(false);
            Ok(0)
        }
        DRM_IOCTL_GET_MAGIC => write_arg(
            arg,
            DrmAuth {
                magic: file.get_magic(),
            },
        ),
        DRM_IOCTL_AUTH_MAGIC => {
            let auth = read_arg::<DrmAuth>(arg)?;
            file.auth_magic(auth.magic).map_err(kernel_error)?;
            Ok(0)
        }
        DRM_IOCTL_WAIT_VBLANK => wait_vblank(file, arg),
        DRM_IOCTL_MODE_GETRESOURCES => get_resources(file, arg),
        DRM_IOCTL_MODE_GETCRTC => get_crtc(file, arg),
        DRM_IOCTL_MODE_SETCRTC => set_crtc(file, arg),
        DRM_IOCTL_MODE_GETENCODER => get_encoder(file, arg),
        DRM_IOCTL_MODE_GETCONNECTOR => get_connector(file, arg),
        DRM_IOCTL_MODE_GETFB => get_fb(file, arg),
        DRM_IOCTL_MODE_ADDFB => add_fb(file, arg),
        DRM_IOCTL_MODE_RMFB => remove_fb(file, arg),
        DRM_IOCTL_MODE_PAGE_FLIP => page_flip(file, arg),
        DRM_IOCTL_MODE_CREATE_DUMB => create_dumb(file, arg),
        DRM_IOCTL_MODE_MAP_DUMB => map_dumb(file, arg),
        DRM_IOCTL_MODE_DESTROY_DUMB => destroy_dumb(file, arg),
        DRM_IOCTL_MODE_ADDFB2 => add_fb2(file, arg),
        DRM_IOCTL_MODE_GETFB2 => get_fb2(file, arg),
        _ => Err(KernelError::Abi(Errno::ENOTTY)),
    }
}

fn read_arg<T: Copy>(ptr: u64) -> KernelResult<T> {
    read_user(ptr).map_err(KernelError::Abi)
}

fn write_arg<T>(ptr: u64, value: T) -> KernelResult<i64> {
    let result = write_user(ptr, value);
    if result == 0 {
        Ok(0)
    } else {
        Err(KernelError::Abi(Errno::EFAULT))
    }
}

fn copy_out(ptr: u64, capacity: usize, bytes: &[u8]) -> KernelResult<()> {
    let count = capacity.min(bytes.len());
    if count == 0 {
        return Ok(());
    }
    let target = user_slice_mut(ptr, count).ok_or(KernelError::Abi(Errno::EFAULT))?;
    target.copy_from_slice(&bytes[..count]);
    Ok(())
}

fn read_u32_array(ptr: u64, count: usize, max: usize) -> KernelResult<Vec<u32>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > max {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let bytes = count
        .checked_mul(4)
        .ok_or(KernelError::Abi(Errno::EINVAL))?;
    let source = user_slice(ptr, bytes).ok_or(KernelError::Abi(Errno::EFAULT))?;
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * 4;
        values.push(u32::from_le_bytes([
            source[offset],
            source[offset + 1],
            source[offset + 2],
            source[offset + 3],
        ]));
    }
    Ok(values)
}

fn copy_out_u32_array(ptr: u64, capacity: usize, values: &[u32]) -> KernelResult<()> {
    let count = capacity.min(values.len());
    if count == 0 {
        return Ok(());
    }
    let mut bytes = Vec::with_capacity(count * 4);
    for value in &values[..count] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    copy_out(ptr, count * 4, &bytes)
}

fn copy_out_modes(ptr: u64, capacity: usize, modes: &[DrmModeModeInfo]) -> KernelResult<()> {
    let count = capacity.min(modes.len());
    let stride = u64::try_from(core::mem::size_of::<DrmModeModeInfo>())
        .map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    for (index, mode) in modes.iter().take(count).enumerate() {
        let offset = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(stride))
            .and_then(|offset| ptr.checked_add(offset))
            .ok_or(KernelError::Abi(Errno::EFAULT))?;
        if write_user(offset, *mode) != 0 {
            return Err(KernelError::Abi(Errno::EFAULT));
        }
    }
    Ok(())
}

fn copy_out_string(ptr: u64, capacity: u64, text: &[u8], out_len: &mut u64) -> KernelResult<()> {
    *out_len = text.len() as u64;
    if capacity == 0 {
        return Ok(());
    }
    let count = usize::try_from(capacity.min(text.len() as u64)).unwrap_or(0);
    if count == 0 {
        return Ok(());
    }
    let target = user_slice_mut(ptr, count).ok_or(KernelError::Abi(Errno::EFAULT))?;
    target.copy_from_slice(&text[..count]);
    Ok(())
}

fn version(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut version = read_arg::<DrmVersion>(arg)?;
    let info = file.version();
    version.version_major = info.major;
    version.version_minor = info.minor;
    version.version_patchlevel = info.patchlevel;
    copy_out_string(
        version.name,
        version.name_len,
        info.name.as_bytes(),
        &mut version.name_len,
    )?;
    copy_out_string(
        version.date,
        version.date_len,
        info.date.as_bytes(),
        &mut version.date_len,
    )?;
    copy_out_string(
        version.desc,
        version.desc_len,
        info.description.as_bytes(),
        &mut version.desc_len,
    )?;
    write_arg(arg, version)
}

fn get_cap(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut capability = read_arg::<DrmGetCap>(arg)?;
    capability.value = file.get_cap(capability.capability).map_err(kernel_error)?;
    write_arg(arg, capability)
}

fn wait_vblank(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmWaitVblankRequest>(arg)?;
    let reply = file.wait_vblank(request).map_err(kernel_error)?;
    write_arg(arg, reply)
}

fn get_resources(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut card = read_arg::<DrmModeCardRes>(arg)?;
    let fb_capacity = usize::try_from(card.count_fbs)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let crtc_capacity = usize::try_from(card.count_crtcs)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let connector_capacity = usize::try_from(card.count_connectors)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let encoder_capacity = usize::try_from(card.count_encoders)
        .unwrap_or(MAX_RESOURCE_IDS)
        .min(MAX_RESOURCE_IDS);
    let mut fbs = vec![0u32; fb_capacity];
    let mut crtcs = vec![0u32; crtc_capacity];
    let mut connectors = vec![0u32; connector_capacity];
    let mut encoders = vec![0u32; encoder_capacity];
    let info = file.get_resources(&mut fbs, &mut crtcs, &mut connectors, &mut encoders);
    copy_out_u32_array(card.fb_id_ptr, card.count_fbs as usize, &fbs)?;
    copy_out_u32_array(card.crtc_id_ptr, card.count_crtcs as usize, &crtcs)?;
    copy_out_u32_array(
        card.connector_id_ptr,
        card.count_connectors as usize,
        &connectors,
    )?;
    copy_out_u32_array(card.encoder_id_ptr, card.count_encoders as usize, &encoders)?;
    card.count_fbs = info.count_fbs;
    card.count_crtcs = info.count_crtcs;
    card.count_connectors = info.count_connectors;
    card.count_encoders = info.count_encoders;
    card.min_width = info.min_width;
    card.max_width = info.max_width;
    card.min_height = info.min_height;
    card.max_height = info.max_height;
    write_arg(arg, card)
}

fn get_crtc(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeCrtc>(arg)?;
    let state = file.get_crtc(request.crtc_id).map_err(kernel_error)?;
    request.crtc_id = state.id;
    request.fb_id = state.fb_id;
    request.x = state.x;
    request.y = state.y;
    request.gamma_size = 0;
    request.mode_valid = u32::from(state.mode.is_some());
    request.mode = state.mode.map(DrmModeModeInfo::from).unwrap_or_default();
    write_arg(arg, request)
}

fn set_crtc(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmModeCrtc>(arg)?;
    let connectors = read_u32_array(
        request.set_connectors_ptr,
        request.count_connectors as usize,
        MAX_CONNECTOR_IDS,
    )?;
    let mode = if request.mode_valid != 0 {
        Some(KmsMode::from(request.mode))
    } else {
        None
    };
    let set = SetCrtcRequest {
        crtc_id: request.crtc_id,
        fb_id: request.fb_id,
        x: request.x,
        y: request.y,
        mode,
        connectors: &connectors,
    };
    file.set_crtc(&set).map_err(kernel_error)?;
    Ok(0)
}

fn get_encoder(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeGetEncoder>(arg)?;
    let encoder = file.get_encoder(request.encoder_id).map_err(kernel_error)?;
    request.encoder_id = encoder.id;
    request.encoder_type = encoder.encoder_type;
    request.crtc_id = encoder.crtc_id;
    request.possible_crtcs = encoder.possible_crtcs;
    request.possible_clones = encoder.possible_clones;
    write_arg(arg, request)
}

fn get_connector(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeGetConnector>(arg)?;
    let encoder_capacity = usize::try_from(request.count_encoders)
        .unwrap_or(MAX_CONNECTOR_IDS)
        .min(MAX_CONNECTOR_IDS);
    let mode_capacity = usize::try_from(request.count_modes)
        .unwrap_or(MAX_CONNECTOR_MODES)
        .min(MAX_CONNECTOR_MODES);
    let mut encoders = vec![0u32; encoder_capacity];
    let mut modes = vec![DrmModeModeInfo::default(); mode_capacity];
    let info = file
        .get_connector(request.connector_id, &mut encoders, &mut modes)
        .map_err(kernel_error)?;
    copy_out_u32_array(
        request.encoders_ptr,
        request.count_encoders as usize,
        &encoders,
    )?;
    copy_out_modes(request.modes_ptr, request.count_modes as usize, &modes)?;
    request.count_modes = info.mode_count;
    request.count_props = info.props_count;
    request.count_encoders = info.encoder_count;
    request.encoder_id = info.encoder_id;
    request.connector_id = info.id;
    request.connector_type = info.connector_type;
    request.connector_type_id = info.connector_type_id;
    request.connection = info.connection;
    request.mm_width = info.mm_width;
    request.mm_height = info.mm_height;
    request.subpixel = info.subpixel;
    write_arg(arg, request)
}

fn create_dumb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DumbBuffer>(arg)?;
    let dumb = file.create_dumb(request).map_err(kernel_error)?;
    write_arg(arg, dumb)
}

fn map_dumb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeMapDumb>(arg)?;
    request.offset = file.map_dumb(request.handle).map_err(kernel_error)?;
    write_arg(arg, request)
}

fn destroy_dumb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmModeDestroyDumb>(arg)?;
    file.destroy_dumb(request.handle).map_err(kernel_error)?;
    Ok(0)
}

fn add_fb2(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeFbCmd2>(arg)?;
    let fb = file.add_fb2(request).map_err(kernel_error)?;
    request.fb_id = fb;
    write_arg(arg, request)
}

fn get_fb2(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmModeFbCmd2>(arg)?;
    let fb = file.get_fb2(request.fb_id).map_err(kernel_error)?;
    write_arg(arg, fb)
}

fn add_fb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let mut request = read_arg::<DrmModeFbCmd>(arg)?;
    let fb = file.add_fb(request).map_err(kernel_error)?;
    request.fb_id = fb;
    write_arg(arg, request)
}

fn get_fb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmModeFbCmd>(arg)?;
    let fb = file.get_fb(request.fb_id).map_err(kernel_error)?;
    write_arg(arg, fb)
}

fn remove_fb(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let fb_id = read_arg::<u32>(arg)?;
    file.remove_fb(fb_id).map_err(kernel_error)?;
    Ok(0)
}

fn page_flip(file: &DrmFile, arg: u64) -> KernelResult<i64> {
    let request = read_arg::<DrmModeCrtcPageFlip>(arg)?;
    file.page_flip(PageFlip::from(request))
        .map_err(kernel_error)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    use super::super::backend::DrmBackend;

    fn file() -> DrmFile {
        DrmFile::new(Arc::new(DrmBackend::new()))
    }

    #[test]
    fn unsupported_requests_report_enotty_without_touching_arg() {
        let file = file();
        assert_eq!(
            dispatch(&file, DRM_IOCTL_MODE_ATOMIC, 0),
            Err(KernelError::Abi(Errno::ENOTTY))
        );
        assert_eq!(
            dispatch(&file, DRM_IOCTL_SET_CLIENT_CAP, 0),
            Err(KernelError::Abi(Errno::ENOTTY))
        );
        assert_eq!(
            dispatch(&file, DRM_IOCTL_PRIME_HANDLE_TO_FD, 0),
            Err(KernelError::Abi(Errno::ENOTTY))
        );
    }

    #[test]
    fn null_user_pointers_report_efault() {
        let file = file();
        for request in [
            DRM_IOCTL_VERSION,
            DRM_IOCTL_GET_CAP,
            DRM_IOCTL_MODE_GETRESOURCES,
            DRM_IOCTL_MODE_CREATE_DUMB,
            DRM_IOCTL_MODE_MAP_DUMB,
            DRM_IOCTL_MODE_ADDFB2,
            DRM_IOCTL_MODE_SETCRTC,
            DRM_IOCTL_MODE_PAGE_FLIP,
        ] {
            assert_eq!(
                dispatch(&file, request, 0),
                Err(KernelError::Abi(Errno::EFAULT)),
                "{request:#x}"
            );
        }
    }

    #[test]
    fn version_constants_and_sizes_match_the_uapi() {
        assert_eq!(DRM_IOCTL_VERSION, 0xc040_6400);
        assert_eq!(
            kernel_gfx::drm::ioc_size(DRM_IOCTL_MODE_CREATE_DUMB),
            core::mem::size_of::<DumbBuffer>()
        );
        assert_eq!(kernel_gfx::drm::ioc_size(DRM_IOCTL_MODE_PAGE_FLIP), 24);
    }
}
