//! Core, client-capability and GEM/PRIME DRM ioctl handlers.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use super::super::file::DrmFile;
use super::super::kernel_error;
use super::user::{UserCopy, copy_out_string, read_arg, write_arg};

pub(super) fn version<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut version = read_arg::<U, DrmVersion>(user, arg)?;
    let info = file.version();
    version.version_major = info.major;
    version.version_minor = info.minor;
    version.version_patchlevel = info.patchlevel;
    copy_out_string(
        user,
        version.name,
        version.name_len,
        info.name.as_bytes(),
        &mut version.name_len,
    )?;
    copy_out_string(
        user,
        version.date,
        version.date_len,
        info.date.as_bytes(),
        &mut version.date_len,
    )?;
    copy_out_string(
        user,
        version.desc,
        version.desc_len,
        info.description.as_bytes(),
        &mut version.desc_len,
    )?;
    write_arg(user, arg, version)
}

/// `SET_VERSION`: libdrm's `drmSetInterfaceVersion` negotiates the libdrm
/// interface (major 1) and the DDX driver version. Accept major 1 and report
/// the same values back.
pub(super) fn set_version<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmSetVersion>(user, arg)?;
    if request.drm_di_major != 1 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    request.drm_dd_major = 1;
    write_arg(user, arg, request)
}

pub(super) fn get_cap<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut capability = read_arg::<U, DrmGetCap>(user, arg)?;
    capability.value = file.get_cap(capability.capability).map_err(kernel_error)?;
    write_arg(user, arg, capability)
}

pub(super) fn get_unique<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmUnique>(user, arg)?;
    let text = file.unique_id().as_bytes();
    let required = text.len().saturating_add(1);
    let capacity = usize::try_from(request.unique_len).unwrap_or(usize::MAX);
    request.unique_len = required as u64;
    if capacity > 0 {
        let limit = capacity.min(required);
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(limit)
            .map_err(|_| KernelError::NoMemory)?;
        bytes.resize(limit, 0);
        let copy = text.len().min(limit);
        bytes[..copy].copy_from_slice(&text[..copy]);
        if copy < limit {
            bytes[copy] = 0;
        }
        user.copy_out(request.unique, &bytes)
            .map_err(KernelError::Abi)?;
    }
    write_arg(user, arg, request)
}

/// `SET_UNIQUE`: only clearing (`unique_len = 0`) is accepted; the device bus
/// id is fixed and cannot be changed by userland.
pub(super) fn set_unique<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmUnique>(user, arg)?;
    if request.unique_len == 0 {
        return Ok(0);
    }
    let len = usize::try_from(request.unique_len)
        .map_err(|_| KernelError::Abi(Errno::EINVAL))?
        .min(256);
    let mut scratch = [0u8; 256];
    user.copy_in(request.unique, &mut scratch[..len])
        .map_err(KernelError::Abi)?;
    Err(KernelError::Abi(Errno::EOPNOTSUPP))
}

pub(super) fn set_client_cap<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSetClientCap>(user, arg)?;
    file.set_client_cap(request.capability, request.value)
        .map_err(kernel_error)?;
    Ok(0)
}

/// Kavrion extension: query a client capability (upstream has SET only).
pub(super) fn get_client_cap<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmSetClientCap>(user, arg)?;
    request.value = file
        .get_client_cap(request.capability)
        .map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub(super) fn set_client_name<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSetClientName>(user, arg)?;
    let len = usize::try_from(request.name_len).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    if len > DRM_CLIENT_NAME_MAX_LEN {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if len == 0 {
        file.set_client_name(&[]).map_err(kernel_error)?;
        return Ok(0);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| KernelError::NoMemory)?;
    bytes.resize(len, 0);
    user.copy_in(request.name, &mut bytes)
        .map_err(KernelError::Abi)?;
    file.set_client_name(&bytes).map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn gem_close<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmGemClose>(user, arg)?;
    file.gem_close(request.handle).map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn gem_flink<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmGemFlink>(user, arg)?;
    request.name = file.gem_flink(request.handle).map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub(super) fn gem_open<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmGemOpen>(user, arg)?;
    let (handle, size) = file.gem_open(request.name).map_err(kernel_error)?;
    request.handle = handle;
    request.size = size;
    write_arg(user, arg, request)
}

/// `PRIME_HANDLE_TO_FD`: export a GEM handle as a dma-buf descriptor.
pub(super) fn prime_handle_to_fd<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmPrimeHandle>(user, arg)?;
    if request.flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let cloexec = request.flags & DRM_CLOEXEC != 0;
    let object = file.export_dmabuf(request.handle).map_err(kernel_error)?;
    let fd = crate::fd::fd_dma_buf_install_active(object, cloexec)?;
    request.fd = i32::try_from(fd).map_err(|_| KernelError::Abi(Errno::EMFILE))?;
    write_arg(user, arg, request)
}

/// `PRIME_FD_TO_HANDLE`: import a dma-buf descriptor as a GEM handle.
pub(super) fn prime_fd_to_handle<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmPrimeHandle>(user, arg)?;
    if request.flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if request.fd < 0 {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    let fd = u64::try_from(request.fd).map_err(|_| KernelError::Abi(Errno::EBADF))?;
    let Some(object) = crate::fd::fd_dma_buf_get_active(fd)? else {
        return Err(KernelError::Abi(Errno::EINVAL));
    };
    let (handle, _size) = file.import_dmabuf(object.as_ref()).map_err(kernel_error)?;
    request.handle = handle;
    write_arg(user, arg, request)
}
