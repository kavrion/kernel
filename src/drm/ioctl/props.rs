//! KMS property, property-blob and legacy property-set ioctl handlers.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use crate::drm::props::{copy_enum_blob, property};

use super::super::file::DrmFile;
use super::super::kernel_error;
use super::user::{
    UserCopy, copy_out_u32_array, copy_out_u64_array, read_arg, read_bytes, read_u32_array,
    read_u64_array, write_arg,
};

/// Maximum property blob size accepted from userland (64 KiB).
const MAX_BLOB_BYTES: usize = 64 * 1024;

pub(super) fn get_property<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetProperty>(user, arg)?;
    let def = property(request.prop_id).ok_or(KernelError::Abi(Errno::ENOENT))?;
    request.flags = def.flags;
    request.name = def.name_field();
    let values_capacity = usize::try_from(request.count_values)
        .unwrap_or(def.values.len())
        .min(def.values.len());
    let enums_capacity = usize::try_from(request.count_enum_blobs)
        .unwrap_or(def.enums.len())
        .min(def.enums.len());
    if request.values_ptr != 0 && values_capacity > 0 {
        copy_out_u64_array(
            user,
            request.values_ptr,
            values_capacity,
            &def.values[..values_capacity],
        )?;
    }
    if request.enum_blob_ptr != 0 && enums_capacity > 0 {
        let stride = core::mem::size_of::<DrmModePropertyEnum>();
        let mut bytes = vec![0u8; enums_capacity * stride];
        let count = copy_enum_blob(def, enums_capacity, &mut bytes);
        if count > 0 {
            user.copy_out(request.enum_blob_ptr, &bytes[..count * stride])
                .map_err(KernelError::Abi)?;
        }
    }
    request.count_values = def.values.len() as u32;
    request.count_enum_blobs = def.enums.len() as u32;
    write_arg(user, arg, request)
}

pub(super) fn get_property_blob<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetBlob>(user, arg)?;
    let data = file.get_blob(request.blob_id).map_err(kernel_error)?;
    let len = data.len();
    let capacity = usize::try_from(request.length).unwrap_or(0);
    request.length = len as u32;
    if len > u32::MAX as usize {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if request.data != 0 && capacity > 0 {
        if capacity < len {
            let _ = write_arg(user, arg, request);
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        user.copy_out(request.data, &data)
            .map_err(KernelError::Abi)?;
    }
    write_arg(user, arg, request)
}

pub(super) fn create_property_blob<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeCreateBlob>(user, arg)?;
    let length = usize::try_from(request.length).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    if length > MAX_BLOB_BYTES {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if length > 0 && request.data == 0 {
        return Err(KernelError::Abi(Errno::EFAULT));
    }
    let data = read_bytes(user, request.data, length)?;
    request.blob_id = file.create_blob(data).map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub(super) fn destroy_property_blob<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeDestroyBlob>(user, arg)?;
    file.destroy_blob(request.blob_id).map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn object_get_properties<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeObjGetProperties>(user, arg)?;
    let props = file
        .object_properties(request.obj_id, request.obj_type)
        .map_err(kernel_error)?;
    let capacity = request.count_props as usize;
    let prop_ids: Vec<u32> = props.iter().map(|(id, _)| *id).collect();
    let prop_values: Vec<u64> = props.iter().map(|(_, value)| *value).collect();
    copy_out_u32_array(user, request.props_ptr, capacity, &prop_ids)?;
    copy_out_u64_array(user, request.prop_values_ptr, capacity, &prop_values)?;
    request.count_props = props.len() as u32;
    write_arg(user, arg, request)
}

pub(super) fn object_set_property<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeObjSetProperty>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    file.set_object_property(
        request.obj_id,
        request.obj_type,
        request.prop_id,
        request.value,
    )
    .map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn set_property<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeConnectorSetProperty>(user, arg)?;
    file.set_object_property(
        request.connector_id,
        DRM_MODE_OBJECT_CONNECTOR,
        request.prop_id,
        request.value,
    )
    .map_err(kernel_error)?;
    Ok(0)
}

/// Read a u64 array with a bounded count (used by atomic parsing module).
pub(super) fn read_value_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u64>> {
    read_u64_array(user, ptr, count, max)
}

/// Read a u32 array with a bounded count.
pub(super) fn read_id_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u32>> {
    read_u32_array(user, ptr, count, max)
}
