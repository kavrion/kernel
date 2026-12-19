//! DRM syncobj ioctl handlers (`SYNCOBJ_*`).
//!
//! Binary and timeline point operations are backed by the device syncobj map.
//! The software backends complete flips synchronously and have no GPU fences,
//! so wait requests observe the current points and return `ETIMEDOUT` when a
//! requested point has not been signaled yet. Syncobj descriptor export/import
//! (`HANDLE_TO_FD`/`FD_TO_HANDLE`) and eventfd registration need a sync_file
//! object in the descriptor table and return `EOPNOTSUPP` cleanly.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::*;

use super::super::file::DrmFile;
use super::super::kernel_error;
use super::user::{UserCopy, copy_out_u64_array, read_arg, read_u64_array, write_arg};

/// Maximum syncobj handles in one request.
const MAX_SYNCOBJ_HANDLES: usize = 64;

pub(super) fn create<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmSyncobjCreate>(user, arg)?;
    if request.flags & !DRM_SYNCOBJ_CREATE_SIGNALED != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    request.handle = file
        .syncobj_create(request.flags & DRM_SYNCOBJ_CREATE_SIGNALED != 0)
        .map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub(super) fn destroy<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjDestroy>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    file.syncobj_destroy(request.handle).map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn handle_to_fd<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjHandle>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let allowed =
        DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE | DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE;
    if request.flags & !allowed != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let _ = file.syncobj_point(request.handle).map_err(kernel_error)?;
    Err(KernelError::Abi(Errno::EOPNOTSUPP))
}

pub(super) fn fd_to_handle<U: UserCopy>(
    _file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjHandle>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let allowed =
        DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE | DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE;
    if request.flags & !allowed != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if request.fd < 0 {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    Err(KernelError::Abi(Errno::EOPNOTSUPP))
}

fn read_handles<U: UserCopy>(user: &mut U, ptr: u64, count: u32) -> KernelResult<Vec<u32>> {
    let count_usize = usize::try_from(count).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    if count_usize == 0 || count_usize > MAX_SYNCOBJ_HANDLES {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let raw = read_u64_array(user, ptr, count_usize, MAX_SYNCOBJ_HANDLES)?;
    let mut handles = Vec::with_capacity(count_usize);
    for value in raw {
        let handle = u32::try_from(value).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
        handles.push(handle);
    }
    Ok(handles)
}

pub(super) fn wait<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmSyncobjWait>(user, arg)?;
    let allowed = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
    if request.flags & !allowed != 0 || request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    let mut satisfied = Vec::with_capacity(handles.len());
    for handle in &handles {
        let point = file.syncobj_point(*handle).map_err(kernel_error)?;
        satisfied.push(point >= 1);
    }
    let wait_all = request.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;
    let ready = if wait_all {
        satisfied.iter().all(|ready| *ready)
    } else {
        satisfied.iter().any(|ready| *ready)
    };
    if !ready {
        return Err(KernelError::Abi(Errno::ETIMEDOUT));
    }
    request.first_signaled = satisfied.iter().position(|ready| *ready).unwrap_or(0) as u32;
    write_arg(user, arg, request)
}

pub(super) fn timeline_wait<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmSyncobjTimelineWait>(user, arg)?;
    let allowed = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE
        | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
    if request.flags & !allowed != 0 || request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    let points = read_u64_array(user, request.points, handles.len(), MAX_SYNCOBJ_HANDLES)?;
    let mut satisfied = Vec::with_capacity(handles.len());
    for (handle, requested) in handles.iter().zip(points.iter()) {
        let current = file.syncobj_point(*handle).map_err(kernel_error)?;
        let target = if *requested == 0 { 1 } else { *requested };
        satisfied.push(current >= target);
    }
    let wait_all = request.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;
    let ready = if wait_all {
        satisfied.iter().all(|ready| *ready)
    } else {
        satisfied.iter().any(|ready| *ready)
    };
    if !ready {
        return Err(KernelError::Abi(Errno::ETIMEDOUT));
    }
    request.first_signaled = satisfied.iter().position(|ready| *ready).unwrap_or(0) as u32;
    write_arg(user, arg, request)
}

pub(super) fn reset<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjArray>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    for handle in handles {
        file.syncobj_reset(handle).map_err(kernel_error)?;
    }
    Ok(0)
}

pub(super) fn signal<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjArray>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    for handle in handles {
        file.syncobj_signal(handle, None).map_err(kernel_error)?;
    }
    Ok(0)
}

pub(super) fn query<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjTimelineArray>(user, arg)?;
    if request.flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    let mut points = Vec::with_capacity(handles.len());
    for handle in &handles {
        points.push(file.syncobj_point(*handle).map_err(kernel_error)?);
    }
    copy_out_u64_array(user, request.points, handles.len(), &points)?;
    Ok(0)
}

pub(super) fn timeline_signal<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjTimelineArray>(user, arg)?;
    if request.flags != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let handles = read_handles(user, request.handles, request.count_handles)?;
    let points = read_u64_array(user, request.points, handles.len(), MAX_SYNCOBJ_HANDLES)?;
    for (handle, point) in handles.iter().zip(points.iter()) {
        file.syncobj_signal(*handle, Some(*point))
            .map_err(kernel_error)?;
    }
    Ok(0)
}

pub(super) fn transfer<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjTransfer>(user, arg)?;
    if request.flags != 0 || request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    file.syncobj_transfer(
        request.src_handle,
        request.src_point,
        request.dst_handle,
        request.dst_point,
    )
    .map_err(kernel_error)?;
    Ok(0)
}

pub(super) fn eventfd<U: UserCopy>(_file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmSyncobjEventfd>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if request.fd < 0 {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    Err(KernelError::Abi(Errno::EOPNOTSUPP))
}
