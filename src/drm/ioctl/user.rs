//! Byte-oriented user copy abstraction for DRM ioctl handlers.
//!
//! Production builds copy through `kernel::syscall::user` validators; host
//! tests substitute an in-memory fake window so every ioctl can be exercised
//! on both success and fault paths without touching real user pages.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

pub(crate) use super::wire::Wire;

use kernel_gfx::drm::DrmModeModeInfo;

use crate::syscall::user::{user_slice, user_slice_mut};

/// Byte-oriented user copy operations used by every DRM ioctl handler.
pub(crate) trait UserCopy {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno>;
    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno>;

    fn read<T: Wire>(&mut self, ptr: u64) -> Result<T, Errno> {
        let mut buffer = [0u8; 128];
        if T::SIZE > buffer.len() {
            return Err(Errno::EINVAL);
        }
        self.copy_in(ptr, &mut buffer[..T::SIZE])?;
        Ok(T::decode(&buffer[..T::SIZE]))
    }

    fn write<T: Wire>(&mut self, ptr: u64, value: T) -> Result<(), Errno> {
        let mut buffer = [0u8; 128];
        if T::SIZE > buffer.len() {
            return Err(Errno::EINVAL);
        }
        value.encode(&mut buffer[..T::SIZE]);
        self.copy_out(ptr, &buffer[..T::SIZE])
    }
}

/// Production user-copy backend backed by the syscall validators.
pub(super) struct KernelUser;

impl UserCopy for KernelUser {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        let source = user_slice(ptr, out.len()).ok_or(Errno::EFAULT)?;
        out.copy_from_slice(source);
        Ok(())
    }

    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let target = user_slice_mut(ptr, data.len()).ok_or(Errno::EFAULT)?;
        target.copy_from_slice(data);
        Ok(())
    }
}

pub(super) fn read_arg<U: UserCopy, T: Wire>(user: &mut U, ptr: u64) -> KernelResult<T> {
    user.read::<T>(ptr).map_err(KernelError::Abi)
}

pub(super) fn write_arg<U: UserCopy, T: Wire>(
    user: &mut U,
    ptr: u64,
    value: T,
) -> KernelResult<i64> {
    user.write(ptr, value).map_err(KernelError::Abi)?;
    Ok(0)
}

pub(super) fn copy_out<U: UserCopy>(user: &mut U, ptr: u64, data: &[u8]) -> KernelResult<()> {
    user.copy_out(ptr, data).map_err(KernelError::Abi)
}

pub(super) fn read_bytes<U: UserCopy>(user: &mut U, ptr: u64, len: usize) -> KernelResult<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| KernelError::NoMemory)?;
    bytes.resize(len, 0);
    user.copy_in(ptr, &mut bytes).map_err(KernelError::Abi)?;
    Ok(bytes)
}

pub(super) fn read_u32_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u32>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > max {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let bytes = count
        .checked_mul(4)
        .ok_or(KernelError::Abi(Errno::EINVAL))?;
    let raw = read_bytes(user, ptr, bytes)?;
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * 4;
        values.push(u32::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]));
    }
    Ok(values)
}

pub(super) fn read_u64_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u64>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > max {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let bytes = count
        .checked_mul(8)
        .ok_or(KernelError::Abi(Errno::EINVAL))?;
    let raw = read_bytes(user, ptr, bytes)?;
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * 8;
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&raw[offset..offset + 8]);
        values.push(u64::from_le_bytes(chunk));
    }
    Ok(values)
}

pub(super) fn copy_out_u32_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    capacity: usize,
    values: &[u32],
) -> KernelResult<()> {
    let count = capacity.min(values.len());
    if count == 0 {
        return Ok(());
    }
    let mut bytes = Vec::with_capacity(count * 4);
    for value in &values[..count] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    copy_out(user, ptr, &bytes)
}

pub(super) fn copy_out_u64_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    capacity: usize,
    values: &[u64],
) -> KernelResult<()> {
    let count = capacity.min(values.len());
    if count == 0 {
        return Ok(());
    }
    let mut bytes = Vec::with_capacity(count * 8);
    for value in &values[..count] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    copy_out(user, ptr, &bytes)
}

pub(super) fn copy_out_modes<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    capacity: usize,
    modes: &[DrmModeModeInfo],
) -> KernelResult<()> {
    let count = capacity.min(modes.len());
    let stride = u64::try_from(<DrmModeModeInfo as Wire>::SIZE)
        .map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    for (index, mode) in modes.iter().take(count).enumerate() {
        let offset = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(stride))
            .and_then(|offset| ptr.checked_add(offset))
            .ok_or(KernelError::Abi(Errno::EFAULT))?;
        user.write(offset, *mode).map_err(KernelError::Abi)?;
    }
    Ok(())
}

/// Copy a driver string with the classic `drm_version` length semantics.
pub(super) fn copy_out_string<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    capacity: u64,
    text: &[u8],
    out_len: &mut u64,
) -> KernelResult<()> {
    *out_len = text.len() as u64;
    if capacity == 0 {
        return Ok(());
    }
    let count = usize::try_from(capacity.min(text.len() as u64)).unwrap_or(0);
    if count == 0 {
        return Ok(());
    }
    copy_out(user, ptr, &text[..count])
}
