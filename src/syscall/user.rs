//! User-memory validation and copy helpers.
//!
//! Every range is validated against the current process page tables through
//! [`kernel_core::user_space::validate_user_range`] before the kernel touches
//! it. This covers both the low window and the high region, rejects supervisor
//! holes, huge pages, overflow and cross-region ranges, and checks write
//! permissions for writable buffers.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT, UserAccess};

use super::MAX_EXEC_STRING;

/// Read a plain-old-data value from a validated user buffer.
pub(crate) fn read_user<T: Copy>(ptr: u64) -> Result<T, Errno> {
    validate(ptr, size_of::<T>(), UserAccess::Read)?;
    let Some(buffer) = user_slice_unchecked(ptr, size_of::<T>()) else {
        return Err(Errno::EFAULT);
    };
    // SAFETY: the range was validated against the page tables just above and
    // `T: Copy` is plain old data here (`Timespec`, `Termios`, `i32`), so every
    // bit pattern is valid. The read is unaligned because userspace only
    // guarantees byte alignment.
    Ok(unsafe { core::ptr::read_unaligned(buffer.as_ptr().cast::<T>()) })
}

/// Write a plain-old-data value into a validated user buffer.
pub(crate) fn write_user<T>(ptr: u64, value: T) -> i64 {
    if validate(ptr, size_of::<T>(), UserAccess::Write).is_err() {
        return Errno::EFAULT.as_i64();
    }
    let Some(buffer) = user_slice_mut_unchecked(ptr, size_of::<T>()) else {
        return Errno::EFAULT.as_i64();
    };
    // SAFETY: `buffer` is a writable user window of at least `size_of::<T>()`
    // bytes validated above. `write_unaligned` accepts any alignment and does
    // not read the destination; `value` is fully initialized.
    unsafe {
        buffer.as_mut_ptr().cast::<T>().write_unaligned(value);
    }
    0
}

pub(super) fn write_user_u64(ptr: u64, value: u64) -> i64 {
    if validate(ptr, 8, UserAccess::Write).is_err() {
        return Errno::EFAULT.as_i64();
    }
    let Some(buffer) = user_slice_mut_unchecked(ptr, 8) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(&value.to_le_bytes());
    0
}

/// Copy a NUL-terminated string from the user window.
///
/// `max` is the maximum accepted string length, excluding the NUL. Returns
/// `EFAULT` for a null or out-of-window pointer (or a missing NUL at the window
/// edge), `ENAMETOOLONG` when the NUL lies beyond `max`, and `EINVAL` for
/// non-UTF-8 data.
pub(super) fn user_cstr(ptr: u64, max: usize) -> Result<String, Errno> {
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let region_end = user_region_end(ptr).ok_or(Errno::EFAULT)?;
    let remaining = region_end - ptr;
    let limit = u64::try_from(max)
        .map_err(|_| Errno::ENAMETOOLONG)?
        .saturating_add(1);
    let scan_len = remaining.min(limit);

    let mut offset = 0u64;
    while offset < scan_len {
        let current = ptr.checked_add(offset).ok_or(Errno::EFAULT)?;
        let in_page = current & (PAGE_SIZE as u64 - 1);
        let chunk = (scan_len - offset).min(PAGE_SIZE as u64 - in_page);
        let chunk_len = usize::try_from(chunk).map_err(|_| Errno::EFAULT)?;
        validate(current, chunk_len, UserAccess::Read)?;
        // SAFETY: the chunk was validated against the page tables just above
        // and lies inside a single user page.
        let bytes = unsafe { core::slice::from_raw_parts(current as *const u8, chunk_len) };
        if let Some(nul) = bytes.iter().position(|byte| *byte == 0) {
            let length = usize::try_from(offset).map_err(|_| Errno::EFAULT)? + nul;
            if length > max {
                return Err(Errno::ENAMETOOLONG);
            }
            // The NUL may live in a later chunk than the start of the string.
            // Copy from the original pointer so page-crossing strings are not
            // truncated to the final chunk. Every page in the range was
            // validated by the loop above.
            let Some(all) = user_slice_unchecked(ptr, length) else {
                return Err(Errno::EFAULT);
            };
            let text = core::str::from_utf8(all).map_err(|_| Errno::EINVAL)?;
            let mut value = String::new();
            value
                .try_reserve_exact(text.len())
                .map_err(|_| Errno::ENOMEM)?;
            value.push_str(text);
            return Ok(value);
        }
        offset += chunk;
    }

    Err(if remaining < limit {
        Errno::EFAULT
    } else {
        Errno::ENAMETOOLONG
    })
}

/// Read a NULL-terminated `u64` pointer array from user memory.
///
/// A null `ptr` is an empty array. Every non-null entry must point inside a
/// user region; the referenced strings are copied with [`user_cstr`]. More
/// than `max` entries or a string longer than [`MAX_EXEC_STRING`] return
/// `E2BIG`; allocation failure returns `ENOMEM`. The entries live in a
/// heap-owned `Vec`, so the kernel stack only holds scalar loop state.
pub(super) fn user_string_array(ptr: u64, max: usize) -> Result<Vec<String>, Errno> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    if user_region_end(ptr).is_none() {
        return Err(Errno::EFAULT);
    }

    let mut cursor = ptr;
    read_string_array(
        max,
        || {
            let raw = read_user_u64(cursor)?;
            cursor = cursor.checked_add(8).ok_or(Errno::EFAULT)?;
            Ok((raw != 0).then_some(raw))
        },
        |raw| user_cstr(raw, MAX_EXEC_STRING).map_err(exec_string_error),
    )
}

/// Map a string-copy failure inside `execve` to the exec errno.
///
/// `execve(2)` reports an over-long argument or environment string as `E2BIG`,
/// not as `ENAMETOOLONG`; all other copy errors keep their original errno.
pub(super) fn exec_string_error(error: Errno) -> Errno {
    match error {
        Errno::ENAMETOOLONG => Errno::E2BIG,
        other => other,
    }
}

/// Collect up to `max` entries from a lazy string source.
///
/// The limit is checked before the next string is decoded or allocated, and
/// fallible reservation maps out-of-memory to `ENOMEM` instead of aborting the
/// kernel. Exposed to the syscall tests so host tests can exercise large
/// `argv`/`envp` counts without mapping user pages.
pub(super) fn read_string_array(
    max: usize,
    mut next: impl FnMut() -> Result<Option<u64>, Errno>,
    mut decode: impl FnMut(u64) -> Result<String, Errno>,
) -> Result<Vec<String>, Errno> {
    let mut values = Vec::new();
    while let Some(raw) = next()? {
        if values.len() >= max {
            return Err(Errno::E2BIG);
        }
        values.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        values.push(decode(raw)?);
    }
    Ok(values)
}

/// Read eight bytes from a validated user range as a little-endian `u64`.
pub(super) fn read_user_u64(ptr: u64) -> Result<u64, Errno> {
    validate(ptr, 8, UserAccess::Read)?;
    let bytes = user_slice_unchecked(ptr, 8).ok_or(Errno::EFAULT)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(raw))
}

/// Validate a user read-only buffer and turn it into a slice.
pub(crate) fn user_slice(ptr: u64, len: usize) -> Option<&'static [u8]> {
    if len == 0 {
        return None;
    }
    validate(ptr, len, UserAccess::Read).ok()?;
    user_slice_unchecked(ptr, len)
}

/// Validate a read-only user buffer against an explicit address-space root.
///
/// Completion paths run with `PROCESSES` held and therefore cannot resolve the
/// current root through [`crate::process::current_root`].
pub(crate) fn user_slice_for(root: Frame, ptr: u64, len: usize) -> Option<&'static [u8]> {
    if len == 0 {
        return None;
    }
    validate_for(root, ptr, len, UserAccess::Read).ok()?;
    user_slice_unchecked(ptr, len)
}

/// Validate a user writable buffer and turn it into a mutable slice.
pub(crate) fn user_slice_mut(ptr: u64, len: usize) -> Option<&'static mut [u8]> {
    if len == 0 {
        return None;
    }
    validate(ptr, len, UserAccess::Write).ok()?;
    user_slice_mut_unchecked(ptr, len)
}

/// Validate a writable user buffer against an explicit address-space root.
pub(crate) fn user_slice_mut_for(root: Frame, ptr: u64, len: usize) -> Option<&'static mut [u8]> {
    if len == 0 {
        return None;
    }
    validate_for(root, ptr, len, UserAccess::Write).ok()?;
    user_slice_mut_unchecked(ptr, len)
}

fn validate(ptr: u64, len: usize, access: UserAccess) -> Result<(), Errno> {
    #[cfg(test)]
    {
        let _ = access;
        let len = u64::try_from(len).map_err(|_| Errno::EFAULT)?;
        legacy_range(ptr, len).ok_or(Errno::EFAULT)
    }
    #[cfg(not(test))]
    {
        let root = crate::process::current_root().ok_or(Errno::EFAULT)?;
        let write = access == UserAccess::Write;
        if !crate::process::fault_in_user_range(root, ptr, len, write) {
            return Err(Errno::EFAULT);
        }
        validate_against(root, ptr, len, access)
    }
}

/// Validate a user range against an explicit address-space root.
///
/// Completion paths call this while holding `PROCESSES`, so the demand-paging
/// step only tries `MEM_LOCK` and never blocks; already-present ranges keep
/// working even while another thread mutates the address space.
fn validate_for(root: Frame, ptr: u64, len: usize, access: UserAccess) -> Result<(), Errno> {
    // Host unit tests have no real page tables; they still enforce the
    // canonical window and overflow rules.
    #[cfg(test)]
    {
        let _ = (root, access);
        let len = u64::try_from(len).map_err(|_| Errno::EFAULT)?;
        legacy_range(ptr, len).ok_or(Errno::EFAULT)
    }
    #[cfg(not(test))]
    {
        let write = access == UserAccess::Write;
        if !crate::process::fault_in_user_range_try(root, ptr, len, write) {
            return Err(Errno::EFAULT);
        }
        validate_against(root, ptr, len, access)
    }
}

#[cfg(not(test))]
fn validate_against(root: Frame, ptr: u64, len: usize, access: UserAccess) -> Result<(), Errno> {
    let len = u64::try_from(len).map_err(|_| Errno::EFAULT)?;
    kernel_core::user_space::validate_user_range(
        &kernel_core::paging::IdentityPageMemory,
        root,
        ptr,
        len,
        access,
    )
    .map_err(|_| Errno::EFAULT)
}

/// Range-only fallback used when no page tables are available (host tests).
#[cfg(test)]
fn legacy_range(ptr: u64, len: u64) -> Option<()> {
    if len == 0 {
        return Some(());
    }
    let end = ptr.checked_add(len)?;
    let low = ptr >= USER_BASE && end <= USER_LIMIT;
    let high = ptr >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    (low || high).then_some(())
}

fn user_region_end(ptr: u64) -> Option<u64> {
    if (USER_BASE..USER_LIMIT).contains(&ptr) {
        Some(USER_LIMIT)
    } else if (USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&ptr) {
        Some(USER_HIGH_LIMIT)
    } else {
        None
    }
}

fn user_slice_unchecked(ptr: u64, len: usize) -> Option<&'static [u8]> {
    let end = ptr.checked_add(u64::try_from(len).ok()?)?;
    if user_region_end(ptr)? < end {
        return None;
    }
    // SAFETY: the caller validated the range against the page tables; the
    // range stays inside one user region and the process owns it while running.
    Some(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) })
}

fn user_slice_mut_unchecked(ptr: u64, len: usize) -> Option<&'static mut [u8]> {
    let end = ptr.checked_add(u64::try_from(len).ok()?)?;
    if user_region_end(ptr)? < end {
        return None;
    }
    // SAFETY: the caller validated the range as writable user memory; the
    // range stays inside one user region and the process owns it while running.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, len) })
}
