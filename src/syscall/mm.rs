//! Memory-management syscalls.

use kernel_abi::Errno;
use kernel_core::KernelError;

/// `brk(addr)`: report or move the current program break.
///
/// A failed growth returns the previous break instead of an error, matching
/// the Linux contract. `0` reports the current break.
pub(super) fn sys_brk(address: u64) -> i64 {
    match crate::process::brk(address) {
        Ok(brk) => brk as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mmap(addr, length, prot, flags, fd, offset)`: private anonymous only.
///
/// Anonymous mappings are placed in the high user region. `addr` is a hint
/// unless `MAP_FIXED` is present. Zero length, unknown protection bits,
/// writable plus executable, `MAP_SHARED`, a non-anonymous mapping or a
/// non-zero file offset return `EINVAL`; exhausted memory returns `ENOMEM`.
pub(super) fn sys_mmap(
    address: u64,
    length: u64,
    protection: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> i64 {
    match crate::process::mmap(address, length, protection, flags, fd as i64, offset) {
        Ok(address) => address as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `munmap(addr, length)`: release high mappings and their frames.
pub(super) fn sys_munmap(address: u64, length: u64) -> i64 {
    match crate::process::munmap(address, length) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `mprotect(addr, length, prot)`: update high mapping permissions.
///
/// An uncovered range is reported as `ENOMEM`, matching Linux.
pub(super) fn sys_mprotect(address: u64, length: u64, protection: u64) -> i64 {
    match crate::process::mprotect(address, length, protection) {
        Ok(()) => 0,
        Err(KernelError::NotFound) => Errno::ENOMEM.as_i64(),
        Err(error) => error.as_errno().as_i64(),
    }
}
