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

/// Known `MADV_*` advice values (Linux x86_64).
const MADV_NORMAL: u64 = 0;
const MADV_RANDOM: u64 = 1;
const MADV_SEQUENTIAL: u64 = 2;
const MADV_WILLNEED: u64 = 3;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_REMOVE: u64 = 9;
const MADV_DONTFORK: u64 = 10;
const MADV_DOFORK: u64 = 11;
const MADV_MERGEABLE: u64 = 12;
const MADV_UNMERGEABLE: u64 = 13;
const MADV_HUGEPAGE: u64 = 14;
const MADV_NOHUGEPAGE: u64 = 15;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MADV_WIPEONFORK: u64 = 18;
const MADV_KEEPONFORK: u64 = 19;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const MADV_HWPOISON: u64 = 100;
const MADV_SOFT_OFFLINE: u64 = 101;
const MADV_GUARD_INSTALL: u64 = 102;
const MADV_GUARD_REMOVE: u64 = 103;

/// `madvise(addr, length, advice)`: success no-op for every known advice.
///
/// The kernel does not implement VMA advice yet, so the call validates the
/// advice value and returns 0 without reading or changing the range. Linux
/// also accepts `length == 0`; the address and length are deliberately not
/// inspected in this phase, and unknown advice is `EINVAL`.
pub(super) fn sys_madvise(_address: u64, _length: u64, advice: u64) -> i64 {
    match advice {
        MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_DONTNEED | MADV_FREE
        | MADV_REMOVE | MADV_DONTFORK | MADV_DOFORK | MADV_MERGEABLE | MADV_UNMERGEABLE
        | MADV_HUGEPAGE | MADV_NOHUGEPAGE | MADV_DONTDUMP | MADV_DODUMP | MADV_WIPEONFORK
        | MADV_KEEPONFORK | MADV_COLD | MADV_PAGEOUT | MADV_POPULATE_READ | MADV_POPULATE_WRITE
        | MADV_HWPOISON | MADV_SOFT_OFFLINE | MADV_GUARD_INSTALL | MADV_GUARD_REMOVE => 0,
        _ => Errno::EINVAL.as_i64(),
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
