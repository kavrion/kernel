//! Validated minimal handlers for benign syscalls without a full subsystem:
//! `add_key`, `name_to_handle_at`, `bpf` and `rseq`.
//!
//! Each call validates its user arguments, size limits and command/flags
//! before returning an honest non-`ENOSYS` error for functionality that is
//! not implemented yet. This keeps systemd and glibc probes out of the generic
//! `ENOSYS` logger while preserving correct errno semantics.

use kernel_abi::Errno;
use kernel_fs::path::MAX_PATH_LEN;

use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow};
use super::user::{read_user, user_cstr, user_slice, user_slice_mut, write_user};

/// Maximum key type/description length accepted by `add_key` validation.
const MAX_KEY_TYPE_LEN: usize = 64;
const MAX_KEY_DESCRIPTION_LEN: usize = 4096;
/// Linux key payload upper bound for a single key (32 KiB).
const MAX_KEY_PAYLOAD: usize = 32 * 1024;
/// `struct file_handle` header length (`handle_bytes` + `handle_type`).
const FILE_HANDLE_HEADER: usize = 8;
/// Linux `MAX_HANDLE_SZ` from `exportfs.h`.
const MAX_HANDLE_SZ: u32 = 128;
const AT_SYMLINK_FOLLOW: u32 = 0x400;
const AT_NO_AUTOMOUNT: u32 = 0x800;
const AT_EMPTY_PATH: u32 = 0x1000;
/// Upper bound accepted for the extensible `bpf_attr` size.
const MAX_BPF_ATTR_SIZE: usize = 4096;
/// Highest known `enum bpf_cmd` value plus one.
const BPF_CMD_MAX: i32 = 40;
/// Standard `struct rseq` v1 size (32 bytes).
const RSEQ_SIZE: usize = 32;
const RSEQ_FLAG_UNREGISTER: u64 = 1;

fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// `add_key(type, description, payload, plen, keyring)`: validate the request
/// and report `EOPNOTSUPP` because there is no keyring subsystem yet.
pub(super) fn sys_add_key(
    type_ptr: u64,
    description_ptr: u64,
    payload_ptr: u64,
    plen: u64,
    _keyring: u64,
) -> i64 {
    let key_type = match user_cstr(type_ptr, MAX_KEY_TYPE_LEN) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    if key_type.is_empty() {
        return Errno::EINVAL.as_i64();
    }
    let description = match user_cstr(description_ptr, MAX_KEY_DESCRIPTION_LEN) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    if description.is_empty() {
        return Errno::EINVAL.as_i64();
    }
    let Ok(plen) = usize::try_from(plen) else {
        return Errno::E2BIG.as_i64();
    };
    if plen > MAX_KEY_PAYLOAD {
        return Errno::E2BIG.as_i64();
    }
    if plen != 0 && user_slice(payload_ptr, plen).is_none() {
        return Errno::EFAULT.as_i64();
    }
    Errno::EOPNOTSUPP.as_i64()
}

/// `name_to_handle_at(dfd, name, handle, mount_id, flags)`: validate the
/// request and, since no export-ops filesystem exists, return `EOPNOTSUPP`.
pub(super) fn sys_name_to_handle_at(
    dfd: u64,
    name_ptr: u64,
    handle_ptr: u64,
    mount_id_ptr: u64,
    flags: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !(AT_SYMLINK_FOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    if handle_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    if user_slice_mut(handle_ptr, FILE_HANDLE_HEADER).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let handle_bytes = match read_user::<u32>(handle_ptr) {
        Ok(bytes) => bytes,
        Err(errno) => return errno.as_i64(),
    };
    if handle_bytes > MAX_HANDLE_SZ {
        return Errno::EINVAL.as_i64();
    }
    if mount_id_ptr != 0 && user_slice_mut(mount_id_ptr, size_of::<i32>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let name = match user_cstr(name_ptr, MAX_PATH_LEN) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let dirfd = decode_dirfd(dfd);
    if name.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        if crate::fd::fd_recorded_path(active_slot(), fd).is_err() {
            return Errno::EBADF.as_i64();
        }
        return Errno::EOPNOTSUPP.as_i64();
    }
    let path = if flags & AT_SYMLINK_FOLLOW != 0 {
        resolve_dirfd(dirfd, &name)
    } else {
        resolve_dirfd_nofollow(dirfd, &name)
    };
    let path = match path {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let exists = if flags & AT_SYMLINK_FOLLOW != 0 {
        crate::vfs::stat_path(&path)
    } else {
        crate::vfs::lstat_path(&path)
    };
    match exists {
        Ok(_) => Errno::EOPNOTSUPP.as_i64(),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `bpf(cmd, attr, size)`: validate command, size and attribute buffer and
/// return `EOPNOTSUPP` because eBPF is not implemented.
pub(super) fn sys_bpf(cmd: u64, attr_ptr: u64, size: u64) -> i64 {
    let cmd = cmd as u32 as i32;
    if !(0..BPF_CMD_MAX).contains(&cmd) {
        return Errno::EINVAL.as_i64();
    }
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if size == 0 || size > MAX_BPF_ATTR_SIZE || attr_ptr == 0 {
        return Errno::EINVAL.as_i64();
    }
    if user_slice(attr_ptr, size).is_none() {
        return Errno::EFAULT.as_i64();
    }
    Errno::EOPNOTSUPP.as_i64()
}

/// `rseq(rseq, len, flags, sig)`: validate register/unregister arguments.
///
/// Registration would require per-thread restartable-sequence state, which the
/// scheduler does not implement, so a valid register request returns
/// `EOPNOTSUPP`; the valid unregister form is an idempotent success.
pub(super) fn sys_rseq(ptr: u64, len: u64, flags: u64, _sig: u64) -> i64 {
    if flags & !RSEQ_FLAG_UNREGISTER != 0 {
        return Errno::EINVAL.as_i64();
    }
    if flags & RSEQ_FLAG_UNREGISTER != 0 {
        if len != 0 {
            return Errno::EINVAL.as_i64();
        }
        if ptr != 0 && user_slice_mut(ptr, RSEQ_SIZE).is_none() {
            return Errno::EFAULT.as_i64();
        }
        return 0;
    }
    if len != RSEQ_SIZE as u64 {
        return Errno::EINVAL.as_i64();
    }
    if ptr == 0 || user_slice_mut(ptr, RSEQ_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    Errno::EOPNOTSUPP.as_i64()
}

/// `ioperm(from, num, turn_on)`: x86 I/O permission bitmap is not modelled.
///
/// Validate the port range first (Linux rejects an overflowing or out-of-range
/// request with `EINVAL`) and then report `EPERM`: without `CAP_SYS_RAWIO`
/// Linux reports the same errno, and this kernel keeps the call honestly
/// refused even for privileged callers because no TSS I/O bitmap exists.
pub(super) fn sys_ioperm(from: u64, num: u64, _turn_on: u64) -> i64 {
    const IO_BITMAP_BITS: u64 = 65_536;
    let Some(end) = from.checked_add(num) else {
        return Errno::EINVAL.as_i64();
    };
    if end <= from || end > IO_BITMAP_BITS {
        return Errno::EINVAL.as_i64();
    }
    Errno::EPERM.as_i64()
}

/// Linux NUMA policy constants used by `get_mempolicy`.
const MPOL_DEFAULT: i32 = 0;
const MPOL_F_NODE: u32 = 1;
const MPOL_F_ADDR: u32 = 2;
const MPOL_F_MEMS_ALLOWED: u32 = 4;
/// Largest nodemask accepted by this stub (Linux `MAX_NUMNODES` is 1024).
const MAX_NODEMASK_BITS: u64 = 1024;

/// `get_mempolicy(mode, nodemask, maxnode, addr, flags)`.
///
/// The kernel exposes a single memory node with the default policy. Mode and
/// nodemask reflect that single-node view: `mode` is `MPOL_DEFAULT`, the
/// default-policy nodemask is empty, and `MPOL_F_MEMS_ALLOWED` sets node 0.
/// Bad flags, oversize masks and invalid user pointers return the Linux errno.
pub(super) fn sys_get_mempolicy(
    mode_ptr: u64,
    nodemask_ptr: u64,
    maxnode: u64,
    _addr: u64,
    flags: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let known = MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED;
    if flags & !known != 0 {
        return Errno::EINVAL.as_i64();
    }
    if maxnode > MAX_NODEMASK_BITS {
        return Errno::EINVAL.as_i64();
    }
    if mode_ptr != 0 && write_user(mode_ptr, MPOL_DEFAULT) != 0 {
        return Errno::EFAULT.as_i64();
    }
    if nodemask_ptr != 0 && maxnode != 0 {
        let bytes = usize::try_from(maxnode.div_ceil(8)).unwrap_or(usize::MAX);
        let Some(mask) = user_slice_mut(nodemask_ptr, bytes) else {
            return Errno::EFAULT.as_i64();
        };
        mask.fill(0);
        if flags & MPOL_F_MEMS_ALLOWED != 0 {
            mask[0] = 1;
        }
    }
    0
}

#[cfg(test)]
mod tests;
