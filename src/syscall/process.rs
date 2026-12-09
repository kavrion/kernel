//! Process lifecycle and identity syscalls.

use kernel_abi::Errno;
use kernel_abi::structs::Rlimit;
use kernel_fs::path::MAX_PATH_LEN;

use super::decode_pid;
use super::fs::resolve_user_path;
use super::user::{read_user, user_cstr, user_slice_mut, user_string_array, write_user};
use super::{CLONE_THREAD, MAX_EXEC_ARGS};

/// Linux `RLIMIT_*` resource numbers (x86_64).
const RLIMIT_CPU: u64 = 0;
const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_DATA: u64 = 2;
pub(super) const RLIMIT_STACK: u64 = 3;
const RLIMIT_CORE: u64 = 4;
const RLIMIT_RSS: u64 = 5;
const RLIMIT_NPROC: u64 = 6;
pub(super) const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;
const RLIMIT_LOCKS: u64 = 10;
const RLIMIT_SIGPENDING: u64 = 11;
const RLIMIT_MSGQUEUE: u64 = 12;
const RLIMIT_NICE: u64 = 13;
const RLIMIT_RTPRIO: u64 = 14;
const RLIMIT_RTTIME: u64 = 15;

/// Linux `RLIM_INFINITY` (`unsigned long` all ones).
const RLIM_INFINITY: u64 = u64::MAX;
/// Stack limit advertised to userspace: 8 MiB.
const STACK_LIMIT: u64 = 8 * 1024 * 1024;
/// Descriptor limit advertised to userspace; matches the per-process table.
const NOFILE_LIMIT: u64 = 64;
/// Affinity mask reported by `sched_getaffinity`: one CPU, bit 0.
pub(super) const CPU_AFFINITY_MASK: u64 = 1;
/// Size of the affinity mask in bytes.
const CPU_AFFINITY_BYTES: usize = 8;

/// `fork`, `vfork` and the `clone` subset that behaves like a process fork.
pub(super) fn sys_fork() -> i64 {
    match crate::process::fork() {
        Ok(pid) => pid as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// True when `clone` flags describe a process, not a thread.
///
/// glibc's `fork` uses `clone(SIGCHLD, ...)` without `CLONE_VM`; vfork uses
/// `CLONE_VM|CLONE_VFORK`. Both are served by the regular fork in this kernel.
/// Threads (`CLONE_THREAD`) stay `ENOSYS` until real shared address spaces
/// exist.
pub(super) fn clone_is_fork(flags: u64) -> bool {
    flags & CLONE_THREAD == 0
}

/// `clone(flags, child_stack, ptid, ctid, tls)`: only the fork-like subset.
///
/// `child_stack`, `ptid`, `ctid` and `tls` are ignored. Anything that needs a
/// shared address space or a thread group returns `ENOSYS`.
pub(super) fn sys_clone(flags: u64) -> i64 {
    if !clone_is_fork(flags) {
        return Errno::ENOSYS.as_i64();
    }
    sys_fork()
}

/// `umask(mask)`: store the mask and return the previous one.
pub(super) fn sys_umask(mask: u64) -> i64 {
    match crate::process::set_current_umask(mask as u32) {
        Ok(previous) => previous as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `execve(path, argv, envp)`: replace the current image from the initramfs.
///
/// `path`, `argv` and `envp` are copied out of user memory first; a null
/// `argv`/`envp` becomes an empty vector. A relative path is resolved against
/// the cwd before `exec` strips the leading `/`.
pub(super) fn sys_execve(path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
    let path = match user_cstr(path_ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let argv = match user_string_array(argv_ptr, MAX_EXEC_ARGS) {
        Ok(argv) => argv,
        Err(errno) => return errno.as_i64(),
    };
    let envp = match user_string_array(envp_ptr, MAX_EXEC_ARGS) {
        Ok(envp) => envp,
        Err(errno) => return errno.as_i64(),
    };
    match crate::exec::execve(&absolute, &argv, &envp) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `wait4(pid, status, options, rusage)`: `rusage` is ignored.
///
/// `process::wait4` already returns the POSIX raw wait status: `(exit & 0xff)
/// << 8` for a normal exit or the signal number (plus `0x80` when it dumped
/// core), so it is copied verbatim into the four-byte user buffer. Without
/// `WNOHANG` and with live children the process blocks; the syscall returns 0
/// and the scheduler hook completes it later.
pub(super) fn sys_wait4(pid: u64, status_ptr: u64, options: u64) -> i64 {
    let Ok(options) = i32::try_from(options) else {
        return Errno::EINVAL.as_i64();
    };
    match crate::process::wait4(decode_pid(pid), status_ptr, options) {
        Ok(pid) => pid,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Default limit reported for a Linux resource number.
///
/// Limits are global in this phase: there is no per-process limit storage, so
/// the same table answers every process. `RLIMIT_STACK` and `RLIMIT_NOFILE`
/// match the address-space and descriptor-table sizes; address space, data and
/// process count are unlimited; core dumps are disabled. The remaining
/// resources, including file size, report zero. Unknown numbers are `EINVAL`.
pub(super) fn rlimit_for(resource: u64) -> Result<Rlimit, Errno> {
    let limit = match resource {
        RLIMIT_CPU | RLIMIT_FSIZE | RLIMIT_RSS | RLIMIT_MEMLOCK | RLIMIT_LOCKS
        | RLIMIT_SIGPENDING | RLIMIT_MSGQUEUE | RLIMIT_NICE | RLIMIT_RTPRIO | RLIMIT_RTTIME
        | RLIMIT_CORE => Rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        },
        RLIMIT_DATA | RLIMIT_AS | RLIMIT_NPROC => Rlimit {
            rlim_cur: RLIM_INFINITY,
            rlim_max: RLIM_INFINITY,
        },
        RLIMIT_STACK => Rlimit {
            rlim_cur: STACK_LIMIT,
            rlim_max: STACK_LIMIT,
        },
        RLIMIT_NOFILE => Rlimit {
            rlim_cur: NOFILE_LIMIT,
            rlim_max: NOFILE_LIMIT,
        },
        _ => return Err(Errno::EINVAL),
    };
    Ok(limit)
}

/// `getrlimit(resource, rlim)`: copy the default limit to userspace.
pub(super) fn sys_getrlimit(resource: u64, ptr: u64) -> i64 {
    let limit = match rlimit_for(resource) {
        Ok(limit) => limit,
        Err(errno) => return errno.as_i64(),
    };
    write_user(ptr, limit)
}

/// `prlimit64(pid, resource, new_limit, old_limit)`.
///
/// `pid` may be 0 or the current process; every other value is `ESRCH` because
/// threads and remote limit queries are out of scope. A non-null `new_limit`
/// is validated (`rlim_cur <= rlim_max`) and accepted as a successful no-op:
/// this phase has no per-process limit storage. The previous limit, which is
/// also the value that would be returned after an applied request, is copied
/// to a non-null `old_limit`. A null `new_limit` is a pure query.
pub(super) fn sys_prlimit64(pid: u64, resource: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let pid = decode_pid(pid);
    if pid != 0 {
        let current = match i64::try_from(crate::process::current_pid()) {
            Ok(current) => current,
            Err(_) => return Errno::ESRCH.as_i64(),
        };
        if pid != current {
            return Errno::ESRCH.as_i64();
        }
    }
    let old = match rlimit_for(resource) {
        Ok(limit) => limit,
        Err(errno) => return errno.as_i64(),
    };
    if new_ptr != 0 {
        let new = match read_user::<Rlimit>(new_ptr) {
            Ok(new) => new,
            Err(errno) => return errno.as_i64(),
        };
        if new.rlim_cur > new.rlim_max {
            return Errno::EINVAL.as_i64();
        }
    }
    if old_ptr != 0 {
        return write_user(old_ptr, old);
    }
    0
}

/// `sched_getaffinity(pid, len, mask)`: report a single-CPU affinity mask.
///
/// Only the calling process (pid 0 or its own pid) is supported; any other pid
/// is `ESRCH`. The mask is the little-endian 64-bit word with bit 0 set, so the
/// call always writes eight bytes and returns eight. A shorter buffer is
/// `EINVAL` and an invalid buffer is `EFAULT`.
pub(super) fn sys_sched_getaffinity(pid: u64, len: u64, ptr: u64) -> i64 {
    let pid = decode_pid(pid);
    if pid != 0 {
        let current = match i64::try_from(crate::process::current_pid()) {
            Ok(current) => current,
            Err(_) => return Errno::ESRCH.as_i64(),
        };
        if pid != current {
            return Errno::ESRCH.as_i64();
        }
    }
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len < CPU_AFFINITY_BYTES {
        return Errno::EINVAL.as_i64();
    }
    let Some(buffer) = user_slice_mut(ptr, CPU_AFFINITY_BYTES) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(&CPU_AFFINITY_MASK.to_le_bytes());
    CPU_AFFINITY_BYTES as i64
}
