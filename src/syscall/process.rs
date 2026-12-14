//! Process lifecycle and identity syscalls.

use kernel_abi::Errno;
use kernel_abi::structs::Rlimit;
use kernel_abi::syscall::waitid as waitid_abi;
use kernel_core::KernelError;
use kernel_fs::path::MAX_PATH_LEN;

use super::decode_pid;
use super::fs::resolve_user_path;
use super::user::{read_user, user_cstr, user_slice_mut, user_string_array, write_user};
use super::{CLONE_THREAD, CLONE_VM, MAX_EXEC_ARGS};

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
const NOFILE_LIMIT: u64 = crate::fd::FD_MAX as u64;
/// Affinity mask reported by `sched_getaffinity`: one CPU, bit 0.
pub(super) const CPU_AFFINITY_MASK: u64 = 1;
/// Size of the affinity mask in bytes.
const CPU_AFFINITY_BYTES: usize = 8;

/// `CLONE_VFORK`: suspend the parent until the child execs or exits.
const CLONE_VFORK: u64 = 0x0000_4000;
/// `CLONE_FS`: share cwd and umask (thread flag).
const CLONE_FS: u64 = 0x0000_0200;
/// `CLONE_FILES`: share the descriptor table (thread flag).
const CLONE_FILES: u64 = 0x0000_0400;
/// `CLONE_SIGHAND`: share signal actions (thread flag).
const CLONE_SIGHAND: u64 = 0x0000_0800;
/// `CLONE_SYSVSEM`: share SysV semaphore undo state (thread flag).
const CLONE_SYSVSEM: u64 = 0x0004_0000;
/// `CLONE_SETTLS`: install `tls` as the child FS base.
const CLONE_SETTLS: u64 = 0x0008_0000;
/// `CLONE_PARENT_SETTID`: store the child PID in `ptid`.
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
/// `CLONE_CHILD_CLEARTID`: clear and wake `ctid` when the child exits.
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
/// `CLONE_CHILD_SETTID`: store the child PID in `ctid`.
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
/// Flags that create a new kernel namespace; none are supported in F2.
const CLONE_NAMESPACE_FLAGS: u64 = 0x0000_0080
    | 0x0002_0000
    | 0x0200_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000;
/// Thread flags understood by this kernel. glibc's pthread_create uses this
/// set; anything else is rejected instead of silently ignored.
const CLONE_THREAD_SUPPORTED: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_SETTID
    | CLONE_CHILD_CLEARTID;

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
/// `CLONE_THREAD` is served by [`crate::process::clone_thread`].
pub(super) fn clone_is_fork(flags: u64) -> bool {
    flags & CLONE_THREAD == 0
}

/// `clone(flags, child_stack, ptid, ctid, tls)`.
///
/// `CLONE_THREAD` requires `CLONE_VM` and the flag set used by glibc; it
/// creates a sibling slot that shares the leader address space, descriptors,
/// VMAs, cwd, umask and signal actions. `CLONE_SETTLS` sets the child FS base,
/// `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` write the new PID to `ptid`/`ctid`
/// and `CLONE_CHILD_CLEARTID` remembers `ctid` for exit. Namespace flags are
/// `EINVAL`; the call without `CLONE_THREAD` keeps the fork-like behavior.
pub(super) fn sys_clone(flags: u64, child_stack: u64, ptid: u64, ctid: u64, tls: u64) -> i64 {
    if flags & CLONE_NAMESPACE_FLAGS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if clone_is_fork(flags) {
        let pid = if child_stack == 0 {
            sys_fork()
        } else {
            match crate::process::fork_with_stack(Some(child_stack)) {
                Ok(pid) => pid as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        };
        if pid > 0 && flags & CLONE_VFORK != 0 {
            if let Err(error) = crate::process::block_on_vfork(pid as u64) {
                return error.as_errno().as_i64();
            }
            return 0;
        }
        return pid;
    }
    if flags & CLONE_VM == 0 || flags & !CLONE_THREAD_SUPPORTED != 0 {
        return Errno::EINVAL.as_i64();
    }
    let parent_tid = (flags & CLONE_PARENT_SETTID != 0).then_some(ptid);
    let child_tid = (flags & CLONE_CHILD_SETTID != 0).then_some(ctid);
    let clear_child_tid = (flags & CLONE_CHILD_CLEARTID != 0).then_some(ctid);
    let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
    match crate::process::clone_thread(child_stack, tls, parent_tid, child_tid, clear_child_tid) {
        Ok(pid) => pid as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `set_tid_address(tidptr)`: remember the per-thread clear-on-exit word.
///
/// The syscall returns the calling thread's PID. Before the process table
/// exists the historical PID 1 answer is kept for early boot and host tests.
pub(super) fn sys_set_tid_address(address: u64) -> i64 {
    match crate::process::set_current_clear_child_tid(address) {
        Ok(tid) => tid as i64,
        Err(KernelError::WouldBlock) => crate::process::current_pid() as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `umask(mask)`: store the mask and return the previous one.
pub(super) fn sys_umask(mask: u64) -> i64 {
    match crate::process::set_current_umask(mask as u32) {
        Ok(previous) => previous as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Recompute capabilities after a successful `execve`.
///
/// The image is already committed when this runs, so a missing process table
/// (impossible on the live path, which needs `current_root`) cannot be turned
/// into an `execve` failure; the refresh is best-effort and the syscall still
/// reports success.
fn after_exec_credentials() {
    let Ok(mut creds) = crate::process::current_credentials() else {
        return;
    };
    creds.after_exec();
    // The store can only fail with `EAGAIN`/`EINVAL`; the process table is
    // already live and `after_exec` keeps `ngroups` valid.
    let _ = crate::process::set_current_credentials(creds);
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
        Ok(()) => {
            crate::process::wake_vfork_waiters(crate::process::current_pid());
            after_exec_credentials();
            0
        }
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

/// `waitid(idtype, id, infop, options, rusage)`: `rusage` is ignored.
///
/// At least one of `WEXITED`, `WSTOPPED` and `WCONTINUED` must be selected.
/// `P_ALL`, `P_PID`, `P_PGID` and `P_PIDFD` are supported; a pidfd selector is
/// resolved to its target PID inside `process::waitid` and then reuses the
/// `P_PID` scan. An invalid pidfd descriptor returns `EBADF` and an unknown
/// `idtype` is `EINVAL`. A match writes the 128-byte `siginfo_t` and returns 0;
/// `WNOHANG` without an event writes an empty record with `si_pid = 0`.
/// `WNOWAIT` reports without reaping.
pub(super) fn sys_waitid(idtype: u64, id: u64, infop: u64, options: u64, _rusage: u64) -> i64 {
    let Ok(idtype) = i32::try_from(idtype) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(options) = i32::try_from(options) else {
        return Errno::EINVAL.as_i64();
    };
    let known = waitid_abi::WNOHANG
        | waitid_abi::WSTOPPED
        | waitid_abi::WEXITED
        | waitid_abi::WCONTINUED
        | waitid_abi::WNOWAIT;
    if options & !known != 0
        || options & (waitid_abi::WEXITED | waitid_abi::WSTOPPED | waitid_abi::WCONTINUED) == 0
    {
        return Errno::EINVAL.as_i64();
    }
    if !matches!(
        idtype,
        waitid_abi::P_ALL | waitid_abi::P_PID | waitid_abi::P_PGID | waitid_abi::P_PIDFD
    ) {
        return Errno::EINVAL.as_i64();
    }
    let id = decode_pid(id);
    if (idtype == waitid_abi::P_PID && id <= 0) || (idtype == waitid_abi::P_PGID && id < 0) {
        return Errno::EINVAL.as_i64();
    }
    if infop == 0 {
        return Errno::EFAULT.as_i64();
    }
    match crate::process::waitid(idtype, id, infop, options) {
        Ok(result) => result,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pidfd_open(pid, flags)`: create a handle for an existing process.
///
/// `O_CLOEXEC` is the only accepted flag; any other bit and a non-positive PID
/// are `EINVAL`, while a PID with no process (zombies included) is `ESRCH`.
/// The descriptor supports `dup`, `close`, `F_GETFD` and `poll`.
pub(super) fn sys_pidfd_open(pid: u64, flags: u64) -> i64 {
    match crate::fd::fd_pidfd_open(decode_pid(pid), flags) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pidfd_send_signal(pidfd, sig, info, flags)`: signal the pidfd target.
///
/// `flags` and `info` must be zero (`EINVAL`). A closed descriptor or one that
/// is not a pidfd is `EBADF`. Delivery is delegated to the regular `kill`
/// path, so an invalid signal is `EINVAL` and a target that has already been
/// reaped is `ESRCH`.
pub(super) fn sys_pidfd_send_signal(pidfd: u64, signal: u64, info: u64, flags: u64) -> i64 {
    if flags != 0 || info != 0 {
        return Errno::EINVAL.as_i64();
    }
    let pid = match crate::fd::fd_pidfd_pid(pidfd) {
        Ok(pid) => pid,
        Err(error) => return error.as_errno().as_i64(),
    };
    let Ok(pid) = i64::try_from(pid) else {
        return Errno::ESRCH.as_i64();
    };
    match crate::process::send_signal(pid, signal) {
        Ok(()) => 0,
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
