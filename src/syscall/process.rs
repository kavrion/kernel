//! Process lifecycle and identity syscalls.

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_SYS_NICE, CAP_SYS_RESOURCE};
use kernel_abi::structs::Rlimit;
use kernel_abi::syscall::waitid as waitid_abi;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;
use kernel_fs::path::MAX_PATH_LEN;

use crate::process::Credentials;

use super::decode_pid;
use super::fs::resolve_user_path;
use super::user::{read_user, user_cstr, user_slice_mut, user_string_array, write_user};
use super::{CLONE_THREAD, CLONE_VM, MAX_EXEC_ARGS, MAX_EXEC_ENVP};

#[cfg(test)]
pub(super) const RLIMIT_STACK: u64 = 3;
#[cfg(test)]
pub(super) const RLIMIT_NOFILE: u64 = 7;
/// File descriptor soft/hard limit matching the descriptor table size.
#[cfg(test)]
const NOFILE_LIMIT: u64 = crate::fd::FD_MAX as u64;
/// Affinity mask reported by `sched_getaffinity`: one CPU, bit 0.
pub(super) const CPU_AFFINITY_MASK: u64 = 1;
/// Size of the affinity mask in bytes.
const CPU_AFFINITY_BYTES: usize = 8;

/// Linux `PRIO_*` selectors for `getpriority`/`setpriority`.
const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const PRIO_USER: u64 = 2;
/// Bounded side table for per-process nice values.
///
/// `Process` is shared by tests in files outside the login-serie scope, so the
/// nice value lives in a small side table keyed by PID instead of growing the
/// process slot. `fork`/`clone_thread` copy the entry through
/// [`inherit_priority`], which keeps the usual nice inheritance behavior.
const PRIORITY_SLOTS: usize = crate::process::MAX_PROCESSES;
const EMPTY_PRIORITY: PriorityEntry = PriorityEntry { pid: 0, nice: 0 };

#[derive(Clone, Copy)]
struct PriorityEntry {
    pid: u64,
    nice: i8,
}

static PRIORITIES: SpinLock<[PriorityEntry; PRIORITY_SLOTS]> =
    SpinLock::new([EMPTY_PRIORITY; PRIORITY_SLOTS]);

/// Stored nice value of `pid`, or zero when the PID has no entry.
fn nice_for_pid(pid: u64) -> i8 {
    PRIORITIES
        .lock()
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(0, |entry| entry.nice)
}

/// Store a nice value for `pid` in the bounded side table.
fn set_nice_for_pid(pid: u64, nice: i8) {
    if pid == 0 {
        return;
    }
    let snapshot = crate::process::process_snapshot();
    let mut entries = PRIORITIES.lock();
    if nice == 0 {
        for entry in entries.iter_mut() {
            if entry.pid == pid {
                *entry = EMPTY_PRIORITY;
            }
        }
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.nice = nice;
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PriorityEntry { pid, nice };
        return;
    }
    for entry in entries.iter_mut() {
        let live = snapshot
            .iter()
            .flatten()
            .any(|process| process.pid == entry.pid);
        if entry.pid != 0 && !live {
            *entry = EMPTY_PRIORITY;
        }
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PriorityEntry { pid, nice };
        return;
    }
    let index = usize::try_from(pid % PRIORITY_SLOTS as u64).unwrap_or(0);
    entries[index] = PriorityEntry { pid, nice };
}

/// Inherit the parent's stored nice value and I/O priority for a new PID.
pub(crate) fn inherit_priority(parent_pid: u64, child_pid: u64) {
    let nice = nice_for_pid(parent_pid);
    set_nice_for_pid(child_pid, nice);
    let ioprio = crate::process::ProcessInfo::ioprio_of(parent_pid);
    if ioprio != 0 {
        crate::process::ProcessInfo::set_ioprio_of(child_pid, ioprio);
    }
}

/// Current real UID, or zero before the process table exists.
fn current_uid_or_zero() -> u32 {
    crate::process::current_credentials()
        .map(|creds| creds.uid)
        .unwrap_or(0)
}

/// Resolve the PIDs selected by `(which, who)` into `out`.
fn priority_targets(
    which: u64,
    who: u64,
    out: &mut [u64; crate::process::MAX_PROCESSES],
) -> Result<usize, Errno> {
    let id = u64::from(who as u32);
    let snapshot = crate::process::process_snapshot();
    let has_processes = snapshot.iter().any(Option::is_some);
    match which {
        PRIO_PROCESS => {
            let pid = if id == 0 {
                crate::process::current_pid()
            } else {
                id
            };
            if pid == 0 || pid > i32::MAX as u64 {
                return Err(Errno::ESRCH);
            }
            if has_processes {
                if !snapshot.iter().flatten().any(|process| process.pid == pid) {
                    return Err(Errno::ESRCH);
                }
            } else if pid != crate::process::current_pid() {
                return Err(Errno::ESRCH);
            }
            out[0] = pid;
            Ok(1)
        }
        PRIO_PGRP => {
            let pgid = if id == 0 {
                crate::process::current_pgid()
            } else {
                id
            };
            if pgid == 0 || pgid > i32::MAX as u64 {
                return Err(Errno::ESRCH);
            }
            let mut count = 0;
            if has_processes {
                for process in snapshot.iter().flatten() {
                    if process.pgid == pgid && count < out.len() {
                        out[count] = process.pid;
                        count += 1;
                    }
                }
            } else if pgid == crate::process::current_pgid() {
                out[0] = crate::process::current_pid();
                count = 1;
            }
            if count == 0 {
                return Err(Errno::ESRCH);
            }
            Ok(count)
        }
        PRIO_USER => {
            let uid = if id == 0 {
                u64::from(current_uid_or_zero())
            } else {
                id
            };
            let mut count = 0;
            if has_processes {
                for process in snapshot.iter().flatten() {
                    let matches = match crate::process::credentials_of(process.pid) {
                        Ok(creds) => u64::from(creds.uid) == uid,
                        // Host tests install a fake table while INIT_OK stays
                        // false; credentials_of cannot read it, so treat its
                        // default UID (0) as the caller's UID.
                        Err(_) => uid == u64::from(current_uid_or_zero()),
                    };
                    if matches && count < out.len() {
                        out[count] = process.pid;
                        count += 1;
                    }
                }
            } else if uid == u64::from(current_uid_or_zero()) {
                out[0] = crate::process::current_pid();
                count = 1;
            }
            if count == 0 {
                return Err(Errno::ESRCH);
            }
            Ok(count)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `getpriority(which, who)`: return `20 - nice` of the selected process(es).
///
/// `which` accepts `PRIO_PROCESS` (0), `PRIO_PGRP` (1) and `PRIO_USER` (2).
/// `who == 0` selects the caller for all three. Unknown selectors are `EINVAL`
/// and a selector without matching processes is `ESRCH`; `PRIO_PGRP`/`PRIO_USER`
/// report the highest priority (lowest nice) among the matching tasks.
pub(super) fn sys_getpriority(which: u64, who: u64) -> i64 {
    if which > PRIO_USER {
        return Errno::EINVAL.as_i64();
    }
    let mut targets = [0u64; crate::process::MAX_PROCESSES];
    let count = match priority_targets(which, who, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    let entries = PRIORITIES.lock();
    let mut best: Option<i8> = None;
    for &pid in &targets[..count] {
        let nice = entries
            .iter()
            .find(|entry| entry.pid == pid)
            .map_or(0, |entry| entry.nice);
        best = Some(best.map_or(nice, |current| current.min(nice)));
    }
    let nice = best.unwrap_or(0);
    20 - i64::from(nice)
}

/// Whether the caller may change the nice value of `target`.
fn priority_permission(
    caller: &Credentials,
    target: &Credentials,
    current: i8,
    nice: i32,
) -> Result<(), Errno> {
    let same_user = caller.euid == target.uid || caller.euid == target.euid;
    if !same_user && !caller.has_cap_effective(CAP_SYS_NICE) {
        return Err(Errno::EPERM);
    }
    if nice < i32::from(current) && !caller.has_cap_effective(CAP_SYS_NICE) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// `setpriority(which, who, prio)`: store a nice value in `-20..=19`.
///
/// The selector and priority are validated (`EINVAL` for an unknown selector
/// or a nice value outside `-20..=19`, `ESRCH` when no task matches). Linux
/// permission rules are enforced per target: the caller's effective UID must
/// match the target's real or effective UID unless it has `CAP_SYS_NICE`, and
/// lowering the nice value (raising priority) also requires `CAP_SYS_NICE`.
/// The stored value is a bounded per-PID side table; scheduler weights still
/// use nice 0 until the scheduler consumes it.
pub(super) fn sys_setpriority(which: u64, who: u64, prio: u64) -> i64 {
    if which > PRIO_USER {
        return Errno::EINVAL.as_i64();
    }
    let nice = prio as u32 as i32;
    if !(-20..=19).contains(&nice) {
        return Errno::EINVAL.as_i64();
    }
    let mut targets = [0u64; crate::process::MAX_PROCESSES];
    let count = match priority_targets(which, who, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    let caller = crate::process::current_credentials_or_root();
    for &pid in &targets[..count] {
        let current = nice_for_pid(pid);
        let target = crate::process::credentials_of(pid).unwrap_or_else(|_| {
            if pid == crate::process::current_pid() {
                caller
            } else {
                Credentials::nobody()
            }
        });
        if let Err(errno) = priority_permission(&caller, &target, current, nice) {
            return errno.as_i64();
        }
    }
    for &pid in &targets[..count] {
        set_nice_for_pid(pid, nice as i8);
    }
    0
}

/// `vhangup()`: the serial console cannot be hung up; accept as a no-op.
///
/// Systemd uses `TIOCVHANGUP` (also a no-op) and only `agetty -R` / the
/// `login` read-only fallback call this syscall. Returning 0 lets both paths
/// continue without changing the shared console state.
pub(super) fn sys_vhangup() -> i64 {
    0
}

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
/// `CLONE_NEWUTS`: child starts in a fresh copy of the UTS namespace.
const CLONE_NEWUTS: u64 = 0x0400_0000;
/// Namespace flags not modelled yet (time, mount, cgroup, ipc, user, pid and
/// net); `CLONE_NEWUTS` is handled by the fork path below.
const CLONE_NAMESPACE_FLAGS: u64 =
    0x0000_0080 | 0x0002_0000 | 0x0200_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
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
/// and `CLONE_CHILD_CLEARTID` remembers `ctid` for exit. `CLONE_NEWUTS` gives a
/// fork-like child a fresh UTS namespace (`CAP_SYS_ADMIN`); every other
/// namespace flag is `EINVAL`. The call without `CLONE_THREAD` keeps the
/// fork-like behavior.
pub(super) fn sys_clone(flags: u64, child_stack: u64, ptid: u64, ctid: u64, tls: u64) -> i64 {
    if flags & CLONE_NAMESPACE_FLAGS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if clone_is_fork(flags) {
        let new_uts = flags & CLONE_NEWUTS != 0;
        let stack = (child_stack != 0).then_some(child_stack);
        let pid = if new_uts {
            match crate::process::fork_with_stack_namespace(stack, true) {
                Ok(pid) => pid as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        } else if child_stack == 0 {
            sys_fork()
        } else {
            match crate::process::fork_with_stack(stack) {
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
fn after_exec_credentials(image: &crate::process::ExecImage) {
    let Ok(mut creds) = crate::process::current_credentials() else {
        return;
    };
    crate::process::apply_exec_credentials_current(&mut creds, image);
    // The store can only fail with `EAGAIN`/`EINVAL`; the process table is
    // already live and the transformation keeps `ngroups` valid.
    let _ = crate::process::set_current_credentials(creds);
}

/// `execve(path, argv, envp)`: replace the current image from the initramfs.
///
/// `path`, `argv` and `envp` are copied out of user memory first into
/// heap-owned vectors (never the kernel stack); a null `argv`/`envp` becomes
/// an empty vector. Up to [`MAX_EXEC_ARGS`] arguments and [`MAX_EXEC_ENVP`]
/// environment entries are accepted; exceeding either limit or an individual
/// string limit returns `E2BIG`, and allocation failure returns `ENOMEM`. The
/// initial stack builder still rejects frames that do not fit with `E2BIG`. A
/// relative path is resolved against the cwd before `exec` strips the leading
/// `/`.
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
    let envp = match user_string_array(envp_ptr, MAX_EXEC_ENVP) {
        Ok(envp) => envp,
        Err(errno) => return errno.as_i64(),
    };
    let mut total = argv.len().saturating_add(envp.len()).saturating_add(5);
    total = total.saturating_mul(8);
    for text in argv.iter().chain(envp.iter()) {
        total = total.saturating_add(text.len()).saturating_add(1);
    }
    if total > super::MAX_EXEC_TOTAL {
        return Errno::E2BIG.as_i64();
    }
    match crate::exec::execve_with_meta(&absolute, &argv, &envp) {
        Ok(image) => {
            crate::process::wake_vfork_waiters(crate::process::current_pid());
            after_exec_credentials(&image);
            let privileged = image.file_caps.is_some() || image.setuid || image.setgid;
            super::misc::reset_dumpable_after_exec(privileged);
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
/// is not a pidfd is `EBADF`. A non-null `info` carries a queued `siginfo_t`
/// payload handled like `rt_sigqueueinfo`; without it delivery follows the
/// regular `kill` path. An invalid signal is `EINVAL` and a target that has
/// already been reaped is `ESRCH`.
pub(super) fn sys_pidfd_send_signal(pidfd: u64, signal: u64, info: u64, flags: u64) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let pid = match crate::fd::fd_pidfd_pid(pidfd) {
        Ok(pid) => pid,
        Err(error) => return error.as_errno().as_i64(),
    };
    let Ok(pid) = i64::try_from(pid) else {
        return Errno::ESRCH.as_i64();
    };
    if info != 0 {
        return super::signal::queue_signal_info_to_pid(pid, signal, info);
    }
    match crate::process::send_signal(pid, signal) {
        Ok(()) => {
            if signal != 0 {
                super::signal::wake_signal_waiters(pid, signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Default limit reported for a Linux resource number.
///
/// Per-process overrides live in [`LIMITS`]; this table provides the initial
/// values. `RLIMIT_STACK` and `RLIMIT_NOFILE` match the address-space and
/// descriptor-table sizes; address space, data and process count are
/// unlimited; core dumps are disabled. Unknown numbers are `EINVAL`.
pub(super) fn rlimit_for(resource: u64) -> Result<Rlimit, Errno> {
    let index = usize::try_from(resource).map_err(|_| Errno::EINVAL)?;
    if index >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    // Keep the syscall-layer defaults identical to the process-table copy so
    // enforcement lookups never poison a limit with a different fallback.
    Ok(crate::process::DEFAULT_RLIMITS[index])
}

/// Number of Linux resource identifiers modelled (0..=15).
const RLIMIT_COUNT: usize = 16;
/// Default limits for every modelled resource.
const EMPTY_LIMITS: [Rlimit; RLIMIT_COUNT] = [Rlimit {
    rlim_cur: 0,
    rlim_max: 0,
}; RLIMIT_COUNT];

#[derive(Clone, Copy)]
struct LimitEntry {
    pid: u64,
    limits: [Rlimit; RLIMIT_COUNT],
}

const EMPTY_LIMIT_ENTRY: LimitEntry = LimitEntry {
    pid: 0,
    limits: EMPTY_LIMITS,
};

/// Bounded per-PID limit overrides; absent entries use [`rlimit_for`].
static LIMITS: SpinLock<[LimitEntry; crate::process::MAX_PROCESSES]> =
    SpinLock::new([EMPTY_LIMIT_ENTRY; crate::process::MAX_PROCESSES]);

fn default_limits() -> [Rlimit; RLIMIT_COUNT] {
    let mut limits = EMPTY_LIMITS;
    for (index, slot) in limits.iter_mut().enumerate() {
        if let Ok(limit) = rlimit_for(index as u64) {
            *slot = limit;
        }
    }
    limits
}

/// Return the stored limit for `pid`, or the default when no override exists.
pub(crate) fn limit_of_pid(pid: u64, resource: u64) -> Result<Rlimit, Errno> {
    let index = usize::try_from(resource).map_err(|_| Errno::EINVAL)?;
    if index >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    let default = rlimit_for(resource)?;
    let entries = LIMITS.lock();
    Ok(entries
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(default, |entry| entry.limits[index]))
}

fn store_limit_of_pid(pid: u64, resource: u64, limit: Rlimit) -> Result<(), Errno> {
    let index = usize::try_from(resource).map_err(|_| Errno::EINVAL)?;
    if index >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    let mut entries = LIMITS.lock();
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.limits[index] = limit;
        return Ok(());
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = LimitEntry {
            pid,
            limits: default_limits(),
        };
        entry.limits[index] = limit;
        return Ok(());
    }
    let snapshot = crate::process::process_snapshot();
    if let Some(entry) = entries.iter_mut().find(|entry| {
        entry.pid != 0
            && !snapshot
                .iter()
                .flatten()
                .any(|process| process.pid == entry.pid)
    }) {
        *entry = LimitEntry {
            pid,
            limits: default_limits(),
        };
        entry.limits[index] = limit;
        return Ok(());
    }
    let fallback = usize::try_from(pid % crate::process::MAX_PROCESSES as u64).unwrap_or(0);
    entries[fallback] = LimitEntry {
        pid,
        limits: default_limits(),
    };
    entries[fallback].limits[index] = limit;
    Ok(())
}

/// `getrlimit(resource, rlim)`: copy the caller's limit to userspace.
pub(super) fn sys_getrlimit(resource: u64, ptr: u64) -> i64 {
    let pid = crate::process::current_pid();
    let limit = if crate::process::process_table_ready() {
        match crate::process::current_rlimit(resource) {
            Ok(limit) => limit,
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        match limit_of_pid(pid, resource) {
            Ok(limit) => limit,
            Err(errno) => return errno.as_i64(),
        }
    };
    write_user(ptr, limit)
}

/// `prlimit64(pid, resource, new_limit, old_limit)`.
///
/// `pid == 0` selects the caller. Another PID must exist; changing another
/// process's limits requires matching UID or `CAP_SYS_RESOURCE`. A non-null
/// `new_limit` is validated (`rlim_cur <= rlim_max`) and stored in the
/// per-PID table; raising the hard limit requires `CAP_SYS_RESOURCE`. The
/// previous value is copied to a non-null `old_limit`.
pub(super) fn sys_prlimit64(pid: u64, resource: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    let requested = decode_pid(pid);
    let current_pid = crate::process::current_pid();
    let target_pid = if requested == 0 {
        current_pid
    } else {
        let Ok(requested) = u64::try_from(requested) else {
            return Errno::ESRCH.as_i64();
        };
        if requested != current_pid {
            if crate::process::process_info(requested).is_none() {
                return Errno::ESRCH.as_i64();
            }
            let caller = crate::process::current_credentials_or_root();
            let target =
                crate::process::credentials_of(requested).unwrap_or_else(|_| Credentials::nobody());
            let same_user = caller.euid == target.uid || caller.euid == target.euid;
            if !same_user && !caller.has_cap_effective(CAP_SYS_RESOURCE) {
                return Errno::EPERM.as_i64();
            }
        }
        requested
    };
    let live_current = target_pid == current_pid && crate::process::process_table_ready();
    let old = if live_current {
        match crate::process::current_rlimit(resource) {
            Ok(limit) => limit,
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        match limit_of_pid(target_pid, resource) {
            Ok(limit) => limit,
            Err(errno) => return errno.as_i64(),
        }
    };
    if new_ptr != 0 {
        let new = match read_user::<Rlimit>(new_ptr) {
            Ok(new) => new,
            Err(errno) => return errno.as_i64(),
        };
        if new.rlim_cur > new.rlim_max {
            return Errno::EINVAL.as_i64();
        }
        let caller = crate::process::current_credentials_or_root();
        if new.rlim_max > old.rlim_max && !caller.has_cap_effective(CAP_SYS_RESOURCE) {
            return Errno::EPERM.as_i64();
        }
        if live_current && let Err(error) = crate::process::set_current_rlimit(resource, new) {
            return error.as_errno().as_i64();
        }
        if let Err(errno) = store_limit_of_pid(target_pid, resource, new) {
            return errno.as_i64();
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

#[cfg(test)]
mod priority_tests {
    use super::*;
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;

    const SYS_SETPRIORITY: u64 = 141;

    static PRIORITY_TEST_LOCK: SpinLock<()> = SpinLock::new(());

    fn reset_priorities() {
        *PRIORITIES.lock() = [EMPTY_PRIORITY; PRIORITY_SLOTS];
    }

    #[test]
    fn getpriority_defaults_to_twenty_and_setpriority_roundtrips() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20);
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, 10, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 10);
        // Negative nice values encoded as a sign-extended 32-bit argument.
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, (-5i64) as u64, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 25);
        // Setting nice 0 clears the side-table entry back to the default.
        assert_eq!(dispatch(141, PRIO_PROCESS, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20);
        reset_priorities();
    }

    #[test]
    fn priority_validates_selector_nice_and_who() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        for which in [3u64, 4, u64::MAX] {
            assert_eq!(dispatch(140, which, 0, 0, 0, 0, 0), Errno::EINVAL.as_i64());
            assert_eq!(dispatch(141, which, 0, 0, 0, 0, 0), Errno::EINVAL.as_i64());
        }
        for nice in [20i64, -21, 100] {
            assert_eq!(
                dispatch(141, PRIO_PROCESS, 0, nice as u64, 0, 0, 0),
                Errno::EINVAL.as_i64()
            );
        }
        for nice in [-20i64, 19] {
            assert_eq!(dispatch(141, PRIO_PROCESS, 0, nice as u64, 0, 0, 0), 0);
            assert_eq!(dispatch(140, PRIO_PROCESS, 0, 0, 0, 0, 0), 20 - nice);
        }
        reset_priorities();
        // Without a live process table only PID 1 (the pseudo-current process)
        // matches; other PIDs, groups and users are ESRCH.
        assert_eq!(
            dispatch(140, PRIO_PROCESS, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_PGRP, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_USER, 1234, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
        assert_eq!(
            dispatch(140, PRIO_PROCESS, u64::MAX, 0, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
    }

    #[test]
    fn priority_targets_follow_pgrp_and_user_with_fake_table() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        reset_priorities();
        crate::process::test_support::clear();
        crate::process::test_support::install(0, 10, kernel_core::task::TaskState::Running);
        crate::process::test_support::install_child(
            1,
            11,
            10,
            kernel_core::task::TaskState::Runnable,
        );
        crate::process::test_support::set_pgid(1, 10);
        crate::process::test_support::set_current(0);
        assert_eq!(
            priority_targets(PRIO_PGRP, 10, &mut [0; crate::process::MAX_PROCESSES]),
            Ok(2)
        );
        assert_eq!(
            priority_targets(PRIO_USER, 0, &mut [0; crate::process::MAX_PROCESSES]),
            Ok(2)
        );
        assert_eq!(
            priority_targets(PRIO_PROCESS, 10, &mut [0; crate::process::MAX_PROCESSES]),
            Ok(1)
        );
        assert_eq!(
            priority_targets(PRIO_PROCESS, 99, &mut [0; crate::process::MAX_PROCESSES]),
            Err(Errno::ESRCH)
        );
        crate::process::test_support::clear();
        reset_priorities();
    }

    #[test]
    fn setpriority_enforces_uid_and_cap_sys_nice() {
        use crate::process::{CapabilitySets, Credentials};
        use kernel_abi::caps::CAP_SYS_NICE;

        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        reset_priorities();
        crate::process::test_support::clear();
        crate::process::test_support::install(0, 100, kernel_core::task::TaskState::Running);
        crate::process::test_support::install_child(
            1,
            200,
            100,
            kernel_core::task::TaskState::Runnable,
        );
        crate::process::test_support::set_current(0);

        let mut sender = Credentials::root();
        sender.uid = 1000;
        sender.euid = 1000;
        sender.suid = 1000;
        sender.caps = CapabilitySets::empty();
        let mut target = Credentials::root();
        target.uid = 2000;
        target.euid = 2000;
        target.suid = 2000;
        target.caps = CapabilitySets::empty();
        crate::process::test_support::set_credentials(0, sender);
        crate::process::test_support::set_credentials(1, target);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );

        target.uid = 1000;
        target.euid = 1000;
        target.suid = 1000;
        crate::process::test_support::set_credentials(1, target);
        assert_eq!(dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, 5, 0, 0, 0), 0);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, -5i64 as u64, 0, 0, 0),
            Errno::EACCES.as_i64()
        );
        sender.caps.effective = 1 << CAP_SYS_NICE;
        sender.caps.permitted = 1 << CAP_SYS_NICE;
        crate::process::test_support::set_credentials(0, sender);
        assert_eq!(
            dispatch(SYS_SETPRIORITY, PRIO_PROCESS, 200, -5i64 as u64, 0, 0, 0),
            0
        );
        crate::process::test_support::clear();
        reset_priorities();
    }

    #[test]
    fn prlimit64_updates_per_pid_limits_and_checks_resource_capability() {
        use crate::process::{CapabilitySets, Credentials};
        use kernel_abi::caps::CAP_SYS_RESOURCE;

        let _guard = PRIORITY_TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        crate::process::test_support::clear();
        crate::process::test_support::install(0, 1, kernel_core::task::TaskState::Running);
        crate::process::test_support::install_child(
            1,
            4001,
            1,
            kernel_core::task::TaskState::Runnable,
        );
        crate::process::test_support::set_current(0);
        let mut caller = Credentials::root();
        caller.uid = 1000;
        caller.euid = 1000;
        caller.suid = 1000;
        caller.caps = CapabilitySets::empty();
        let mut other = caller;
        other.uid = 2000;
        other.euid = 2000;
        other.suid = 2000;
        crate::process::test_support::set_credentials(0, caller);
        crate::process::test_support::set_credentials(1, other);

        assert_eq!(
            dispatch(nr::PRLIMIT64, 4001, RLIMIT_STACK, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        assert_eq!(dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, 0, 0, 0, 0), 0);

        use core::ffi::c_void;
        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }
        // SAFETY: test-only fixed anonymous mapping in the low user window.
        let page = unsafe {
            mmap(
                0x0056_0000 as *mut c_void,
                0x1000,
                1 | 2,
                0x02 | 0x20 | 0x10_0000,
                -1,
                0,
            )
        };
        assert_ne!(page as isize, -1);
        let page = page as u64;
        let lower = Rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: page is a mapped writable page.
        unsafe { (page as *mut Rlimit).write_unaligned(lower) };
        assert_eq!(
            dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, page + 0x40, 0, 0),
            0
        );
        // SAFETY: old limit was written into the mapped page.
        let old = unsafe { ((page + 0x40) as *const Rlimit).read_unaligned() };
        assert_eq!(old.rlim_max, NOFILE_LIMIT);
        assert_eq!(limit_of_pid(1, RLIMIT_NOFILE), Ok(lower));

        let raise = Rlimit {
            rlim_cur: 1024,
            rlim_max: 1024,
        };
        // SAFETY: page is a mapped writable page.
        unsafe { (page as *mut Rlimit).write_unaligned(raise) };
        assert_eq!(
            dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        caller.caps.effective = 1 << CAP_SYS_RESOURCE;
        caller.caps.permitted = 1 << CAP_SYS_RESOURCE;
        crate::process::test_support::set_credentials(0, caller);
        assert_eq!(dispatch(nr::PRLIMIT64, 0, RLIMIT_NOFILE, page, 0, 0, 0), 0);
        assert_eq!(limit_of_pid(1, RLIMIT_NOFILE), Ok(raise));

        let _ = store_limit_of_pid(
            1,
            RLIMIT_NOFILE,
            Rlimit {
                rlim_cur: NOFILE_LIMIT,
                rlim_max: NOFILE_LIMIT,
            },
        );
        crate::process::test_support::clear();
    }

    #[test]
    fn inherit_priority_copies_parent_nice_and_vhangup_succeeds() {
        let _guard = PRIORITY_TEST_LOCK.lock();
        reset_priorities();
        set_nice_for_pid(40, 7);
        inherit_priority(40, 41);
        assert_eq!(nice_for_pid(41), 7);
        inherit_priority(99, 41);
        assert_eq!(nice_for_pid(41), 0);
        assert_eq!(dispatch(153, 0, 0, 0, 0, 0, 0), 0);
        reset_priorities();
    }
}
