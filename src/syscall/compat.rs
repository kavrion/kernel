//! Minimal `sched_*` policy queries and `kcmp` compatibility syscalls.
//!
//! The scheduler has a single `SCHED_OTHER` policy with priority 0. The
//! `sched_getparam`/`sched_getscheduler` calls report that state for existing
//! PIDs; `sched_setparam`/`sched_setscheduler` accept only `SCHED_OTHER` with
//! priority 0 (a no-op for own processes and privileged callers) and reject
//! every other policy/priority honestly. `kcmp` compares descriptors only for
//! the same PID and never fabricates cross-process ptrace results.

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_NICE;

use super::decode_pid;
use super::user::{read_user, write_user};
use crate::process::process_snapshot;

/// Linux `SCHED_OTHER`.
const SCHED_OTHER: u64 = 0;
/// `kcmp` comparison kinds.
const KCMP_FILE: u64 = 0;
const KCMP_VM: u64 = 1;
const KCMP_FILES: u64 = 2;
const KCMP_FS: u64 = 3;
const KCMP_SIGHAND: u64 = 4;
const KCMP_IO: u64 = 5;
const KCMP_SYSVSEM: u64 = 6;
const KCMP_EPOLL_TFD: u64 = 7;

/// Resolve a `sched_*` PID argument to an existing process ID.
///
/// `pid == 0` selects the caller; negative values are `EINVAL`; an unknown
/// positive PID is `ESRCH`. Before the process table exists, only the caller's
/// PID (or 0) is accepted so host tests exercise validation.
fn resolve_sched_pid(raw: u64) -> Result<u64, Errno> {
    let pid = decode_pid(raw);
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    let pid = if pid == 0 {
        crate::process::current_pid()
    } else {
        pid as u64
    };
    let snapshot = process_snapshot();
    if snapshot.iter().any(Option::is_some) {
        if snapshot.iter().flatten().any(|process| process.pid == pid) {
            Ok(pid)
        } else {
            Err(Errno::ESRCH)
        }
    } else if pid == crate::process::current_pid() {
        Ok(pid)
    } else {
        Err(Errno::ESRCH)
    }
}

/// Reject an unprivileged caller changing another process's scheduling state.
fn require_change_permission(pid: u64) -> Result<(), Errno> {
    if pid == crate::process::current_pid() {
        return Ok(());
    }
    if crate::process::current_credentials_or_root().has_cap_effective(CAP_SYS_NICE) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// Read `struct sched_param.sched_priority` (one `i32`).
fn read_sched_priority(param_ptr: u64) -> Result<i32, Errno> {
    read_user::<i32>(param_ptr)
}

/// `sched_getparam(pid, param)`: report priority 0 for an existing process.
pub(super) fn sys_sched_getparam(pid: u64, param_ptr: u64) -> i64 {
    if let Err(errno) = resolve_sched_pid(pid) {
        return errno.as_i64();
    }
    write_user(param_ptr, 0i32)
}

/// `sched_getscheduler(pid)`: report `SCHED_OTHER` (0) for an existing process.
pub(super) fn sys_sched_getscheduler(pid: u64) -> i64 {
    match resolve_sched_pid(pid) {
        Ok(_) => SCHED_OTHER as i64,
        Err(errno) => errno.as_i64(),
    }
}

/// Priority range bounds of a scheduling policy on x86_64 Linux.
///
/// Real-time policies allow 1..=99; the non-realtime policies are fixed at 0.
/// Unknown policies return `EINVAL`, matching the kernel ABI.
fn priority_bounds(policy: u64) -> Result<(i32, i32), Errno> {
    match policy {
        0 | 3 | 5 | 6 | 7 => Ok((0, 0)),
        1 | 2 => Ok((1, 99)),
        _ => Err(Errno::EINVAL),
    }
}

/// `sched_get_priority_max(policy)`.
pub(super) fn sys_sched_get_priority_max(policy: u64) -> i64 {
    match priority_bounds(policy) {
        Ok((_, max)) => i64::from(max),
        Err(errno) => errno.as_i64(),
    }
}

/// `sched_get_priority_min(policy)`.
pub(super) fn sys_sched_get_priority_min(policy: u64) -> i64 {
    match priority_bounds(policy) {
        Ok((min, _)) => i64::from(min),
        Err(errno) => errno.as_i64(),
    }
}

/// `sched_setparam(pid, param)`: accept only priority 0 (no-op).
pub(super) fn sys_sched_setparam(pid: u64, param_ptr: u64) -> i64 {
    let pid = match resolve_sched_pid(pid) {
        Ok(pid) => pid,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = require_change_permission(pid) {
        return errno.as_i64();
    }
    match read_sched_priority(param_ptr) {
        Ok(0) => 0,
        Ok(_) => Errno::EINVAL.as_i64(),
        Err(errno) => errno.as_i64(),
    }
}

/// `sched_setscheduler(pid, policy, param)`: `SCHED_OTHER` + priority 0 only.
pub(super) fn sys_sched_setscheduler(pid: u64, policy: u64, param_ptr: u64) -> i64 {
    let pid = match resolve_sched_pid(pid) {
        Ok(pid) => pid,
        Err(errno) => return errno.as_i64(),
    };
    if policy != SCHED_OTHER {
        return Errno::EINVAL.as_i64();
    }
    if let Err(errno) = require_change_permission(pid) {
        return errno.as_i64();
    }
    match read_sched_priority(param_ptr) {
        Ok(0) => 0,
        Ok(_) => Errno::EINVAL.as_i64(),
        Err(errno) => errno.as_i64(),
    }
}

/// `kcmp(pid1, pid2, type, idx1, idx2)`: same-PID descriptor/object compare.
///
/// `KCMP_FILE` compares the open-file-description identities of `idx1`/`idx2`
/// in the shared descriptor table and returns 0 when they are the same object
/// or 1 when they differ. Same-PID VM/files/fs/sighand queries return 0;
/// IO/SYSVSEM/EPOLL_TFD are honestly `EOPNOTSUPP`. Cross-PID comparisons are
/// refused with `EPERM` because no ptrace access check exists, and inspecting
/// another PID requires `CAP_SYS_PTRACE`.
pub(super) fn sys_kcmp(pid1: u64, pid2: u64, kind: u64, idx1: u64, idx2: u64) -> i64 {
    let first = decode_pid(pid1);
    let second = decode_pid(pid2);
    if first <= 0 || second <= 0 {
        return Errno::EINVAL.as_i64();
    }
    let Some(info1) = crate::process::process_info(first as u64) else {
        return Errno::ESRCH.as_i64();
    };
    let Some(info2) = crate::process::process_info(second as u64) else {
        return Errno::ESRCH.as_i64();
    };
    if first != second {
        return Errno::EPERM.as_i64();
    }
    if first as u64 != crate::process::current_pid()
        && !crate::process::current_credentials_or_root()
            .has_cap_effective(kernel_abi::caps::CAP_SYS_PTRACE)
    {
        return Errno::EPERM.as_i64();
    }
    let _ = info2;
    match kind {
        KCMP_FILE => {
            let Ok(fd_a) = u32::try_from(idx1) else {
                return Errno::EBADF.as_i64();
            };
            let Ok(fd_b) = u32::try_from(idx2) else {
                return Errno::EBADF.as_i64();
            };
            match crate::fd::same_open_file(info1.slot, u64::from(fd_a), u64::from(fd_b)) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        KCMP_VM | KCMP_FILES | KCMP_FS | KCMP_SIGHAND => 0,
        KCMP_IO | KCMP_SYSVSEM | KCMP_EPOLL_TFD => Errno::EOPNOTSUPP.as_i64(),
        _ => Errno::EINVAL.as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::process::{MAX_PROCESSES, PENDING_TEST_LOCK};
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;
    use kernel_core::arch::x86_64::syscall::USER_LIMIT;
    use kernel_core::task::TaskState;

    fn reset() {
        for slot in 0..MAX_PROCESSES {
            crate::process::clear_pending(slot);
        }
        test_support::clear();
    }

    #[test]
    fn sched_policy_calls_report_and_accept_only_sched_other() {
        let _table = TABLE_TEST_LOCK.lock();
        let _pending = PENDING_TEST_LOCK.lock();
        reset();
        test_support::install(0, 1, TaskState::Running);
        test_support::set_current(0);

        assert_eq!(super::sys_sched_getscheduler(0), 0);
        assert_eq!(super::sys_sched_getscheduler(1), 0);
        assert_eq!(super::sys_sched_getscheduler(99), Errno::ESRCH.as_i64());
        assert_eq!(
            super::sys_sched_getscheduler(0xffff_fffe),
            Errno::EINVAL.as_i64()
        );
        // Null or out-of-window param pointers are EFAULT.
        assert_eq!(
            super::sys_sched_setparam(0, USER_LIMIT),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            super::sys_sched_setscheduler(0, 1, 0),
            Errno::EINVAL.as_i64()
        );
        // The host has no mapped user page; use pure helper checks for
        // priority validation through an unmapped pointer and policy gate.
        assert_eq!(
            super::sys_sched_setscheduler(0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            super::sys_sched_getparam(0, USER_LIMIT),
            Errno::EFAULT.as_i64()
        );
        // Priority-range queries cover realtime and non-realtime policies.
        assert_eq!(dispatch(nr::SCHED_GET_PRIORITY_MAX, 0, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::SCHED_GET_PRIORITY_MIN, 0, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::SCHED_GET_PRIORITY_MAX, 1, 0, 0, 0, 0, 0), 99);
        assert_eq!(dispatch(nr::SCHED_GET_PRIORITY_MIN, 2, 0, 0, 0, 0, 0), 1);
        for policy in [3u64, 5, 6, 7] {
            assert_eq!(
                dispatch(nr::SCHED_GET_PRIORITY_MAX, policy, 0, 0, 0, 0, 0),
                0,
                "policy {policy} max"
            );
            assert_eq!(
                dispatch(nr::SCHED_GET_PRIORITY_MIN, policy, 0, 0, 0, 0, 0),
                0,
                "policy {policy} min"
            );
        }
        assert_eq!(
            dispatch(nr::SCHED_GET_PRIORITY_MAX, 4, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        reset();
    }

    #[test]
    fn kcmp_same_pid_file_comparison_and_honest_limits() {
        // Suite-wide lock order: VFS -> TABLE -> PENDING.
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        let _pending = PENDING_TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(0).unwrap();
        reset();
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Running);
        test_support::set_current(0);

        // Descriptor 0 (stdin) and 2 (stderr) are different console objects,
        // while dup(0) shares the same open-file description.
        assert_eq!(super::sys_kcmp(1, 1, KCMP_FILE, 0, 2), 1);
        assert_eq!(super::sys_kcmp(1, 1, KCMP_FILE, 0, 0), 0);
        let duplicated = crate::fd::fd_dup(0, 0, 0).unwrap();
        assert_eq!(super::sys_kcmp(1, 1, KCMP_FILE, 0, duplicated), 0);
        assert_eq!(super::sys_kcmp(1, 1, KCMP_VM, 0, 0), 0);
        assert_eq!(super::sys_kcmp(1, 1, KCMP_FILES, 0, 0), 0);
        assert_eq!(super::sys_kcmp(1, 2, KCMP_VM, 0, 0), Errno::EPERM.as_i64());
        assert_eq!(
            super::sys_kcmp(1, 1, KCMP_IO, 0, 0),
            Errno::EOPNOTSUPP.as_i64()
        );
        assert_eq!(super::sys_kcmp(1, 1, 99, 0, 0), Errno::EINVAL.as_i64());
        assert_eq!(super::sys_kcmp(0, 1, KCMP_VM, 0, 0), Errno::EINVAL.as_i64());
        assert_eq!(super::sys_kcmp(1, 9, KCMP_VM, 0, 0), Errno::ESRCH.as_i64());
        assert_eq!(
            super::sys_kcmp(1, 1, KCMP_FILE, 5000, 0),
            Errno::EBADF.as_i64()
        );
        assert_eq!(dispatch(nr::KCMP, 1, 1, KCMP_VM, 0, 0, 0), 0);
        assert_eq!(
            dispatch(nr::KCMP, 1, 2, KCMP_VM, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        crate::fd::fd_close_all(0);
        crate::fd::fd_init(0).unwrap();
        reset();
    }
}
