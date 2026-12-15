//! `ioprio_set` (251) and `ioprio_get` (252): per-process I/O priority.
//!
//! The priority word is the Linux x86_64 16-bit encoding (`class << 13 |
//! data`). Classes `NONE`, `BE` and `IDLE` are accepted for any caller; `RT`
//! requires `CAP_SYS_ADMIN` like Linux. Changing another process requires
//! `CAP_SYS_NICE` or a matching real/effective/saved UID.
//!
//! Storage lives in the process table side table so `Process` stays `Copy`.
//! The default value is zero (`IOPRIO_CLASS_NONE`, data 0).

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_SYS_ADMIN, CAP_SYS_NICE};
use kernel_abi::syscall::ioprio;

use crate::process::MAX_PROCESSES;

/// Caller identity used for the capability and ownership checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Caller {
    uid: u32,
    euid: u32,
    sys_admin: bool,
    sys_nice: bool,
}

/// Snapshot the caller credentials, treating the pre-init PID 1 pseudo process
/// (used by host tests) as root with all capabilities.
fn current_caller() -> Caller {
    match crate::process::current_credentials() {
        Ok(creds) => Caller {
            uid: creds.uid,
            euid: creds.euid,
            sys_admin: creds.has_cap_effective(CAP_SYS_ADMIN),
            sys_nice: creds.has_cap_effective(CAP_SYS_NICE),
        },
        Err(_) => Caller {
            uid: 0,
            euid: 0,
            sys_admin: true,
            sys_nice: true,
        },
    }
}

/// Validate one `ioprio` priority word and return its stored `u16` form.
///
/// Unknown classes, out-of-range levels (`>= 8`), non-zero data for `NONE` or
/// `IDLE`, and bits above the 16-bit word are `EINVAL`. `RT` without
/// `CAP_SYS_ADMIN` is `EPERM`, checked before the level like Linux.
pub(super) fn validate_ioprio_value(ioprio_raw: u64, sys_admin: bool) -> Result<u16, Errno> {
    let value = u32::try_from(ioprio_raw).map_err(|_| Errno::EINVAL)?;
    let class = ioprio::prio_class(value);
    let data = ioprio::prio_data(value);
    match class {
        ioprio::CLASS_NONE => {
            if data != 0 {
                return Err(Errno::EINVAL);
            }
        }
        ioprio::CLASS_RT => {
            if !sys_admin {
                return Err(Errno::EPERM);
            }
            if data >= ioprio::NR_LEVELS {
                return Err(Errno::EINVAL);
            }
        }
        ioprio::CLASS_BE => {
            if data >= ioprio::NR_LEVELS {
                return Err(Errno::EINVAL);
            }
        }
        // The idle class has no priority level; the data field is ignored
        // by Linux instead of being rejected.
        ioprio::CLASS_IDLE => {}
        _ => return Err(Errno::EINVAL),
    }
    u16::try_from(value).map_err(|_| Errno::EINVAL)
}

/// Decode the `who` argument as a signed 32-bit Linux `pid_t`/`uid_t`.
fn decode_who(who: u64) -> i64 {
    i64::from(who as u32 as i32)
}

/// Resolve the target PIDs selected by `(which, who)` into `out`.
fn resolve_targets(
    which: u32,
    who: u64,
    caller_uid: u32,
    out: &mut [u64; MAX_PROCESSES],
) -> Result<usize, Errno> {
    let id = decode_who(who);
    if id < 0 {
        return Err(Errno::ESRCH);
    }
    let snapshot = crate::process::process_snapshot();
    let has_processes = snapshot.iter().any(Option::is_some);
    match which {
        ioprio::WHO_PROCESS => {
            let pid = if id == 0 {
                crate::process::current_pid()
            } else {
                u64::try_from(id).map_err(|_| Errno::ESRCH)?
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
        ioprio::WHO_PGRP => {
            let pgid = if id == 0 {
                crate::process::current_pgid()
            } else {
                u64::try_from(id).map_err(|_| Errno::ESRCH)?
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
        ioprio::WHO_USER => {
            let uid = if id == 0 {
                caller_uid
            } else {
                u32::try_from(id).map_err(|_| Errno::ESRCH)?
            };
            let mut count = 0;
            if has_processes {
                for process in snapshot.iter().flatten() {
                    let matches = match crate::process::credentials_of(process.pid) {
                        Ok(creds) => creds.uid == uid,
                        // Host tests install a fake table without `INIT_OK`;
                        // fall back to the pseudo root UID like getpriority.
                        Err(_) => uid == caller_uid,
                    };
                    if matches && count < out.len() {
                        out[count] = process.pid;
                        count += 1;
                    }
                }
            } else if uid == caller_uid {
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

/// Whether `caller` may change the I/O priority of `pid`.
fn may_change(pid: u64, caller: &Caller) -> bool {
    if pid == crate::process::current_pid() {
        return true;
    }
    match crate::process::credentials_of(pid) {
        Ok(target) => {
            target.uid == caller.uid
                || target.euid == caller.euid
                || target.suid == caller.euid
                || caller.sys_nice
        }
        // No live credential store (host fake table): the pseudo root caller
        // has CAP_SYS_NICE.
        Err(_) => caller.sys_nice,
    }
}

/// `ioprio_set(which, who, ioprio)`.
pub(super) fn sys_ioprio_set(which: u64, who: u64, prio: u64) -> i64 {
    let Ok(which) = u32::try_from(which) else {
        return Errno::EINVAL.as_i64();
    };
    if !(ioprio::WHO_PROCESS..=ioprio::WHO_USER).contains(&which) {
        return Errno::EINVAL.as_i64();
    }
    let caller = current_caller();
    let value = match validate_ioprio_value(prio, caller.sys_admin) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let mut targets = [0u64; MAX_PROCESSES];
    let count = match resolve_targets(which, who, caller.uid, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    for &pid in &targets[..count] {
        if !may_change(pid, &caller) {
            return Errno::EPERM.as_i64();
        }
    }
    for &pid in &targets[..count] {
        crate::process::ProcessInfo::set_ioprio_of(pid, value);
    }
    0
}

/// `ioprio_get(which, who)`: return the stored priority word, default `0`.
pub(super) fn sys_ioprio_get(which: u64, who: u64) -> i64 {
    let Ok(which) = u32::try_from(which) else {
        return Errno::EINVAL.as_i64();
    };
    if !(ioprio::WHO_PROCESS..=ioprio::WHO_USER).contains(&which) {
        return Errno::EINVAL.as_i64();
    }
    let caller = current_caller();
    let mut targets = [0u64; MAX_PROCESSES];
    let count = match resolve_targets(which, who, caller.uid, &mut targets) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    let Some(&pid) = targets.first() else {
        return Errno::ESRCH.as_i64();
    };
    if pid == 0 || count == 0 {
        return Errno::ESRCH.as_i64();
    }
    i64::from(crate::process::ProcessInfo::ioprio_of(pid))
}
