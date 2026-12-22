//! `seccomp(2)` and dispatcher enforcement of classic BPF filters.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_ADMIN;
use kernel_abi::seccomp::{
    BPF_MAXINSNS, SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_NEW_LISTENER,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
    SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRAP, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT, SockFilter, SockFprog,
};

use crate::process::SeccompResult;

use super::user::{read_user, user_slice};

fn current_instruction_pointer() -> u64 {
    kernel_core::arch::x86_64::syscall::current_frame()
        .and_then(kernel_core::arch::x86_64::syscall::read_frame)
        .map_or(0, |frame| frame.rip)
}

fn can_install() -> bool {
    crate::process::no_new_privs()
        || crate::process::current_credentials_or_root().has_cap_effective(CAP_SYS_ADMIN)
}

/// Evaluate the installed filters before dispatching a syscall.
///
/// Returns `Some(value)` when the filter stack doesn't allow the call to run.
pub(crate) fn enforce(
    number: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> Option<i64> {
    let result = crate::process::seccomp_evaluate(
        number as i32,
        [a1, a2, a3, a4, a5, a6],
        current_instruction_pointer(),
    );
    match result {
        SeccompResult::Allow | SeccompResult::Log => None,
        SeccompResult::Errno(errno) => Some(-i64::from(errno)),
        SeccompResult::Trap => {
            crate::process::seccomp_queue_sigsys(result);
            Some(Errno::ENOSYS.as_i64())
        }
        SeccompResult::KillThread => {
            crate::process::seccomp_queue_sigsys(result);
            Some(Errno::ENOSYS.as_i64())
        }
        SeccompResult::KillProcess => {
            crate::process::seccomp_queue_sigsys(result);
            Some(Errno::ENOSYS.as_i64())
        }
    }
}

fn supported_action(action: u32) -> bool {
    matches!(
        action & SECCOMP_RET_ACTION_FULL,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

fn parse_program(program: SockFprog) -> Result<Vec<SockFilter>, Errno> {
    let len = usize::from(program.len);
    if len == 0 || len > BPF_MAXINSNS {
        return Err(Errno::EINVAL);
    }
    if program.filter == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes_len = len.checked_mul(8).ok_or(Errno::EINVAL)?;
    let bytes = user_slice(program.filter, bytes_len).ok_or(Errno::EFAULT)?;
    let mut filter = Vec::new();
    filter.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    for chunk in bytes.as_chunks::<8>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        let k = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        filter.push(SockFilter {
            code,
            jt: chunk[2],
            jf: chunk[3],
            k,
        });
    }
    Ok(filter)
}

/// `seccomp(operation, flags, args)`.
pub(super) fn sys_seccomp(operation: u64, flags: u64, args_ptr: u64) -> i64 {
    let Ok(operation) = u32::try_from(operation) else {
        return Errno::EINVAL.as_i64();
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    match operation {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            if !can_install() {
                return Errno::EACCES.as_i64();
            }
            match crate::process::seccomp_install_strict() {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        SECCOMP_SET_MODE_FILTER => {
            let known = SECCOMP_FILTER_FLAG_TSYNC
                | SECCOMP_FILTER_FLAG_LOG
                | SECCOMP_FILTER_FLAG_SPEC_ALLOW
                | SECCOMP_FILTER_FLAG_NEW_LISTENER
                | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
            if flags & !known != 0 {
                return Errno::EINVAL.as_i64();
            }
            if flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 {
                return Errno::EOPNOTSUPP.as_i64();
            }
            if flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0
                && flags & SECCOMP_FILTER_FLAG_TSYNC == 0
            {
                return Errno::EINVAL.as_i64();
            }
            if !can_install() {
                return Errno::EACCES.as_i64();
            }
            if args_ptr == 0 {
                return Errno::EFAULT.as_i64();
            }
            let program = match read_user::<SockFprog>(args_ptr) {
                Ok(program) => program,
                Err(errno) => return errno.as_i64(),
            };
            let filter = match parse_program(program) {
                Ok(filter) => filter,
                Err(errno) => return errno.as_i64(),
            };
            if let Err(error) = crate::process::seccomp_verify_filter(&filter) {
                return error.as_errno().as_i64();
            }
            let tsync = flags & SECCOMP_FILTER_FLAG_TSYNC != 0;
            match crate::process::seccomp_install_filter(filter, tsync) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            if args_ptr == 0 {
                return Errno::EFAULT.as_i64();
            }
            let action = match read_user::<u32>(args_ptr) {
                Ok(action) => action,
                Err(errno) => return errno.as_i64(),
            };
            if supported_action(action) {
                0
            } else {
                Errno::EOPNOTSUPP.as_i64()
            }
        }
        SECCOMP_GET_NOTIF_SIZES => {
            if flags != 0 {
                return Errno::EINVAL.as_i64();
            }
            // User notifications are not implemented; report honestly.
            Errno::EOPNOTSUPP.as_i64()
        }
        _ => Errno::EINVAL.as_i64(),
    }
}
