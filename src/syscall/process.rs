//! Process lifecycle and identity syscalls.

use kernel_abi::Errno;
use kernel_fs::path::MAX_PATH_LEN;

use super::decode_pid;
use super::fs::resolve_user_path;
use super::user::{user_cstr, user_string_array};
use super::{CLONE_THREAD, CLONE_VFORK, CLONE_VM, MAX_EXEC_ARGS};

/// `fork`, `vfork` and the `clone` subset that behaves like a process fork.
pub(super) fn sys_fork() -> i64 {
    match crate::process::fork() {
        Ok(pid) => pid as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// True when `clone` flags describe a process, not a thread.
///
/// `CLONE_VM` or `CLONE_VFORK` without `CLONE_THREAD` shares nothing in this
/// kernel, so it is served by the regular copy-on-write-free fork. Threads and
/// plain `clone` calls stay `ENOSYS`.
pub(super) fn clone_is_fork(flags: u64) -> bool {
    flags & (CLONE_VM | CLONE_VFORK) != 0 && flags & CLONE_THREAD == 0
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
