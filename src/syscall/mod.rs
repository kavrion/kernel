//! Syscall dispatcher.
//!
//! The native `syscall`/`iretq` entry and the legacy `int 0x80` bridge live in
//! `kernel-core`; both call [`dispatch`] with the raw register values. The ABI
//! is the Linux x86_64 one: number in `rax`, arguments in `rdi`, `rsi`, `rdx`,
//! `r10`, `r8` and `r9`, result in `rax` and `-errno` on failure.
//!
//! `fork`, `wait4` and `exit` maintain the process table; the syscall exit
//! hook and the timer hook switch tasks around this dispatcher.

mod caps;
mod clone3;
mod close_range;
mod compat;
mod cred;
mod fchdir;
mod flock;
mod fs;
mod fs_extra;
mod futex;
mod inotify;
mod io;
mod ioprio;
mod misc;
mod misc_extra;
pub(crate) use misc::{is_subreaper_pid, pdeathsig_for_pid};
mod mm;
mod mount_api;
mod namespace;
mod net;
mod poll;
mod process;
mod quota;
mod seccomp;
pub(crate) mod select;
mod signal;
mod splice;
mod syslog;
pub(crate) mod sysvipc;
mod time;
pub(crate) mod user;
mod vector;
mod xattr;

#[cfg(test)]
mod f6_epoll_tests;
#[cfg(test)]
mod f6_tests;
#[cfg(test)]
mod signal_tests;
#[cfg(test)]
mod tests;

pub use fs::{stat_to_abi, statx_to_abi};
pub(crate) use io::{ConsoleReadOutcome, console_has_input, console_read, console_try_read};
pub(crate) use poll::{poll_scan_for, poll_timerfd_deadline_for, write_epoll_events_for};
pub(crate) use user::{user_slice, user_slice_for, user_slice_mut, user_slice_mut_for};

use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::syscall::nr;
use kernel_abi::types::at;
#[cfg(not(test))]
use kernel_core::console::Console;

use caps::{sys_capget, sys_capset};
use clone3::sys_clone3;
use close_range::sys_close_range;
use compat::{
    sys_kcmp, sys_sched_get_priority_max, sys_sched_get_priority_min, sys_sched_getparam,
    sys_sched_getscheduler, sys_sched_setparam, sys_sched_setscheduler,
};
use cred::{
    sys_getgroups, sys_getresgid, sys_getresuid, sys_setfsgid, sys_setfsuid, sys_setgid,
    sys_setgroups, sys_setregid, sys_setresgid, sys_setresuid, sys_setreuid, sys_setuid,
};
use fchdir::sys_fchdir;
use flock::sys_flock;
use fs::{
    sys_access, sys_chdir, sys_chmod, sys_chown, sys_chroot, sys_close, sys_creat, sys_dup,
    sys_dup2, sys_dup3, sys_faccessat, sys_faccessat2, sys_fallocate, sys_fchmod, sys_fchmodat,
    sys_fchmodat2, sys_fchown, sys_fchownat, sys_fcntl, sys_fstat, sys_fstatfs, sys_fsync,
    sys_ftruncate, sys_getcwd, sys_getdents, sys_getdents64, sys_lchown, sys_linkat, sys_lstat,
    sys_mkdir, sys_mkdirat, sys_mknod, sys_mknodat, sys_mount, sys_newfstatat, sys_openat,
    sys_pivot_root, sys_preadv, sys_pwrite64, sys_pwritev, sys_readlink, sys_readlinkat,
    sys_rename, sys_renameat, sys_renameat2, sys_rmdir, sys_stat, sys_statfs, sys_statx,
    sys_symlinkat, sys_sync, sys_syncfs, sys_truncate, sys_umount2, sys_unlink, sys_unlinkat,
    sys_utimensat,
};
use fs_extra::{sys_copy_file_range, sys_fadvise64, sys_openat2, sys_setxattrat};
use futex::{sys_futex, sys_get_robust_list, sys_set_robust_list};
use inotify::{sys_inotify_add_watch, sys_inotify_init, sys_inotify_init1, sys_inotify_rm_watch};
use io::{
    sys_ioctl, sys_lseek, sys_pipe, sys_pipe2, sys_pread64, sys_read, sys_sendfile, sys_write,
};
use ioprio::{sys_ioprio_get, sys_ioprio_set};
use misc::{
    sys_arch_prctl, sys_eventfd, sys_eventfd2, sys_getrandom, sys_keyctl, sys_memfd_create,
    sys_prctl, sys_reboot, sys_sysinfo, sys_uname,
};
use misc_extra::{
    sys_add_key, sys_bpf, sys_get_mempolicy, sys_ioperm, sys_name_to_handle_at, sys_rseq,
};
use mm::{
    sys_brk, sys_madvise, sys_mincore, sys_mmap, sys_mprotect, sys_mremap, sys_msync, sys_munmap,
};
use mount_api::{
    sys_fsconfig, sys_fsmount, sys_fsopen, sys_fspick, sys_mount_setattr, sys_move_mount,
    sys_open_tree,
};
use namespace::{sys_setdomainname, sys_sethostname, sys_setns, sys_unshare};
use net::{
    sys_accept, sys_bind, sys_connect, sys_getpeername, sys_getsockname, sys_getsockopt,
    sys_listen, sys_recvfrom, sys_recvmsg, sys_sendmmsg, sys_sendmsg, sys_sendto, sys_setsockopt,
    sys_shutdown, sys_socket, sys_socketpair,
};
use poll::{
    sys_epoll_create, sys_epoll_create1, sys_epoll_ctl, sys_epoll_pwait, sys_epoll_pwait2,
    sys_epoll_wait, sys_poll, sys_ppoll,
};
pub(crate) use process::inherit_priority;
use process::{
    sys_clone, sys_execve, sys_fork, sys_getpriority, sys_getrlimit, sys_pidfd_open,
    sys_pidfd_send_signal, sys_prlimit64, sys_sched_getaffinity, sys_set_tid_address,
    sys_setpriority, sys_umask, sys_vhangup, sys_wait4, sys_waitid,
};
use quota::sys_quotactl_fd;
use seccomp::{enforce as seccomp_enforce, sys_seccomp};
use select::{sys_pselect6, sys_select};
use signal::{
    sys_kill, sys_rt_sigaction, sys_rt_sigpending, sys_rt_sigprocmask, sys_rt_sigqueueinfo,
    sys_rt_sigreturn, sys_rt_sigsuspend, sys_rt_sigtimedwait, sys_rt_tgsigqueueinfo,
    sys_sigaltstack, sys_signalfd4, sys_tgkill,
};
use splice::sys_splice;
use syslog::sys_syslog;
use sysvipc::{
    sys_msgctl, sys_msgget, sys_msgrcv, sys_msgsnd, sys_semctl, sys_semget, sys_semop,
    sys_semtimedop,
};
pub(crate) use time::{
    ALARM_SLOTS, calibrated_nanos_per_tick, next_alarm_deadline, take_expired_timers,
    tick_deadline_for, timespec_to_nanos,
};
use time::{
    sys_alarm, sys_clock_getres, sys_clock_gettime, sys_clock_nanosleep, sys_getitimer,
    sys_getrusage, sys_gettimeofday, sys_nanosleep, sys_setitimer, sys_settimeofday, sys_time,
    sys_timer_create, sys_timer_delete, sys_timer_getoverrun, sys_timer_gettime, sys_timer_settime,
    sys_timerfd_create, sys_timerfd_gettime, sys_timerfd_settime,
};
use vector::{sys_readv, sys_writev};
use xattr::{
    sys_fgetxattr, sys_flistxattr, sys_fremovexattr, sys_fsetxattr, sys_getxattr, sys_lgetxattr,
    sys_listxattr, sys_llistxattr, sys_lremovexattr, sys_lsetxattr, sys_removexattr, sys_setxattr,
};

/// Maximum number of `argv` entries accepted by `execve`.
///
/// Linux does not cap the entry count at a few hundred: the byte budget is
/// the real limit. 4096 entries leave room for shell globs, build tools and
/// JetBrains/Electron launchers while the stack builder still enforces the
/// byte budget and reports `E2BIG` when the frame does not fit.
const MAX_EXEC_ARGS: usize = 4096;
/// Maximum number of `envp` entries accepted by `execve`.
const MAX_EXEC_ENVP: usize = 4096;
/// Maximum length of one `argv`/`envp` string (excluding the NUL).
///
/// Linux `MAX_ARG_STRLEN` is 32 pages = 128 KiB; long `-D` flags and script
/// arguments from compilers and launchers rely on it.
const MAX_EXEC_STRING: usize = 128 * 1024;
/// Total byte budget for `argv`/`envp` strings and pointers (Linux `ARG_MAX`,
/// 2 MiB). The initial stack builder enforces its own frame limit; this
/// constant documents the ABI budget used by callers and tests.
const MAX_EXEC_TOTAL: usize = 2 * 1024 * 1024;

const _: () = assert!(MAX_EXEC_ARGS >= 4096);
const _: () = assert!(MAX_EXEC_ENVP >= MAX_EXEC_ARGS);
const _: () = assert!(MAX_EXEC_STRING == 128 * 1024);
const _: () = assert!(MAX_EXEC_TOTAL == 2 * 1024 * 1024);
/// Syscall numbers covered by the one-shot `ENOSYS` log (8 * 64 = 512).
const ENOSYS_SLOTS: usize = 8;

/// `arch_prctl` operation codes (Linux x86_64).
const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;

/// `prctl` options answered with a success no-op or a fixed query value.
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
/// `PR_GET_NO_NEW_PRIVS`: report whether the irreversible flag is set.
const PR_GET_NO_NEW_PRIVS: u64 = 39;

/// Linux x86_64 syscall numbers missing from `kernel-abi::syscall::nr`.
const SYS_GETPRIORITY: u64 = 140;
const SYS_SETPRIORITY: u64 = 141;
const SYS_VHANGUP: u64 = 153;

/// Read a per-process resource limit maintained by the syscall layer.
///
/// The `prlimit64` implementation lives in `syscall::process`; process and
/// descriptor enforcement hooks use this accessor so a limit lowered by
/// `prlimit64` takes effect on `mmap`, `brk`, `fork` and `fd` allocation.
pub(crate) fn limit_of_pid_for_enforcement(
    pid: u64,
    resource: u64,
) -> Option<kernel_abi::structs::Rlimit> {
    process::limit_of_pid(pid, resource).ok()
}

/// Maximum number of entries accepted by `readv`/`writev` (Linux `UIO_MAXIOV`).
const MAX_IOV_COUNT: u64 = 1024;
/// Maximum number of bytes copied by one `sendfile` call (1 MiB).
const SENDFILE_MAX: u64 = 1024 * 1024;
/// Kernel staging buffer size used by `sendfile`.
const SENDFILE_CHUNK: usize = 4096;
/// Size of `struct iovec` on x86_64.
const IOVEC_SIZE: u64 = 16;
/// Size of `struct sigaction` on x86_64.
const SIGACTION_SIZE: usize = 32;
/// `sigset_t` size accepted by the `rt_sig*` calls (kernel x86_64 ABI).
const KERNEL_SIGSET_SIZE: u64 = 8;
/// `clone` flag bits used to classify a call as a plain fork or a thread.
const CLONE_VM: u64 = 0x0000_0100;
#[cfg(test)]
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_THREAD: u64 = 0x0001_0000;

/// Limits of the `poll` family (Linux x86_64).
const MAX_POLL_FDS: u64 = 1024;
/// Size of `struct pollfd` on x86_64.
const POLLFD_SIZE: usize = 8;

/// `fcntl` commands with a modelled answer.
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_ADD_SEALS: u64 = 1033;
const F_GET_SEALS: u64 = 1034;

/// `prctl` options accepted as success no-ops.
const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_CHILD_SUBREAPER: u64 = 36;

/// Console `ioctl` requests.
const TCGETS: u64 = 0x5401;
const TCGETS2: u64 = 0x802c_542a;
const TCSETS2: u64 = 0x402c_542b;
const TCSETSW2: u64 = 0x402c_542c;
const TCSETSF2: u64 = 0x402c_542d;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TIOCGPGRP: u64 = 0x540f;
const TIOCSPGRP: u64 = 0x5410;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCNOTTY: u64 = 0x5422;
const TIOCSCTTY: u64 = 0x540e;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;

/// Nominal frequency of the LAPIC tick counter used by the clock syscalls.
///
/// The timer is not calibrated, so this value only produces plausible,
/// ever-increasing timestamps. It must not be used for realtime deadlines.
pub const TIMER_TICKS_PER_SEC: u64 = 100;
/// Fallback realtime epoch: 2026-01-01T00:00:00Z.
///
/// The boot path installs the epoch read from the CMOS RTC through
/// [`kernel_core::time::set_realtime_epoch`]; this constant remains the
/// documented value when the RTC is missing or invalid.
pub const REALTIME_EPOCH: i64 = kernel_core::time::FALLBACK_REALTIME_EPOCH;
/// Nominal `clock_getres` resolution: one millisecond.
const CLOCK_RESOLUTION_NS: i64 = 1_000_000;

/// `mmap` flag bits (Linux x86_64).
#[cfg(test)]
const MAP_SHARED: u64 = 0x01;
#[cfg(test)]
const MAP_PRIVATE: u64 = 0x02;
#[cfg(test)]
const MAP_FIXED: u64 = 0x10;
#[cfg(test)]
const MAP_ANONYMOUS: u64 = 0x20;

/// One bit per syscall number already reported as unimplemented.
static ENOSYS_SEEN: [AtomicU64; ENOSYS_SLOTS] = [const { AtomicU64::new(0) }; ENOSYS_SLOTS];

/// Dispatch a syscall by number and account its kernel execution time.
///
/// Arguments arrive raw and each implementation decodes the ones it needs.
/// Once the real process table exists, the elapsed monotonic time between
/// entry and return is charged to the caller's `stime`; blocking syscalls
/// return immediately after installing their pending entry, so sleeping does
/// not inflate system time.
pub fn dispatch(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    if !crate::process::process_table_ready() {
        return dispatch_inner(number, a1, a2, a3, a4, a5, a6);
    }
    let started = kernel_core::arch::monotonic_nanos();
    let result = dispatch_inner(number, a1, a2, a3, a4, a5, a6);
    let elapsed = kernel_core::arch::monotonic_nanos().saturating_sub(started);
    if elapsed != 0 {
        crate::process::account_system_nanos(elapsed);
    }
    if result == Errno::ENOMEM.as_i64() {
        #[cfg(not(test))]
        {
            static LOG_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            if LOG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 96 {
                log_enomem(number, a1, a2, a3, a4);
            }
        }
        #[cfg(test)]
        log_enomem(number, a1, a2, a3, a4);
    }
    result
}

#[cfg(not(test))]
fn log_enomem(number: u64, a1: u64, a2: u64, a3: u64, a4: u64) {
    use kernel_core::console::Console;

    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: ENOMEM nr=");
    console.write_u64(number);
    console.write_str(" a1=");
    console.write_hex(a1);
    console.write_str(" a2=");
    console.write_hex(a2);
    console.write_str(" a3=");
    console.write_hex(a3);
    console.write_str(" a4=");
    console.write_hex(a4);
    console.write_str("\n");
}

#[cfg(test)]
fn log_enomem(_number: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64) {}

fn dispatch_inner(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    if let Some(result) = seccomp_enforce(number, a1, a2, a3, a4, a5, a6) {
        return result;
    }
    match number {
        nr::READ => sys_read(a1, a2, a3),
        nr::WRITE => sys_write(a1, a2, a3),
        nr::PREAD64 => sys_pread64(a1, a2, a3, a4),
        nr::PWRITE64 => sys_pwrite64(a1, a2, a3, a4),
        nr::POLL => sys_poll(a1, a2, a3),
        nr::SELECT => sys_select(a1, a2, a3, a4, a5),
        nr::PSELECT6 => sys_pselect6(a1, a2, a3, a4, a5, a6),
        nr::PPOLL => sys_ppoll(a1, a2, a3, a4),
        nr::EPOLL_CREATE => sys_epoll_create(a1),
        nr::EPOLL_CREATE1 => sys_epoll_create1(a1),
        nr::EPOLL_CTL => sys_epoll_ctl(a1, a2, a3, a4),
        nr::EPOLL_WAIT => sys_epoll_wait(a1, a2, a3, a4),
        nr::EPOLL_PWAIT => sys_epoll_pwait(a1, a2, a3, a4, a5, a6),
        nr::EPOLL_PWAIT2 => sys_epoll_pwait2(a1, a2, a3, a4, a5, a6),
        nr::READV => sys_readv(a1, a2, a3),
        nr::WRITEV => sys_writev(a1, a2, a3),
        nr::PREADV => sys_preadv(a1, a2, a3, a4),
        nr::PWRITEV => sys_pwritev(a1, a2, a3, a4),
        nr::OPEN => sys_openat(at::FDCWD as i64, a1, a2, a3),
        nr::CREAT => sys_creat(a1, a2),
        nr::OPENAT => sys_openat(a1 as i64, a2, a3, a4),
        nr::OPENAT2 => sys_openat2(a1, a2, a3, a4),
        nr::CLOSE => sys_close(a1),
        nr::CLOSE_RANGE => sys_close_range(a1, a2, a3),
        nr::DUP => sys_dup(a1),
        nr::DUP2 => sys_dup2(a1, a2),
        nr::DUP3 => sys_dup3(a1, a2, a3),
        nr::STAT => sys_stat(a1, a2),
        nr::LSTAT => sys_lstat(a1, a2),
        nr::FSTAT => sys_fstat(a1, a2),
        nr::STATFS => sys_statfs(a1, a2),
        nr::FSTATFS => sys_fstatfs(a1, a2),
        nr::ACCESS => sys_access(a1, a2),
        nr::LSEEK => sys_lseek(a1, a2, a3),
        nr::NANOSLEEP => sys_nanosleep(a1, a2),
        nr::GETTIMEOFDAY => sys_gettimeofday(a1),
        nr::GETRUSAGE => sys_getrusage(a1, a2),
        nr::SYSLOG => sys_syslog(a1, a2, a3),
        nr::SETTIMEOFDAY => sys_settimeofday(a1, a2),
        nr::TIME => sys_time(a1),
        nr::FADVISE64 => sys_fadvise64(a1, a2, a3, a4),
        nr::COPY_FILE_RANGE => sys_copy_file_range(a1, a2, a3, a4, a5, a6),
        nr::ADD_KEY => sys_add_key(a1, a2, a3, a4, a5),
        nr::NAME_TO_HANDLE_AT => sys_name_to_handle_at(a1, a2, a3, a4, a5),
        nr::BPF => sys_bpf(a1, a2, a3),
        nr::RSEQ => sys_rseq(a1, a2, a3, a4),
        nr::CLOCK_GETTIME => sys_clock_gettime(a1, a2),
        nr::CLOCK_GETRES => sys_clock_getres(a1, a2),
        nr::CLOCK_NANOSLEEP => sys_clock_nanosleep(a1, a2, a3, a4),
        nr::GETITIMER => sys_getitimer(a1, a2),
        nr::ALARM => sys_alarm(a1),
        nr::SETITIMER => sys_setitimer(a1, a2, a3),
        SYS_GETPRIORITY => sys_getpriority(a1, a2),
        SYS_SETPRIORITY => sys_setpriority(a1, a2, a3),
        SYS_VHANGUP => sys_vhangup(),
        nr::KEYCTL => sys_keyctl(a1, a2, a3, a4, a5),
        nr::SECCOMP => sys_seccomp(a1, a2, a3),
        nr::IOPRIO_SET => sys_ioprio_set(a1, a2, a3),
        nr::IOPRIO_GET => sys_ioprio_get(a1, a2),
        nr::NEWFSTATAT => sys_newfstatat(a1, a2, a3, a4),
        nr::STATX => sys_statx(a1, a2, a3, a4, a5),
        nr::FACCESSAT => sys_faccessat(a1, a2, a3),
        nr::FACCESSAT2 => sys_faccessat2(a1, a2, a3, a4),
        nr::READLINK => sys_readlink(a1, a2, a3),
        nr::READLINKAT => sys_readlinkat(a1, a2, a3, a4),
        nr::MMAP => sys_mmap(a1, a2, a3, a4, a5, a6),
        nr::MADVISE => sys_madvise(a1, a2, a3),
        nr::MINCORE => sys_mincore(a1, a2, a3),
        nr::MPROTECT => sys_mprotect(a1, a2, a3),
        nr::MUNMAP => sys_munmap(a1, a2),
        nr::MREMAP => sys_mremap(a1, a2, a3, a4, a5),
        nr::MSYNC => sys_msync(a1, a2, a3),
        nr::BRK => sys_brk(a1),
        nr::GETDENTS => sys_getdents(a1, a2, a3),
        nr::GETDENTS64 => sys_getdents64(a1, a2, a3),
        nr::IOCTL => sys_ioctl(a1, a2, a3),
        nr::FCNTL => sys_fcntl(a1, a2, a3),
        nr::SEMGET => sys_semget(a1, a2, a3),
        nr::SEMOP => sys_semop(a1, a2, a3),
        nr::SEMCTL => sys_semctl(a1, a2, a3, a4),
        nr::SEMTIMEDOP => sys_semtimedop(a1, a2, a3, a4),
        nr::MSGGET => sys_msgget(a1, a2),
        nr::MSGSND => sys_msgsnd(a1, a2, a3, a4),
        nr::MSGRCV => sys_msgrcv(a1, a2, a3, a4, a5),
        nr::MSGCTL => sys_msgctl(a1, a2, a3),
        nr::GETPID => crate::process::current_tgid() as i64,
        nr::GETTID => crate::process::current_pid() as i64,
        nr::GETPPID => crate::process::current_ppid() as i64,
        nr::GETUID => crate::process::current_uid().unwrap_or(0) as i64,
        nr::GETEUID => crate::process::current_euid().unwrap_or(0) as i64,
        nr::GETGID => crate::process::current_gid().unwrap_or(0) as i64,
        nr::GETEGID => crate::process::current_egid().unwrap_or(0) as i64,
        nr::GETRESUID => sys_getresuid(a1, a2, a3),
        nr::GETRESGID => sys_getresgid(a1, a2, a3),
        nr::SETUID => sys_setuid(a1),
        nr::SETGID => sys_setgid(a1),
        nr::SETREUID => sys_setreuid(a1, a2),
        nr::SETREGID => sys_setregid(a1, a2),
        nr::SETRESUID => sys_setresuid(a1, a2, a3),
        nr::SETRESGID => sys_setresgid(a1, a2, a3),
        nr::SETGROUPS => sys_setgroups(a1, a2),
        nr::GETGROUPS => sys_getgroups(a1, a2),
        nr::SETFSUID => sys_setfsuid(a1),
        nr::SETFSGID => sys_setfsgid(a1),
        nr::CAPGET => sys_capget(a1, a2),
        nr::CAPSET => sys_capset(a1, a2),
        nr::SENDFILE => sys_sendfile(a1, a2, a3, a4),
        nr::SPLICE => sys_splice(a1, a2, a3, a4, a5, a6),
        nr::SOCKET => sys_socket(a1, a2, a3),
        nr::CONNECT => sys_connect(a1, a2, a3),
        nr::ACCEPT => sys_accept(a1, a2, a3, 0),
        nr::ACCEPT4 => sys_accept(a1, a2, a3, a4),
        nr::SENDTO => sys_sendto(a1, a2, a3, a4, a5, a6),
        nr::RECVFROM => sys_recvfrom(a1, a2, a3, a4, a5, a6),
        nr::SENDMSG => sys_sendmsg(a1, a2, a3),
        nr::RECVMSG => sys_recvmsg(a1, a2, a3),
        nr::SENDMMSG => sys_sendmmsg(a1, a2, a3, a4),
        nr::SHUTDOWN => sys_shutdown(a1, a2),
        nr::BIND => sys_bind(a1, a2, a3),
        nr::SETSOCKOPT => sys_setsockopt(a1, a2, a3, a4, a5),
        nr::GETSOCKOPT => sys_getsockopt(a1, a2, a3, a4, a5),
        nr::LISTEN => sys_listen(a1, a2),
        nr::GETSOCKNAME => sys_getsockname(a1, a2, a3),
        nr::GETPEERNAME => sys_getpeername(a1, a2, a3),
        nr::SOCKETPAIR => sys_socketpair(a1, a2, a3, a4),
        nr::MOUNT => sys_mount(a1, a2, a3, a4, a5),
        nr::UMOUNT2 => sys_umount2(a1, a2),
        nr::OPEN_TREE => sys_open_tree(a1, a2, a3),
        nr::MOVE_MOUNT => sys_move_mount(a1, a2, a3, a4, a5),
        nr::FSOPEN => sys_fsopen(a1, a2),
        nr::FSCONFIG => sys_fsconfig(a1, a2, a3, a4, a5),
        nr::FSMOUNT => sys_fsmount(a1, a2, a3),
        nr::FSPICK => sys_fspick(a1, a2, a3),
        nr::MOUNT_SETATTR => sys_mount_setattr(a1, a2, a3, a4, a5),
        nr::QUOTACTL_FD => sys_quotactl_fd(a1, a2, a3, a4),
        nr::UNSHARE => sys_unshare(a1),
        nr::SETNS => sys_setns(a1, a2),
        nr::UNLINK => sys_unlink(a1),
        nr::UNLINKAT => sys_unlinkat(a1, a2, a3),
        nr::MKDIR => sys_mkdir(a1, a2),
        nr::MKDIRAT => sys_mkdirat(a1, a2, a3),
        nr::REBOOT => sys_reboot(a1, a2, a3, a4),
        nr::MKNOD => sys_mknod(a1, a2, a3),
        nr::MKNODAT => sys_mknodat(a1, a2, a3, a4),
        nr::RMDIR => sys_rmdir(a1),
        nr::SYMLINK => sys_symlinkat(a1, at::FDCWD as i64 as u64, a2),
        nr::SYMLINKAT => sys_symlinkat(a1, a2, a3),
        nr::LINK => sys_linkat(at::FDCWD as i64 as u64, a1, at::FDCWD as i64 as u64, a2, 0),
        nr::LINKAT => sys_linkat(a1, a2, a3, a4, a5),
        nr::RENAME => sys_rename(a1, a2),
        nr::RENAMEAT => sys_renameat(a1, a2, a3, a4),
        nr::RENAMEAT2 => sys_renameat2(a1, a2, a3, a4, a5),
        nr::CHMOD => sys_chmod(a1, a2),
        nr::FCHMOD => sys_fchmod(a1, a2),
        nr::FCHMODAT => sys_fchmodat(a1, a2, a3),
        nr::FCHMODAT2 => sys_fchmodat2(a1, a2, a3, a4),
        nr::CHOWN => sys_chown(a1, a2, a3),
        nr::LCHOWN => sys_lchown(a1, a2, a3),
        nr::FCHOWN => sys_fchown(a1, a2, a3),
        nr::FCHOWNAT => sys_fchownat(a1, a2, a3, a4, a5),
        nr::FSYNC | nr::FDATASYNC => sys_fsync(a1),
        nr::TRUNCATE => sys_truncate(a1, a2),
        nr::FTRUNCATE => sys_ftruncate(a1, a2),
        nr::FALLOCATE => sys_fallocate(a1, a2, a3, a4),
        nr::SYNC => sys_sync(),
        nr::SYNC_FS => sys_syncfs(a1),
        nr::UTIMENSAT => sys_utimensat(a1, a2, a3, a4),
        nr::SETXATTR => sys_setxattr(a1, a2, a3, a4, a5),
        nr::SETXATTRAT => sys_setxattrat(a1, a2, a3, a4, a5, a6),
        nr::LSETXATTR => sys_lsetxattr(a1, a2, a3, a4, a5),
        nr::FSETXATTR => sys_fsetxattr(a1, a2, a3, a4, a5),
        nr::GETXATTR => sys_getxattr(a1, a2, a3, a4),
        nr::LGETXATTR => sys_lgetxattr(a1, a2, a3, a4),
        nr::FGETXATTR => sys_fgetxattr(a1, a2, a3, a4),
        nr::LISTXATTR => sys_listxattr(a1, a2, a3),
        nr::LLISTXATTR => sys_llistxattr(a1, a2, a3),
        nr::FLISTXATTR => sys_flistxattr(a1, a2, a3),
        nr::REMOVEXATTR => sys_removexattr(a1, a2),
        nr::LREMOVEXATTR => sys_lremovexattr(a1, a2),
        nr::FREMOVEXATTR => sys_fremovexattr(a1, a2),
        nr::UNAME => sys_uname(a1),
        nr::SETHOSTNAME => sys_sethostname(a1, a2),
        nr::SETDOMAINNAME => sys_setdomainname(a1, a2),
        nr::SYSINFO => sys_sysinfo(a1),
        nr::PRCTL => sys_prctl(a1, a2, a3, a4, a5),
        nr::ARCH_PRCTL => sys_arch_prctl(a1, a2),
        nr::SET_TID_ADDRESS => sys_set_tid_address(a1),
        nr::SET_ROBUST_LIST => sys_set_robust_list(a1, a2),
        nr::GET_ROBUST_LIST => sys_get_robust_list(a1, a2, a3),
        nr::FLOCK => sys_flock(a1, a2),
        nr::FUTEX => sys_futex(a1, a2, a3, a4, a5, a6),
        nr::GETRANDOM => sys_getrandom(a1, a2, a3),
        nr::MEMFD_CREATE => sys_memfd_create(a1, a2),
        nr::GETCWD => sys_getcwd(a1, a2),
        nr::CHDIR => sys_chdir(a1),
        nr::FCHDIR => sys_fchdir(a1),
        nr::CHROOT => sys_chroot(a1),
        nr::PIVOT_ROOT => sys_pivot_root(a1, a2),
        nr::UMASK => sys_umask(a1),
        nr::GETRLIMIT => sys_getrlimit(a1, a2),
        nr::PRLIMIT64 => sys_prlimit64(a1, a2, a3, a4),
        nr::RT_SIGACTION => sys_rt_sigaction(a1, a2, a3, a4),
        nr::RT_SIGPROCMASK => sys_rt_sigprocmask(a1, a2, a3, a4),
        nr::RT_SIGPENDING => sys_rt_sigpending(a1),
        nr::RT_SIGTIMEDWAIT => sys_rt_sigtimedwait(a1, a2, a3, a4),
        nr::RT_SIGQUEUEINFO => sys_rt_sigqueueinfo(a1, a2, a3),
        nr::RT_TGSIGQUEUEINFO => sys_rt_tgsigqueueinfo(a1, a2, a3, a4),
        nr::RT_SIGSUSPEND => sys_rt_sigsuspend(a1, a2),
        nr::RT_SIGRETURN => sys_rt_sigreturn(),
        nr::SIGALTSTACK => sys_sigaltstack(a1, a2),
        nr::INOTIFY_INIT => sys_inotify_init(),
        nr::INOTIFY_INIT1 => sys_inotify_init1(a1),
        nr::INOTIFY_ADD_WATCH => sys_inotify_add_watch(a1, a2, a3),
        nr::INOTIFY_RM_WATCH => sys_inotify_rm_watch(a1, a2),
        nr::SIGNALFD => sys_signalfd4(a1, a2, a3, 0),
        nr::SIGNALFD4 => sys_signalfd4(a1, a2, a3, a4),
        nr::TIMER_CREATE => sys_timer_create(a1, a2, a3),
        nr::TIMER_SETTIME => sys_timer_settime(a1, a2, a3, a4),
        nr::TIMER_GETTIME => sys_timer_gettime(a1, a2),
        nr::TIMER_GETOVERRUN => sys_timer_getoverrun(a1),
        nr::TIMER_DELETE => sys_timer_delete(a1),
        nr::IOPERM => sys_ioperm(a1, a2, a3),
        nr::GET_MEMPOLICY => sys_get_mempolicy(a1, a2, a3, a4, a5),
        nr::TIMERFD_CREATE => sys_timerfd_create(a1, a2),
        nr::TIMERFD_SETTIME => sys_timerfd_settime(a1, a2, a3, a4),
        nr::TIMERFD_GETTIME => sys_timerfd_gettime(a1, a2),
        nr::KILL => sys_kill(a1, a2),
        nr::TGKILL => sys_tgkill(a1, a2, a3),
        nr::PIDFD_OPEN => sys_pidfd_open(a1, a2),
        nr::PIDFD_SEND_SIGNAL => sys_pidfd_send_signal(a1, a2, a3, a4),
        nr::GETPGRP => crate::process::current_pgid() as i64,
        nr::GETPGID => match crate::process::pgid_of(decode_pid(a1)) {
            Ok(pgid) => pgid as i64,
            Err(error) => error.as_errno().as_i64(),
        },
        nr::SETPGID => match crate::process::setpgid(decode_pid(a1), decode_pid(a2)) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        nr::SETSID => match crate::process::setsid() {
            Ok(sid) => sid as i64,
            Err(error) => error.as_errno().as_i64(),
        },
        nr::GETSID => match crate::process::sid_of(decode_pid(a1)) {
            Ok(sid) => sid as i64,
            Err(error) => error.as_errno().as_i64(),
        },
        nr::FORK | nr::VFORK => sys_fork(),
        nr::CLONE => sys_clone(a1, a2, a3, a4, a5),
        nr::CLONE3 => sys_clone3(a1, a2),
        nr::PIPE => sys_pipe(a1),
        nr::PIPE2 => sys_pipe2(a1, a2),
        nr::EVENTFD => sys_eventfd(a1),
        nr::EVENTFD2 => sys_eventfd2(a1, a2),
        nr::EXECVE => sys_execve(a1, a2, a3),
        nr::WAIT4 => sys_wait4(a1, a2, a3),
        nr::WAITID => sys_waitid(a1, a2, a3, a4, a5),
        nr::SCHED_YIELD => crate::process::yield_current(),
        nr::SCHED_GETAFFINITY => sys_sched_getaffinity(a1, a2, a3),
        nr::SCHED_SETPARAM => sys_sched_setparam(a1, a2),
        nr::SCHED_GETPARAM => sys_sched_getparam(a1, a2),
        nr::SCHED_SETSCHEDULER => sys_sched_setscheduler(a1, a2, a3),
        nr::SCHED_GETSCHEDULER => sys_sched_getscheduler(a1),
        nr::SCHED_GET_PRIORITY_MAX => sys_sched_get_priority_max(a1),
        nr::SCHED_GET_PRIORITY_MIN => sys_sched_get_priority_min(a1),
        nr::KCMP => sys_kcmp(a1, a2, a3, a4, a5),
        nr::EXIT => {
            crate::process::exit(a1 as i32);
            0
        }
        nr::EXIT_GROUP => {
            crate::process::exit_group(a1 as i32);
            0
        }
        _ => {
            log_enosys(number);
            Errno::ENOSYS.as_i64()
        }
    }
}

/// Decode a `pid_t`/`pgid_t` syscall argument (32-bit, sign-extended).
fn decode_pid(value: u64) -> i64 {
    i64::from(value as u32 as i32)
}

/// Report an unimplemented syscall once per number.
///
/// Numbers below 512 use the static bitmap; higher numbers are rare enough to
/// log on every call. The `ENOSYS` result itself is unchanged.
fn log_enosys(number: u64) {
    let index = (number / 64) as usize;
    if index < ENOSYS_SLOTS {
        let bit = 1u64 << (number % 64);
        if ENOSYS_SEEN[index].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
            write_enosys(number);
        }
    } else {
        write_enosys(number);
    }
}

fn write_enosys(number: u64) {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let console = &crate::console::EARLY_CONSOLE;
        console.write_str("kernel: enosys ");
        console.write_u64(number);
        console.write_str("\n");
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        // Host builds have no COM1; tests never touch the port.
        let _ = number;
    }
}
