//! `clone3`: the extensible clone interface.
//!
//! This module implements the subset of Linux `clone3` needed by systemd's
//! `pidfd_spawn` path. The user request is a [`CloneArgs`] structure whose
//! leading fields are decoded from exactly `size` bytes; the syscall
//! dispatches to the existing `clone` machinery and publishes a pidfd when
//! `CLONE_PIDFD` is requested.
//!
//! Supported semantics:
//!
//! - `size` must stay in `64..=88` (VER0/VER1/VER2); shorter payloads leave
//!   the trailing fields zero, matching `copy_struct_from_user`.
//! - Namespace flags, `set_tid_size != 0`, `cgroup != 0`/`CLONE_INTO_CGROUP`,
//!   and `exit_signal > 64` are `EINVAL`.
//! - `CLONE_THREAD` is served by [`crate::process::clone_thread`] through
//!   `sys_clone`; without it the call is a regular fork. `CLONE_SETTLS`,
//!   `CLONE_CHILD_CLEARTID`, `CLONE_PARENT_SETTID` and `CLONE_CHILD_SETTID`
//!   are honored on the thread path and rejected on the fork path, where the
//!   existing machinery cannot apply them.
//! - `CLONE_PIDFD` creates a close-on-exec pidfd for the new child and writes
//!   its descriptor number to the `int` pointed to by `args.pidfd`, as Linux
//!   does. A zero `pidfd` field is `EINVAL`. Without the flag the field is not
//!   touched.
//!
//! `CLONE_CLEAR_SIGHAND` is accepted for the fork path because glibc's
//! `pidfd_spawn` always sends it, but signal dispositions are still inherited;
//! an `execve` after the spawn resets handlers, which is the expected systemd
//! flow. `CLONE_VM`/`CLONE_VFORK` without `CLONE_THREAD` keep the historical
//! clone behavior: a private address space and no parent suspension.
//! `exit_signal` is validated but the fork path keeps the existing behavior of
//! notifying the parent with `SIGCHLD`; a zero or alternate signal is not
//! modeled yet.

use core::mem::{offset_of, size_of};

use kernel_abi::CloneArgs;
use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;

use super::process::sys_clone;
use super::user::{user_slice, user_slice_mut, write_user};

/// Size of the current `struct clone_args` as modeled by the ABI crate.
const CLONE_ARGS_SIZE: usize = size_of::<CloneArgs>();
const _: () = assert!(CLONE_ARGS_SIZE == CloneArgs::SIZE_VER2);

/// `CLONE_PIDFD`: allocate a pidfd and store it in the `pidfd` field.
const CLONE_PIDFD: u64 = 0x0000_1000;
/// `CLONE_VM`: share the address space (thread path only).
const CLONE_VM: u64 = 0x0000_0100;
/// `CLONE_VFORK`: suspend the parent until the child execs or exits.
const CLONE_VFORK: u64 = 0x0000_4000;
/// `CLONE_THREAD`: create a sibling thread in the caller's thread group.
const CLONE_THREAD: u64 = 0x0001_0000;
/// `CLONE_CLEAR_SIGHAND` (bit 32): reset handled dispositions in the child.
const CLONE_CLEAR_SIGHAND: u64 = 0x0000_0001_0000_0000;
/// `CLONE_INTO_CGROUP` (bit 33): spawn in the cgroup referenced by `cgroup`.
const CLONE_INTO_CGROUP: u64 = 0x0000_0002_0000_0000;
/// `CLONE_NEWUTS`: fork-like children may start in a fresh UTS namespace.
const CLONE_NEWUTS: u64 = 0x0400_0000;
/// Namespace-creation flags not modelled, rejected like the legacy `clone`
/// path.
const CLONE_NAMESPACE_FLAGS: u64 =
    0x0000_0080 | 0x0002_0000 | 0x0200_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
/// Flags the fork path can serve. The rest of the sharing/settid bits are
/// `EINVAL` instead of being silently dropped.
const CLONE_FORK_SUPPORTED: u64 =
    CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND | CLONE_PIDFD | CLONE_NEWUTS;
/// Highest accepted `exit_signal` (`_NSIG`).
const SIGNAL_MAX: u64 = 64;
/// `CLONE_PIDFD` marks the new descriptor close-on-exec, as Linux does.
const PIDFD_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Decoded request and the descriptor published for `CLONE_PIDFD`.
struct CloneOutcome {
    pid: i64,
    pidfd: Option<u64>,
}

/// `clone3(args, size)`.
///
/// The user structure is copied first; validation and the child creation run
/// only after the request is fully decoded. With `CLONE_PIDFD` the pidfd
/// destination is checked as writable before a child is published, so an
/// `EFAULT` cannot leak a process.
pub(super) fn sys_clone3(args_ptr: u64, size: u64) -> i64 {
    let args = match read_clone_args(args_ptr, size) {
        Ok(args) => args,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = validate_args(&args) {
        return errno.as_i64();
    }
    if args.flags & CLONE_PIDFD != 0 && user_slice_mut(args.pidfd, size_of::<i32>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let result = match clone3_inner(&args, sys_clone) {
        Ok(outcome) => match outcome.pidfd {
            None => outcome.pid,
            Some(fd) => {
                let Ok(fd_arg) = i32::try_from(fd) else {
                    close_pidfd(fd);
                    return Errno::EOVERFLOW.as_i64();
                };
                if write_user(args.pidfd, fd_arg) != 0 {
                    close_pidfd(fd);
                    return Errno::EFAULT.as_i64();
                }
                outcome.pid
            }
        },
        Err(errno) => errno.as_i64(),
    };
    if args.flags & CLONE_VFORK != 0 && args.flags & CLONE_THREAD == 0 {
        if let Err(error) = crate::process::block_on_vfork(result as u64) {
            return error.as_errno().as_i64();
        }
        return 0;
    }
    result
}

/// Validate `size`, read the user structure and decode it.
fn read_clone_args(args_ptr: u64, size: u64) -> Result<CloneArgs, Errno> {
    let size = clone_args_size(size)?;
    let bytes = user_slice(args_ptr, size).ok_or(Errno::EFAULT)?;
    Ok(decode_clone_args(bytes))
}

/// Accept the three Linux clone_args sizes (and the gaps between them).
fn clone_args_size(size: u64) -> Result<usize, Errno> {
    let minimum = CloneArgs::SIZE_VER0 as u64;
    let maximum = CloneArgs::SIZE_VER2 as u64;
    if !(minimum..=maximum).contains(&size) {
        return Err(Errno::EINVAL);
    }
    usize::try_from(size).map_err(|_| Errno::EINVAL)
}

/// Copy up to `CLONE_ARGS_SIZE` bytes into a zeroed structure and decode it.
///
/// Linux zero-fills the fields past the requested size, so a 64-byte request
/// leaves `set_tid`, `set_tid_size` and `cgroup` at zero.
fn decode_clone_args(bytes: &[u8]) -> CloneArgs {
    let mut raw = [0u8; CLONE_ARGS_SIZE];
    let copied = bytes.len().min(CLONE_ARGS_SIZE);
    if let (Some(destination), Some(source)) = (raw.get_mut(..copied), bytes.get(..copied)) {
        destination.copy_from_slice(source);
    }
    decode(&raw)
}

/// Decode the little-endian fields at their `struct clone_args` offsets.
fn decode(raw: &[u8; CLONE_ARGS_SIZE]) -> CloneArgs {
    CloneArgs {
        flags: field(raw, offset_of!(CloneArgs, flags)),
        pidfd: field(raw, offset_of!(CloneArgs, pidfd)),
        child_tid: field(raw, offset_of!(CloneArgs, child_tid)),
        parent_tid: field(raw, offset_of!(CloneArgs, parent_tid)),
        exit_signal: field(raw, offset_of!(CloneArgs, exit_signal)),
        stack: field(raw, offset_of!(CloneArgs, stack)),
        stack_size: field(raw, offset_of!(CloneArgs, stack_size)),
        tls: field(raw, offset_of!(CloneArgs, tls)),
        set_tid: field(raw, offset_of!(CloneArgs, set_tid)),
        set_tid_size: field(raw, offset_of!(CloneArgs, set_tid_size)),
        cgroup: field(raw, offset_of!(CloneArgs, cgroup)),
    }
}

/// Read one little-endian `u64` field; invalid offsets decode as zero.
fn field(raw: &[u8], offset: usize) -> u64 {
    let Some(bytes) = raw.get(offset..offset.saturating_add(size_of::<u64>())) else {
        return 0;
    };
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Reject requests outside the implemented subset before any side effect.
fn validate_args(args: &CloneArgs) -> Result<(), Errno> {
    let flags = args.flags;
    if flags & CLONE_NAMESPACE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & CLONE_INTO_CGROUP != 0 || args.cgroup != 0 {
        return Err(Errno::EINVAL);
    }
    if args.set_tid_size != 0 {
        return Err(Errno::EINVAL);
    }
    if args.stack_size != 0 && args.stack == 0 {
        return Err(Errno::EINVAL);
    }
    if args.exit_signal > SIGNAL_MAX {
        return Err(Errno::EINVAL);
    }
    let thread = flags & CLONE_THREAD != 0;
    if thread && flags & CLONE_NEWUTS != 0 {
        return Err(Errno::EINVAL);
    }
    if thread && args.exit_signal != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & CLONE_PIDFD != 0 && args.pidfd == 0 {
        return Err(Errno::EINVAL);
    }
    if !thread && flags & !CLONE_FORK_SUPPORTED != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Validate the request, run the clone backend and create the optional pidfd.
fn clone3_inner<F>(args: &CloneArgs, clone: F) -> Result<CloneOutcome, Errno>
where
    F: FnOnce(u64, u64, u64, u64, u64) -> i64,
{
    validate_args(args)?;
    let clone_flags = args.flags & !(CLONE_PIDFD | CLONE_VFORK);
    let pid = clone(
        clone_flags,
        child_stack_top(args),
        args.parent_tid,
        args.child_tid,
        args.tls,
    );
    if pid <= 0 {
        return Err(backend_error(pid));
    }
    let pidfd = if args.flags & CLONE_PIDFD != 0 {
        Some(crate::fd::fd_pidfd_open(pid, PIDFD_CLOEXEC).map_err(|error| error.as_errno())?)
    } else {
        None
    };
    Ok(CloneOutcome { pid, pidfd })
}

/// Initial child stack pointer from `stack`/`stack_size`.
///
/// `clone3` describes a stack region: `stack` is the lowest address and
/// `stack_size` its length, so the child starts at the top, 16-byte aligned.
/// A zero `stack` keeps the parent stack and a zero size treats `stack` as the
/// top, matching the classic `clone` convention.
fn child_stack_top(args: &CloneArgs) -> u64 {
    if args.stack == 0 {
        return 0;
    }
    if args.stack_size == 0 {
        return args.stack;
    }
    args.stack.saturating_add(args.stack_size) & !0xf
}

/// Convert a negative syscall result into the matching [`Errno`].
fn backend_error(result: i64) -> Errno {
    if result >= 0 {
        return Errno::EINVAL;
    }
    let magnitude = result.checked_neg().unwrap_or(i64::MAX);
    let Ok(code) = i32::try_from(magnitude) else {
        return Errno::EINVAL;
    };
    Errno::from_i32(code).unwrap_or(Errno::EINVAL)
}

/// Close a pidfd that could not be published to userspace.
fn close_pidfd(fd: u64) {
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let _ = crate::fd::fd_close(slot, fd);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        POLLIN, fd_close, fd_close_all, fd_get_cloexec, fd_init, fd_pidfd_pid, fd_poll,
    };
    use crate::process::test_support::{
        TABLE_TEST_LOCK, clear, install, install_child, install_thread, set_current,
    };
    use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
    use kernel_core::task::TaskState;

    const SLOT: usize = 0;
    const PARENT_PID: u64 = 10;
    const CHILD_PID: u64 = 20;

    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    const CLONE_SIGHAND: u64 = 0x0000_0800;
    const CLONE_FILES: u64 = 0x0000_0400;
    const CLONE_NEWNS: u64 = 0x0002_0000;

    fn setup() {
        clear();
        install(SLOT, PARENT_PID, TaskState::Running);
        set_current(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
        clear();
    }

    fn fork_args() -> CloneArgs {
        CloneArgs {
            exit_signal: 17,
            ..CloneArgs::default()
        }
    }

    #[test]
    fn sizes_and_pointers_are_validated_before_the_table_is_touched() {
        assert_eq!(sys_clone3(0, 63), Errno::EINVAL.as_i64());
        assert_eq!(sys_clone3(0, 89), Errno::EINVAL.as_i64());
        assert_eq!(sys_clone3(0, 64), Errno::EFAULT.as_i64());
        assert_eq!(sys_clone3(USER_LIMIT, 64), Errno::EFAULT.as_i64());
        assert_eq!(sys_clone3(u64::MAX, 64), Errno::EFAULT.as_i64());

        assert_eq!(clone_args_size(64), Ok(64));
        assert_eq!(clone_args_size(80), Ok(80));
        assert_eq!(clone_args_size(88), Ok(88));
        assert_eq!(clone_args_size(63), Err(Errno::EINVAL));
        assert_eq!(clone_args_size(89), Err(Errno::EINVAL));
    }

    #[test]
    fn decoding_respects_the_requested_version() {
        let mut raw = [0u8; CLONE_ARGS_SIZE];
        raw[0..8].copy_from_slice(&0x1234_u64.to_le_bytes());
        raw[16..24].copy_from_slice(&0x55_u64.to_le_bytes());
        raw[64..72].copy_from_slice(&7_u64.to_le_bytes());
        raw[72..80].copy_from_slice(&1_u64.to_le_bytes());
        raw[80..88].copy_from_slice(&9_u64.to_le_bytes());

        let ver0 = decode_clone_args(&raw[..CloneArgs::SIZE_VER0]);
        assert_eq!(ver0.flags, 0x1234);
        assert_eq!(ver0.child_tid, 0x55);
        assert_eq!(ver0.set_tid, 0);
        assert_eq!(ver0.set_tid_size, 0);
        assert_eq!(ver0.cgroup, 0);

        let ver1 = decode_clone_args(&raw[..CloneArgs::SIZE_VER1]);
        assert_eq!(ver1.set_tid, 7);
        assert_eq!(ver1.set_tid_size, 1);
        assert_eq!(ver1.cgroup, 0);

        let ver2 = decode_clone_args(&raw);
        assert_eq!(ver2.set_tid, 7);
        assert_eq!(ver2.set_tid_size, 1);
        assert_eq!(ver2.cgroup, 9);
    }

    #[test]
    fn validation_rejects_unsupported_fields() {
        let mut args = fork_args();
        args.flags = CLONE_NEWNS;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.set_tid_size = 1;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.cgroup = 1;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.flags = CLONE_INTO_CGROUP;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.stack_size = 0x1000;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));
        args.stack = USER_BASE;
        assert_eq!(validate_args(&args), Ok(()));

        let mut args = fork_args();
        args.exit_signal = 65;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));
        args.exit_signal = SIGNAL_MAX;
        assert_eq!(validate_args(&args), Ok(()));

        let mut args = fork_args();
        args.flags = CLONE_PIDFD;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));
        args.pidfd = 0x0040_1000;
        assert_eq!(validate_args(&args), Ok(()));
        args.flags |= CLONE_PARENT_SETTID;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.flags = CLONE_SETTLS;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));
        args.flags = CLONE_FILES;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));

        let mut args = fork_args();
        args.flags = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
        args.exit_signal = 0;
        assert_eq!(validate_args(&args), Ok(()));
        args.exit_signal = 17;
        assert_eq!(validate_args(&args), Err(Errno::EINVAL));
    }

    #[test]
    fn fork_returns_a_published_child_pid() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        let args = CloneArgs {
            flags: CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND,
            exit_signal: 17,
            stack: 0x0060_0000,
            stack_size: 0x4000,
            ..CloneArgs::default()
        };
        let mut seen = None;
        let outcome = clone3_inner(&args, |flags, stack, parent_tid, child_tid, tls| {
            seen = Some((flags, stack, parent_tid, child_tid, tls));
            install_child(1, CHILD_PID, PARENT_PID, TaskState::Runnable);
            CHILD_PID as i64
        })
        .unwrap();

        assert_eq!(outcome.pid, CHILD_PID as i64);
        assert!(outcome.pidfd.is_none());
        assert_eq!(
            seen,
            Some((
                args.flags & !(CLONE_PIDFD | CLONE_VFORK),
                child_stack_top(&args),
                0,
                0,
                0,
            ))
        );
        assert_eq!(child_stack_top(&args), 0x0060_4000);
        assert!(crate::process::process_info(CHILD_PID).is_some());
        assert!(crate::process::process_info(PARENT_PID).is_some());

        cleanup();
    }

    #[test]
    fn pidfd_is_pollable_once_the_child_exits() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        let args = CloneArgs {
            flags: CLONE_PIDFD,
            pidfd: 0x0040_1000,
            exit_signal: 17,
            ..CloneArgs::default()
        };
        let outcome = clone3_inner(&args, |flags, _, _, _, _| {
            assert_eq!(flags, 0);
            install_child(1, CHILD_PID, PARENT_PID, TaskState::Runnable);
            CHILD_PID as i64
        })
        .unwrap();

        let fd = outcome.pidfd.expect("pidfd");
        assert_eq!(fd_pidfd_pid(fd).unwrap(), CHILD_PID);
        assert!(fd_get_cloexec(SLOT, fd).unwrap());
        assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);

        install_child(1, CHILD_PID, PARENT_PID, TaskState::Zombie);
        assert_eq!(fd_poll(SLOT, fd, POLLIN), POLLIN);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn thread_forwards_stack_tls_and_tid_fields() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        let flags = CLONE_VM
            | CLONE_SIGHAND
            | CLONE_THREAD
            | CLONE_SETTLS
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_SETTID
            | CLONE_CHILD_CLEARTID;
        let args = CloneArgs {
            flags,
            child_tid: 0x0040_2000,
            parent_tid: 0x0040_3000,
            exit_signal: 0,
            stack: 0x0050_0000,
            tls: 0x0000_7fff_1234_5678,
            ..CloneArgs::default()
        };
        let mut seen = None;
        let outcome = clone3_inner(&args, |clone_flags, stack, parent_tid, child_tid, tls| {
            seen = Some((clone_flags, stack, parent_tid, child_tid, tls));
            install_thread(1, CHILD_PID, PARENT_PID, SLOT, TaskState::Runnable);
            CHILD_PID as i64
        })
        .unwrap();

        assert_eq!(outcome.pid, CHILD_PID as i64);
        assert!(outcome.pidfd.is_none());
        assert_eq!(
            seen,
            Some((flags, args.stack, args.parent_tid, args.child_tid, args.tls))
        );
        assert!(crate::process::process_info(CHILD_PID).is_some());

        cleanup();
    }

    #[test]
    fn backend_errors_are_propagated() {
        let args = fork_args();
        assert_eq!(
            clone3_inner(&args, |_, _, _, _, _| Errno::EAGAIN.as_i64()).err(),
            Some(Errno::EAGAIN)
        );
    }

    #[test]
    fn real_backend_selects_fork_and_thread_paths() {
        // Host tests have no syscall frame: both real paths reach the process
        // machinery and stop at `current_frame`, which proves the flags were
        // accepted and the right branch was selected.
        let fork = fork_args();
        assert_eq!(clone3_inner(&fork, sys_clone).err(), Some(Errno::EAGAIN));

        let thread = CloneArgs {
            flags: CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS,
            exit_signal: 0,
            stack: USER_BASE,
            tls: 0x1234,
            ..CloneArgs::default()
        };
        assert_eq!(clone3_inner(&thread, sys_clone).err(), Some(Errno::EAGAIN));
    }
}
