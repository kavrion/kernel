//! Host tests for the syscall domain.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::{OpenFlags, StatxMask};
use kernel_abi::signal::sig;
use kernel_abi::structs::{Rlimit, Statx, StatxTimestamp, Timespec};
use kernel_abi::syscall::nr;
use kernel_abi::syscall::waitid as waitid_abi;
use kernel_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
};
use kernel_abi::types::{Mode, at, seek};
use kernel_core::KernelError;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::task::TaskState;
use kernel_fs::path::MAX_PATH_LEN;

use crate::console::{B38400, ECHO, ECHOE, ECHOK, ICANON, ICRNL, IEXTEN, ISIG, OPOST, VMIN, VTIME};
use crate::process::{WaitIdEvent, WaitIdOutcome, waitid_siginfo, waitid_test};
use crate::signals::{SIGCONT, SIGTSTP};
use crate::vfs::Metadata;

use super::fs::{
    metadata_at, readlink_at, resolve_dirfd, resolve_dirfd_nofollow, resolve_path,
    resolve_user_path,
};
use super::process::{CPU_AFFINITY_MASK, RLIMIT_NOFILE, RLIMIT_STACK, clone_is_fork, rlimit_for};
use super::time::nominal_timespec;
use super::user::{exec_string_error, read_string_array, user_cstr, user_string_array};
use super::*;

fn setup_vfs() {
    crate::vfs::init().unwrap();
    crate::vfs::fd_init(0).unwrap();
}

#[test]
fn known_syscalls() {
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::GETTID, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::GETPPID, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETUID, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETEUID, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETGID, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::GETEGID, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::SCHED_YIELD, 0, 0, 0, 0, 0, 0), 0);
}

#[test]
fn identity_stub_syscalls() {
    assert_eq!(dispatch(nr::SET_TID_ADDRESS, 0, 0, 0, 0, 0, 0), 1);
    // Host tests have no process table: the robust list is validated first and
    // then needs a live slot.
    assert_eq!(
        dispatch(nr::SET_ROBUST_LIST, USER_BASE, 24, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::SET_ROBUST_LIST, USER_BASE, 23, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

#[test]
fn brk_reports_the_initial_break_and_needs_a_process_table() {
    assert_eq!(dispatch(nr::BRK, 0, 0, 0, 0, 0, 0), USER_BASE as i64);
    assert_eq!(
        dispatch(nr::BRK, USER_BASE + 0x1000, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn mmap_validates_length_flags_and_the_process_table() {
    let private_anon = MAP_PRIVATE | MAP_ANONYMOUS;
    assert_eq!(
        dispatch(nr::MMAP, 0, 0, 0o3, private_anon, u64::MAX, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MMAP,
            0,
            0x1000,
            0o3,
            private_anon | MAP_FIXED,
            u64::MAX,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MMAP, 0, 0x1000, 0o3, MAP_SHARED | MAP_ANONYMOUS, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // A file mapping needs a live process table to resolve fd 0.
    assert_eq!(
        dispatch(nr::MMAP, 0, 0x1000, 0o3, MAP_PRIVATE, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    // The address hint is not dereferenced: no process table yet.
    assert_eq!(
        dispatch(nr::MMAP, u64::MAX, 0x1000, 0o3, private_anon, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn munmap_and_mprotect_validate_ranges_without_a_process_table() {
    assert_eq!(
        dispatch(nr::MUNMAP, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // The low window keeps its successful no-op behavior.
    assert_eq!(dispatch(nr::MUNMAP, USER_BASE, 0x1000, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::MUNMAP, u64::MAX, 0x1000, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::MPROTECT, USER_BASE, 0x1000, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::MPROTECT, u64::MAX, 0x1000, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

#[test]
fn memfd_create_validates_flags_and_the_name_pointer() {
    for flags in [0x4, 0x20, 0x1_0000, 0x0400_0000, 0x8000_0000] {
        assert_eq!(
            dispatch(nr::MEMFD_CREATE, 0, flags, 0, 0, 0, 0),
            Errno::EINVAL.as_i64(),
            "flags {flags:#x}"
        );
    }
    // MFD_EXEC and MFD_NOEXEC_SEAL are mutually exclusive.
    assert_eq!(
        dispatch(nr::MEMFD_CREATE, 0, 0x18, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // Valid flags still need a readable name string.
    assert_eq!(
        dispatch(nr::MEMFD_CREATE, 0, 0x9, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn ftruncate_rejects_console_and_bad_lengths() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::FTRUNCATE, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FTRUNCATE, 7, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::FTRUNCATE, 0, i64::MAX as u64 + 1, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

use super::misc::{
    PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, PR_CAP_AMBIENT_IS_SET, PR_CAP_AMBIENT_LOWER,
    PR_CAP_AMBIENT_RAISE, PR_CAPBSET_DROP, PR_CAPBSET_READ, PR_GET_KEEPCAPS, PR_GET_SECUREBITS,
    PR_SET_KEEPCAPS, PR_SET_SECUREBITS, prctl_apply,
};
use crate::process::{
    CapabilitySets, Credentials, SECBIT_KEEP_CAPS, SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NOROOT,
    SECBIT_NOROOT_LOCKED,
};
use kernel_abi::caps::{CAP_CHOWN, CAP_LAST_CAP};

/// Evaluate one `prctl` option against explicit credentials.
fn prctl_value(option: u64, arg2: u64, arg3: u64, creds: &mut Credentials) -> Result<i64, Errno> {
    prctl_apply(option, arg2, arg3, creds).map(|(value, _)| value)
}

#[test]
fn prctl_accepts_only_the_noop_subset() {
    assert_eq!(
        dispatch(nr::PRCTL, PR_SET_NAME, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(dispatch(nr::PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::PRCTL, PR_SET_PDEATHSIG, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::PRCTL, PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0, 0),
        0
    );
    assert_eq!(
        dispatch(nr::PRCTL, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // Credential options need the process table, which host tests never
    // initialize.
    for option in [
        PR_GET_KEEPCAPS,
        PR_GET_SECUREBITS,
        PR_CAPBSET_READ,
        PR_SET_KEEPCAPS,
        PR_SET_SECUREBITS,
        PR_CAPBSET_DROP,
    ] {
        assert_eq!(
            dispatch(nr::PRCTL, option, 0, 0, 0, 0, 0),
            Errno::EAGAIN.as_i64(),
            "option {option}"
        );
    }
    assert_eq!(
        dispatch(nr::PRCTL, PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn prctl_keepcaps_roundtrip() {
    let mut creds = Credentials::root();
    assert_eq!(prctl_value(PR_GET_KEEPCAPS, 0, 0, &mut creds), Ok(0));
    assert_eq!(prctl_value(PR_SET_KEEPCAPS, 1, 0, &mut creds), Ok(0));
    assert!(creds.keepcaps);
    assert_eq!(prctl_value(PR_GET_KEEPCAPS, 0, 0, &mut creds), Ok(1));
    assert_eq!(
        prctl_value(PR_SET_KEEPCAPS, 2, 0, &mut creds),
        Err(Errno::EINVAL)
    );
    assert!(creds.keepcaps);
    assert_eq!(prctl_value(PR_SET_KEEPCAPS, 0, 0, &mut creds), Ok(0));
    assert!(!creds.keepcaps);
}

#[test]
fn prctl_securebits_respect_locked_bits() {
    let mut creds = Credentials::root();
    let locked = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;

    assert_eq!(prctl_value(PR_GET_SECUREBITS, 0, 0, &mut creds), Ok(0));
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, u64::from(locked), 0, &mut creds),
        Ok(0)
    );
    assert_eq!(creds.securebits, locked);
    assert_eq!(
        prctl_value(PR_GET_SECUREBITS, 0, 0, &mut creds),
        Ok(i64::from(locked))
    );
    // A locked bit cannot be cleared.
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, u64::from(SECBIT_NOROOT), 0, &mut creds),
        Err(Errno::EPERM)
    );
    // Unknown bits are rejected.
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, 1 << 31, 0, &mut creds),
        Err(Errno::EINVAL)
    );
    // Non-locked bits can be added and removed.
    let with_keepcaps = locked | SECBIT_KEEP_CAPS;
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, u64::from(with_keepcaps), 0, &mut creds),
        Ok(0)
    );
    assert_eq!(creds.securebits, with_keepcaps);
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, u64::from(locked), 0, &mut creds),
        Ok(0)
    );
    assert_eq!(creds.securebits, locked);

    // Without CAP_SETPCAP (and as a non-root user) the mask is immutable.
    let mut plain = Credentials::root();
    plain.uid = 1000;
    plain.euid = 1000;
    plain.caps = CapabilitySets::empty();
    assert_eq!(
        prctl_value(PR_SET_SECUREBITS, 0, 0, &mut plain),
        Err(Errno::EPERM)
    );
}

#[test]
fn prctl_capbset_read_and_drop() {
    let mut creds = Credentials::root();
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, u64::from(CAP_CHOWN), 0, &mut creds),
        Ok(1)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, u64::from(CAP_LAST_CAP), 0, &mut creds),
        Ok(1)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, u64::from(CAP_LAST_CAP + 1), 0, &mut creds),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, 63, 0, &mut creds),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, 64, 0, &mut creds),
        Err(Errno::EINVAL)
    );

    assert_eq!(
        prctl_value(PR_CAPBSET_DROP, u64::from(CAP_CHOWN), 0, &mut creds),
        Ok(0)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_READ, u64::from(CAP_CHOWN), 0, &mut creds),
        Ok(0)
    );
    assert_eq!(
        prctl_value(PR_CAPBSET_DROP, u64::from(CAP_LAST_CAP + 1), 0, &mut creds),
        Err(Errno::EINVAL)
    );

    let mut plain = Credentials::root();
    plain.uid = 1000;
    plain.euid = 1000;
    plain.caps = CapabilitySets::empty();
    assert_eq!(
        prctl_value(PR_CAPBSET_DROP, u64::from(CAP_CHOWN), 0, &mut plain),
        Err(Errno::EPERM)
    );
}

#[test]
fn prctl_ambient_raise_lower_clear() {
    let mut creds = Credentials::root();
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Err(Errno::EPERM)
    );
    creds.caps.inheritable = 1u64 << CAP_CHOWN;

    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_IS_SET,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_IS_SET,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(1)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_LOWER,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_LOWER,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_LAST_CAP + 1),
            &mut creds
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_IS_SET,
            u64::from(CAP_LAST_CAP + 1),
            &mut creds
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(PR_CAP_AMBIENT, 99, 0, &mut creds),
        Err(Errno::EINVAL)
    );

    // The securebit blocks raising but not lowering.
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    creds.securebits |= SECBIT_NO_CAP_AMBIENT_RAISE;
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Err(Errno::EPERM)
    );
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_LOWER,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    creds.securebits = 0;

    // CLEAR_ALL requires the capability argument to be zero.
    assert_eq!(
        prctl_value(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            u64::from(CAP_CHOWN),
            &mut creds
        ),
        Ok(0)
    );
    assert_eq!(
        prctl_value(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, &mut creds),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        prctl_value(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, &mut creds),
        Ok(0)
    );
    assert_eq!(creds.caps.ambient, 0);
}

#[test]
fn arch_prctl_validates_codes_and_get_fs_pointers() {
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, 0xdead, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_SET_GS, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_GET_GS, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_GET_FS, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_GET_FS, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_GET_FS, USER_LIMIT - 4, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // No process table in host tests: setting FS fails before the MSR.
    assert_eq!(
        dispatch(nr::ARCH_PRCTL, ARCH_SET_FS, 0x7000, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn uname_and_getrandom_reject_invalid_pointers() {
    assert_eq!(
        dispatch(nr::UNAME, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UNAME, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UNAME, USER_LIMIT - 100, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UNAME, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    assert_eq!(dispatch(nr::GETRANDOM, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::GETRANDOM, 0, 8, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, 0, 8, 7, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, 0, 8, 8, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, 0, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, USER_LIMIT, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, USER_LIMIT - 4, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRANDOM, USER_BASE, u64::MAX, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn user_cstr_rejects_invalid_pointers() {
    assert_eq!(user_cstr(0, MAX_PATH_LEN), Err(Errno::EFAULT));
    assert_eq!(
        user_cstr(USER_BASE.saturating_sub(1), MAX_PATH_LEN),
        Err(Errno::EFAULT)
    );
    assert_eq!(user_cstr(USER_LIMIT, MAX_PATH_LEN), Err(Errno::EFAULT));
    assert_eq!(user_cstr(u64::MAX, MAX_PATH_LEN), Err(Errno::EFAULT));
}

#[test]
fn user_string_array_null_is_empty() {
    assert_eq!(user_string_array(0, MAX_EXEC_ARGS), Ok(Vec::new()));
}

#[test]
fn user_string_array_rejects_invalid_pointers() {
    assert_eq!(
        user_string_array(USER_BASE.saturating_sub(1), MAX_EXEC_ARGS),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        user_string_array(USER_LIMIT, MAX_EXEC_ARGS),
        Err(Errno::EFAULT)
    );
    // Fewer than eight bytes remain before the window end.
    assert_eq!(
        user_string_array(USER_LIMIT - 4, MAX_EXEC_ARGS),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        user_string_array(u64::MAX, MAX_EXEC_ENVP),
        Err(Errno::EFAULT)
    );
}

#[test]
fn string_array_limits_accept_more_than_32_entries_and_return_e2big() {
    const {
        assert!(MAX_EXEC_ARGS > 32);
        assert!(MAX_EXEC_ENVP >= MAX_EXEC_ARGS);
        assert!(MAX_EXEC_STRING == 128 * 1024);
    }
    assert_eq!(exec_string_error(Errno::ENAMETOOLONG), Errno::E2BIG);
    assert_eq!(exec_string_error(Errno::EFAULT), Errno::EFAULT);

    let mut argv = Vec::new();
    for _ in 0..MAX_EXEC_ARGS {
        argv.push(String::from("arg"));
    }
    let mut index = 0usize;
    let parsed = read_string_array(
        MAX_EXEC_ARGS,
        || {
            let raw = (index < argv.len()).then_some(index as u64 + 1);
            index += 1;
            Ok(raw)
        },
        |raw| argv.get(raw as usize - 1).cloned().ok_or(Errno::EFAULT),
    )
    .expect("argv up to MAX_EXEC_ARGS");
    assert_eq!(parsed.len(), MAX_EXEC_ARGS);
    assert!(parsed.len() > 32);

    let mut envp = Vec::new();
    for _ in 0..MAX_EXEC_ENVP {
        envp.push(String::from("ENV=1"));
    }
    let mut env_index = 0usize;
    let parsed_envp = read_string_array(
        MAX_EXEC_ENVP,
        || {
            let raw = (env_index < envp.len()).then_some(env_index as u64 + 1);
            env_index += 1;
            Ok(raw)
        },
        |raw| envp.get(raw as usize - 1).cloned().ok_or(Errno::EFAULT),
    )
    .expect("envp up to MAX_EXEC_ENVP");
    assert_eq!(parsed_envp.len(), MAX_EXEC_ENVP);
    assert_eq!(MAX_EXEC_ENVP, MAX_EXEC_ARGS);

    // Both exact limits reject the overflowing entry before decoding it.
    for limit in [MAX_EXEC_ARGS, MAX_EXEC_ENVP] {
        let mut served = 0usize;
        let mut decoded = 0usize;
        let overflow = read_string_array(
            limit,
            || {
                let raw = (served <= limit).then_some(served as u64 + 1);
                served += 1;
                Ok(raw)
            },
            |_| {
                decoded += 1;
                Ok(String::from("value"))
            },
        );
        assert_eq!(overflow, Err(Errno::E2BIG));
        assert_eq!(decoded, limit);
    }
}

#[test]
fn long_argument_strings_up_to_linux_max_are_accepted() {
    assert_eq!(MAX_EXEC_STRING, 128 * 1024);
    let long = String::from_utf8(alloc::vec![b'a'; MAX_EXEC_STRING]).unwrap();
    let mut served = false;
    let parsed = read_string_array(
        1,
        || {
            let item = (!served).then_some(1);
            served = true;
            Ok(item)
        },
        |_| Ok(long.clone()),
    )
    .unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].len(), MAX_EXEC_STRING);

    let overflow = read_string_array(
        1,
        || Ok(Some(1)),
        |_| Err(exec_string_error(Errno::ENAMETOOLONG)),
    );
    assert_eq!(overflow, Err(Errno::E2BIG));
}

#[test]
fn exec_stack_layout_accepts_many_args_and_env_vars() {
    let argv: Vec<String> = (0..64).map(|_| String::from("arg")).collect();
    let envp: Vec<String> = (0..64).map(|_| String::from("ENV=1")).collect();

    let static_size = crate::user::initial_stack_size(&argv, &envp)
        .expect("64 argv and 64 envp entries fit the static 16 KiB stack");
    assert!(static_size <= crate::user::USER_STACK_SIZE);
    assert_eq!(static_size % 16, 0);

    let big_argv: Vec<String> = (0..MAX_EXEC_ARGS).map(|_| String::from("arg")).collect();
    let big_envp: Vec<String> = (0..MAX_EXEC_ENVP).map(|_| String::from("ENV=1")).collect();
    let dynamic_size = crate::dynamic::stack_size(&big_argv, &big_envp, "/bin/program")
        .expect("Linux-sized argv and envp fit the dynamic high stack");
    assert!(dynamic_size <= crate::user::USER_HIGH_STACK_SIZE);

    // Combined byte payloads beyond the 16 KiB static stack are rejected by
    // the stack builder; `execve` maps that `None` to `E2BIG`.
    let mut oversized = Vec::new();
    for _ in 0..MAX_EXEC_ARGS {
        oversized.push(String::from("x").repeat(256));
    }
    assert_eq!(crate::user::initial_stack_size(&oversized, &[]), None);
}

#[test]
fn execve_rejects_invalid_paths_before_touching_the_kernel() {
    assert_eq!(
        dispatch(nr::EXECVE, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::EXECVE, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn unknown_is_enosys() {
    assert_eq!(dispatch(9999, 0, 0, 0, 0, 0, 0), Errno::ENOSYS.as_i64());
}

#[test]
fn xattr_syscalls_are_dispatched() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Every number reaches its implementation: a null name or path yields the
    // corresponding errno instead of `ENOSYS`.
    for number in [
        nr::SETXATTR,
        nr::LSETXATTR,
        nr::GETXATTR,
        nr::LGETXATTR,
        nr::REMOVEXATTR,
        nr::LREMOVEXATTR,
    ] {
        assert_eq!(
            dispatch(number, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64(),
            "syscall {number}"
        );
    }
    // The f* variants read the name first and then need a real file
    // descriptor; the scanned console slots are not files.
    assert_eq!(
        dispatch(nr::FSETXATTR, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FGETXATTR, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FREMOVEXATTR, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FLISTXATTR, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // Listing rejects an oversized requested buffer before resolution, and a
    // null path is validated afterwards.
    for number in [nr::LISTXATTR, nr::LLISTXATTR, nr::FLISTXATTR] {
        assert_eq!(
            dispatch(number, 0, 0, 65537, 0, 0, 0),
            Errno::E2BIG.as_i64(),
            "syscall {number}"
        );
    }
    for number in [nr::LISTXATTR, nr::LLISTXATTR] {
        assert_eq!(
            dispatch(number, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64(),
            "syscall {number}"
        );
    }
}

#[test]
fn wait4_without_children_is_echild() {
    // Use a PID that cannot exist so parallel tests that leave children
    // behind do not change the result.
    assert_eq!(
        dispatch(nr::WAIT4, 0x7fff_fff0, USER_BASE, 1, 0, 0, 0),
        Errno::ECHILD.as_i64()
    );
}

#[test]
fn read_rejects_bad_fd() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::READ, 1, USER_BASE, 4, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::READ, 2, USER_BASE, 4, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
}

#[test]
fn pipe2_validates_flags_and_user_buffers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Unknown flags are rejected before touching the user pointer.
    for flags in [1u64, 0x1000, 0x8000_0000, 0x1_0000_0000] {
        assert_eq!(
            dispatch(nr::PIPE2, 0, flags, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
    // Valid flags but a null, misaligned-window or overflowing buffer.
    let flags = u64::from(OpenFlags::CLOEXEC.bits() | OpenFlags::NONBLOCK.bits());
    for ptr in [0, 1, USER_LIMIT, u64::MAX] {
        assert_eq!(
            dispatch(nr::PIPE2, ptr, flags, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }
    assert_eq!(dispatch(nr::PIPE, 0, 0, 0, 0, 0, 0), Errno::EFAULT.as_i64());
    assert_eq!(
        dispatch(nr::PIPE, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn read_zero_length_is_zero() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(dispatch(nr::READ, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::READ, 3, 0, 0, 0, 0, 0), Errno::EBADF.as_i64());
}

#[test]
fn read_rejects_invalid_pointer() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(dispatch(nr::READ, 0, 0, 4, 0, 0, 0), Errno::EFAULT.as_i64());
    assert_eq!(
        dispatch(nr::READ, 0, USER_LIMIT, 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(dispatch(nr::READ, 0, USER_BASE, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::READ, 0, USER_LIMIT - 1, 2, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn write_rejects_bad_fd() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::WRITE, 0, USER_BASE, 4, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITE, 3, USER_BASE, 4, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
}

#[test]
fn write_rejects_invalid_pointer_without_writing() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::WRITE, 1, 0, 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITE, 2, USER_LIMIT, 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITE, 1, USER_BASE.saturating_sub(1), 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITE, 1, USER_LIMIT - 1, 2, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // An overflowing pointer+len pair must not wrap into the window.
    assert_eq!(
        dispatch(nr::WRITE, 1, u64::MAX, 2, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn write_zero_length_is_zero() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(dispatch(nr::WRITE, 1, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::WRITE, 2, USER_BASE, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::WRITE, 0, 0, 0, 0, 0, 0), Errno::EBADF.as_i64());
}

#[test]
fn openat_validates_flags_and_paths_before_resolving_dirfd() {
    let at_fdcwd = at::FDCWD as i64 as u64;
    // Invalid or missing paths fail before the descriptor is inspected.
    assert_eq!(
        dispatch(nr::OPENAT, (at::FDCWD as i64 - 1) as u64, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::OPENAT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // Bad pointers fail before any user memory is touched.
    assert_eq!(
        dispatch(nr::OPENAT, at_fdcwd, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::OPENAT, at_fdcwd, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // An invalid access mode is rejected before the path is copied.
    assert_eq!(
        dispatch(nr::OPEN, USER_BASE, 0o3, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

#[test]
fn utimensat_null_path_updates_an_open_file_descriptor() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let stamp = Timespec {
        tv_sec: 1234567890,
        tv_nsec: 0,
    };
    crate::vfs::set_times("/hello.txt", Some(stamp), Some(stamp)).unwrap();
    assert_eq!(crate::fd::fd_stat(0, fd).unwrap().mtime, stamp);

    assert_eq!(dispatch(nr::UTIMENSAT, fd, 0, 0, 0, 0, 0), 0);
    let updated = crate::fd::fd_stat(0, fd).unwrap().mtime;
    assert!(updated.tv_sec >= kernel_core::time::FALLBACK_REALTIME_EPOCH);
    assert_ne!(updated, stamp);
    assert_eq!(
        dispatch(nr::UTIMENSAT, fd, 0, 0, 1, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::UTIMENSAT, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
}

#[test]
fn close_console_slots_and_lseek_reports_espipe() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    for fd in [0, 1, 2] {
        assert_eq!(
            dispatch(nr::LSEEK, fd, 0, seek::SET as u64, 0, 0, 0),
            Errno::ESPIPE.as_i64()
        );
    }
    assert_eq!(
        dispatch(nr::LSEEK, 64, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    for fd in [0, 1, 2] {
        assert_eq!(dispatch(nr::CLOSE, fd, 0, 0, 0, 0, 0), 0);
    }
    for fd in [0, 1, 2] {
        assert_eq!(
            dispatch(nr::CLOSE, fd, 0, 0, 0, 0, 0),
            Errno::EBADF.as_i64()
        );
    }
    assert_eq!(
        dispatch(nr::CLOSE, 64, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    setup_vfs();
}

#[test]
fn dup_redirection_shares_the_open_file() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(dispatch(nr::DUP, fd, 0, 0, 0, 0, 0), (fd + 1) as i64);
    assert_eq!(dispatch(nr::DUP2, fd, 10, 0, 0, 0, 0), 10);
    assert_eq!(dispatch(nr::DUP2, fd, fd, 0, 0, 0, 0), fd as i64);
    assert_eq!(
        dispatch(nr::DUP3, fd, fd, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::DUP3, fd, 11, OpenFlags::CLOEXEC.bits() as u64, 0, 0, 0),
        11
    );
    assert_eq!(
        dispatch(
            nr::DUP3,
            fd,
            12,
            OpenFlags::CLOEXEC.bits() as u64 | 1,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert!(crate::vfs::get_cloexec(11).unwrap());
    assert!(!crate::vfs::get_cloexec(10).unwrap());
    assert_eq!(dispatch(nr::DUP, 63, 0, 0, 0, 0, 0), Errno::EBADF.as_i64());
    assert_eq!(
        dispatch(nr::DUP2, fd, crate::fd::FD_MAX as u64, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    crate::vfs::close(fd).unwrap();
    crate::vfs::close(10).unwrap();
    crate::vfs::close(11).unwrap();
    setup_vfs();
}

#[test]
fn cloexec_closes_only_marked_descriptors_across_exec() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let fd = crate::vfs::open(
        "/hello.txt",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0),
    )
    .unwrap();
    let keep = crate::vfs::open("/motd", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    crate::vfs::fd_close_cloexec(0);
    assert!(crate::vfs::stat_fd(fd).is_err());
    assert!(crate::vfs::stat_fd(keep).is_ok());
    assert!(crate::vfs::stat_fd(0).is_ok());
    crate::vfs::close(keep).unwrap();
    setup_vfs();
}

#[test]
fn dup2_redirects_stdout_to_a_file() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let saved = dispatch(nr::DUP, 1, 0, 0, 0, 0, 0);
    assert!(saved >= 3);
    let file = crate::vfs::open(
        "/tmp/redir-test",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(dispatch(nr::DUP2, file, 1, 0, 0, 0, 0), 1);
    assert_eq!(crate::vfs::write(1, b"redirected\n").unwrap(), 11);
    assert_eq!(crate::vfs::lseek(file, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 16];
    let read = crate::vfs::read(file, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"redirected\n");

    // Restore the saved console descriptor over fd 1.
    assert_eq!(dispatch(nr::DUP2, saved as u64, 1, 0, 0, 0, 0), 1);
    assert_eq!(crate::vfs::fd_is_console(0, 1), Some(true));
    crate::vfs::close(file).unwrap();
    crate::vfs::close(saved as u64).unwrap();
    setup_vfs();
}

#[test]
fn getdents_rejects_bad_fds_and_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    for number in [nr::GETDENTS64, nr::GETDENTS] {
        for fd in [0, 1, 2] {
            assert_eq!(
                dispatch(number, fd, USER_BASE, 128, 0, 0, 0),
                Errno::ENOTDIR.as_i64()
            );
        }
        for fd in [3, 64] {
            assert_eq!(
                dispatch(number, fd, USER_BASE, 128, 0, 0, 0),
                Errno::EBADF.as_i64()
            );
        }
        assert_eq!(dispatch(number, 64, 0, 128, 0, 0, 0), Errno::EBADF.as_i64());
    }
    let fd = crate::vfs::open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    for number in [nr::GETDENTS64, nr::GETDENTS] {
        assert_eq!(
            dispatch(number, fd, 0, 128, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(number, fd, USER_LIMIT, 128, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(number, fd, USER_BASE, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
    crate::vfs::close(fd).unwrap();
    assert_eq!(dispatch(nr::READ, 1, 0, 0, 0, 0, 0), Errno::EBADF.as_i64());
}

#[test]
fn stat_to_abi_maps_metadata() {
    let meta = Metadata {
        ino: 42,
        mode: 0o100644,
        size: 513,
        ..Metadata::default()
    };
    let stat = stat_to_abi(meta);
    assert_eq!(stat.st_dev, 0);
    assert_eq!(stat.st_ino, 42);
    assert_eq!(stat.st_nlink, 1);
    assert_eq!(stat.st_mode, 0o100644);
    assert_eq!(stat.st_uid, 0);
    assert_eq!(stat.st_gid, 0);
    assert_eq!(stat.st_rdev, 0);
    assert_eq!(stat.st_size, 513);
    assert_eq!(stat.st_blksize, 4096);
    assert_eq!(stat.st_blocks, 2);
    assert_eq!(stat.st_atim, Timespec::ZERO);
    assert_eq!(stat.st_mtim, Timespec::ZERO);
    assert_eq!(stat.st_ctim, Timespec::ZERO);
    assert_eq!(stat.__unused, [0; 3]);
    assert_eq!(stat_to_abi(Metadata { size: 0, ..meta }).st_blocks, 0);
    assert_eq!(stat_to_abi(Metadata { size: 512, ..meta }).st_blocks, 1);
}

#[test]
fn statx_to_abi_maps_the_linux_basic_stats() {
    let meta = Metadata {
        ino: 42,
        mode: 0o100644,
        size: 513,
        ..Metadata::default()
    };
    let statx = statx_to_abi(meta);
    assert_eq!(statx.stx_mask, StatxMask::BASIC_STATS.bits());
    assert_eq!(statx.stx_blksize, 4096);
    assert_eq!(statx.stx_attributes, 0);
    assert_eq!(statx.stx_nlink, 1);
    assert_eq!(statx.stx_uid, 0);
    assert_eq!(statx.stx_gid, 0);
    assert_eq!(statx.stx_mode, 0o644 | 0o100000);
    assert_eq!(statx.__spare0, [0]);
    assert_eq!(statx.stx_ino, 42);
    assert_eq!(statx.stx_size, 513);
    assert_eq!(statx.stx_blocks, 2);
    assert_eq!(statx.stx_attributes_mask, 0);
    assert_eq!(statx.stx_atime, StatxTimestamp::default());
    assert_eq!(statx.stx_btime, StatxTimestamp::default());
    assert_eq!(statx.stx_ctime, StatxTimestamp::default());
    assert_eq!(statx.stx_mtime, StatxTimestamp::default());
    assert_eq!(statx.stx_rdev_major, 0);
    assert_eq!(statx.stx_rdev_minor, 0);
    assert_eq!(statx.stx_dev_major, 0);
    assert_eq!(statx.stx_dev_minor, 0);
    assert_eq!(statx.stx_mnt_id, 0);
    assert_eq!(statx.__spare, [0; 13]);
    assert_eq!(core::mem::size_of::<Statx>(), 256);
    assert_eq!(statx_to_abi(Metadata { size: 0, ..meta }).stx_blocks, 0);
    assert_eq!(statx_to_abi(Metadata { size: 512, ..meta }).stx_blocks, 1);
}

#[test]
fn statx_reports_files_devices_and_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let hello = statx_to_abi(crate::vfs::stat_path("/hello.txt").unwrap());
    assert_eq!(hello.stx_mode, 0o100644);
    assert_eq!(hello.stx_size, b"hello from tmpfs\n".len() as u64);
    assert_eq!(
        hello.stx_ino,
        crate::vfs::stat_path("/hello.txt").unwrap().ino
    );

    let null = statx_to_abi(crate::vfs::stat_path("/dev/null").unwrap());
    assert_eq!(null.stx_mode, 0o020666);
    assert_eq!(null.stx_size, 0);
    assert_eq!(null.stx_blocks, 0);

    // AT_SYMLINK_NOFOLLOW is accepted and ignored; AT_EMPTY_PATH stats the
    // descriptor itself through the same helper as newfstatat.
    let metadata = metadata_at(
        i64::from(at::FDCWD),
        "/hello.txt",
        at::SYMLINK_NOFOLLOW as u32,
    )
    .unwrap();
    assert_eq!(statx_to_abi(metadata), hello);
    let console = metadata_at(0, "", at::EMPTY_PATH as u32).unwrap();
    let console_statx = statx_to_abi(console);
    assert_eq!(console_statx.stx_mode, 0o020620);
    assert_eq!(console_statx.stx_ino, 1);
    assert_eq!(
        metadata_at(123, "hello.txt", 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
}

#[test]
fn statx_rejects_invalid_pointers_before_the_path() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    assert_eq!(
        dispatch(nr::STATX, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::STATX, 0, 0, 0, 0, USER_LIMIT, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::STATX, 0, 0, 0, 0, USER_LIMIT - 255, 0),
        Errno::EFAULT.as_i64()
    );
    // The path pointer is checked after the 256-byte output buffer.
    assert_eq!(
        dispatch(
            nr::STATX,
            i64::from(at::FDCWD) as u64,
            0,
            0,
            0,
            USER_BASE,
            0
        ),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn metadata_at_handles_fdcwd_absolute_and_empty_paths() {
    use kernel_fs::vfs::S_IFCHR;

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let hello = crate::vfs::stat_path("/hello.txt").unwrap();
    assert_eq!(
        metadata_at(i64::from(at::FDCWD), "/hello.txt", 0).unwrap(),
        hello
    );
    assert_eq!(metadata_at(123, "/hello.txt", 0).unwrap(), hello);
    assert_eq!(
        metadata_at(i64::from(at::FDCWD), "hello.txt", 0).unwrap(),
        hello
    );
    assert_eq!(
        metadata_at(123, "hello.txt", 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        metadata_at(i64::from(at::FDCWD), "", 0).unwrap_err(),
        KernelError::Abi(Errno::ENOENT)
    );

    let console = metadata_at(0, "", at::EMPTY_PATH as u32).unwrap();
    assert_eq!(console.ino, 1);
    assert_eq!(console.mode, S_IFCHR | 0o620);
    assert_eq!(console.size, 0);
    assert_eq!(metadata_at(0, "/", 0).unwrap().ino, 1);

    // A real directory descriptor resolves relative names through its path.
    let root = crate::vfs::open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(metadata_at(root as i64, "hello.txt", 0).unwrap(), hello);
    crate::vfs::close(root).unwrap();
}

#[test]
fn statx_empty_path_accepts_o_path_descriptors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let empty_path = at::EMPTY_PATH as u32;
    let dir = crate::vfs::open(
        "/tmp",
        OpenFlags::PATH | OpenFlags::DIRECTORY | OpenFlags::CLOEXEC,
        Mode::new(0o755),
    )
    .unwrap();
    let dir_meta = metadata_at(dir as i64, "", empty_path).unwrap();
    assert_eq!(dir_meta, crate::vfs::stat_path("/tmp").unwrap());
    let dir_statx = statx_to_abi(dir_meta);
    assert_eq!(dir_statx.stx_mode, dir_meta.mode as u16);
    assert_eq!(dir_statx.stx_mode & 0o170000, 0o040000);
    assert_eq!(dir_statx.stx_ino, dir_meta.ino);
    assert_eq!(
        metadata_at(dir as i64, "", 0).unwrap_err(),
        KernelError::Abi(Errno::ENOENT)
    );
    crate::vfs::close(dir).unwrap();

    let file = crate::vfs::open("/hello.txt", OpenFlags::PATH, Mode::new(0o644)).unwrap();
    let file_meta = metadata_at(file as i64, "", empty_path).unwrap();
    assert_eq!(file_meta, crate::vfs::stat_path("/hello.txt").unwrap());
    let file_statx = statx_to_abi(file_meta);
    assert_eq!(file_statx.stx_mode, file_meta.mode as u16);
    assert_eq!(file_statx.stx_ino, file_meta.ino);
    crate::vfs::close(file).unwrap();

    // Regular descriptors keep working through the same empty-path form.
    let normal = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        metadata_at(normal as i64, "", empty_path).unwrap(),
        file_meta
    );
    crate::vfs::close(normal).unwrap();
}

#[test]
fn mkdirat_resolves_relative_names_through_o_path_directory_fds() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let tmp = crate::vfs::open(
        "/tmp",
        OpenFlags::PATH | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let absolute = resolve_dirfd_nofollow(tmp as i64, "opath-dir").unwrap();
    assert_eq!(absolute, "/tmp/opath-dir");
    crate::vfs::mkdir(&absolute, Mode::new(0o755)).unwrap();
    assert_eq!(
        crate::vfs::stat_path(&absolute).unwrap().mode & 0o170000,
        0o040000
    );
    crate::vfs::rmdir(&absolute).unwrap();
    crate::vfs::close(tmp).unwrap();

    // The same descriptor path systemd uses against the unified hierarchy.
    crate::vfs::mount("/sys/fs/cgroup", "cgroup2", "cgroup2", 0).unwrap();
    let cgroup = crate::vfs::open(
        "/sys/fs/cgroup",
        OpenFlags::PATH | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let absolute = resolve_dirfd_nofollow(cgroup as i64, "init.scope").unwrap();
    assert_eq!(absolute, "/sys/fs/cgroup/init.scope");
    crate::vfs::mkdir(&absolute, Mode::new(0o755)).unwrap();
    assert_eq!(
        crate::vfs::stat_path(&absolute).unwrap().mode & 0o170000,
        0o040000
    );
    let statx = statx_to_abi(metadata_at(cgroup as i64, "", at::EMPTY_PATH as u32).unwrap());
    assert_eq!(statx.stx_mode & 0o170000, 0o040000);
    crate::vfs::close(cgroup).unwrap();
    crate::vfs::umount("/sys/fs/cgroup").unwrap();
}

#[test]
fn resolve_dirfd_handles_absolute_cwd_and_open_directories() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Absolute paths normalize and ignore even a closed descriptor.
    assert_eq!(resolve_dirfd(123, "/a/./b"), Ok(String::from("/a/b")));
    assert_eq!(resolve_dirfd(123, "relative"), Err(Errno::EBADF));
    assert_eq!(
        resolve_dirfd(i64::from(at::FDCWD), "hello.txt"),
        Ok(String::from("/hello.txt"))
    );
    assert_eq!(resolve_dirfd(i64::from(at::FDCWD), ""), Err(Errno::ENOENT));

    let dir = crate::vfs::open(
        "/tmp",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(
        resolve_dirfd(dir as i64, "sub/../file"),
        Ok(String::from("/tmp/file"))
    );
    let file = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(resolve_dirfd(file as i64, "x"), Err(Errno::ENOTDIR));
    crate::vfs::close(file).unwrap();
    crate::vfs::close(dir).unwrap();
    assert_eq!(resolve_dirfd(dir as i64, "x"), Err(Errno::EBADF));
}

#[test]
fn metadata_syscalls_reject_invalid_user_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(dispatch(nr::STAT, 0, 0, 0, 0, 0, 0), Errno::EFAULT.as_i64());
    assert_eq!(
        dispatch(nr::STAT, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::LSTAT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::ACCESS, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSTAT, 999, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSTAT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSTAT, 0, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::NEWFSTATAT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FACCESSAT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn nominal_clock_values_are_plausible() {
    for clockid in [
        CLOCK_REALTIME,
        CLOCK_MONOTONIC,
        CLOCK_PROCESS_CPUTIME_ID,
        CLOCK_THREAD_CPUTIME_ID,
        CLOCK_MONOTONIC_RAW,
        CLOCK_REALTIME_COARSE,
        CLOCK_MONOTONIC_COARSE,
        CLOCK_BOOTTIME,
    ] {
        let timespec = nominal_timespec(clockid).unwrap();
        assert!((0..1_000_000_000).contains(&timespec.tv_nsec));
    }
    assert!(nominal_timespec(CLOCK_REALTIME).unwrap().tv_sec >= REALTIME_EPOCH);
    let before = i64::try_from(kernel_core::arch::monotonic_nanos() / 1_000_000_000).unwrap();
    let monotonic = nominal_timespec(CLOCK_MONOTONIC).unwrap();
    let after = i64::try_from(kernel_core::arch::monotonic_nanos() / 1_000_000_000).unwrap();
    assert!((before..=after).contains(&monotonic.tv_sec));
    assert_eq!(nominal_timespec(-1).unwrap_err(), Errno::EINVAL);
}

#[test]
fn clock_syscalls_validate_clockid_and_pointers() {
    assert_eq!(
        dispatch(nr::CLOCK_GETTIME, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_GETTIME, 99, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_GETTIME, 0, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_GETRES, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_GETRES, 99, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETTIMEOFDAY, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETTIMEOFDAY, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    let now = dispatch(nr::TIME, 0, 0, 0, 0, 0, 0);
    assert!(now >= REALTIME_EPOCH);
    assert_eq!(
        dispatch(nr::TIME, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::NANOSLEEP, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_NANOSLEEP, 99, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_NANOSLEEP, 0, 2, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLOCK_NANOSLEEP, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn readv_and_writev_zero_count_return_zero() {
    for fd in [0, 1, 3, 64] {
        assert_eq!(dispatch(nr::WRITEV, fd, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::READV, fd, 0, 0, 0, 0, 0), 0);
    }
}

#[test]
fn positional_io_ofd_locks_and_fchmodat2_validate_arguments() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    for count in [MAX_IOV_COUNT + 1, u64::MAX] {
        assert_eq!(
            dispatch(nr::PWRITEV, 1, 0, count, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::PREADV, 0, 0, count, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
    // The x86_64 offset is the full 64-bit fourth argument.
    assert_eq!(
        dispatch(nr::PWRITEV, 1, 0, 1, u64::MAX, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PREADV, 0, 0, 1, u64::MAX, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PWRITEV, 64, 0, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::PREADV, 64, 0, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::PWRITE64, 64, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::PWRITE64, 1, 0, 1, u64::MAX, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // OFD locks accept the Linux command numbers and keep EBADF/EFAULT.
    for cmd in [36u64, 37, 38] {
        assert_eq!(
            dispatch(nr::FCNTL, 64, cmd, 0, 0, 0, 0),
            Errno::EBADF.as_i64()
        );
        assert_eq!(
            dispatch(nr::FCNTL, 0, cmd, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }
    // fchmodat2 rejects unknown flags before reading the pathname.
    assert_eq!(
        dispatch(nr::FCHMODAT2, 0, 0, 0o644, 0x2000, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FCHMODAT2, 0, 0, 0o644, at::EMPTY_PATH as u64, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn readv_and_writev_reject_excessive_iovec_counts() {
    for count in [MAX_IOV_COUNT + 1, u64::MAX] {
        assert_eq!(
            dispatch(nr::WRITEV, 1, 0, count, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::READV, 0, 0, count, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
}

#[test]
fn writev_validates_fd_and_iovec_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::WRITEV, 0, 0, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 3, 0, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 64, 0, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 1, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 2, USER_LIMIT, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 1, USER_LIMIT - 4, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::WRITEV, 1, u64::MAX, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn readv_validates_fd_and_iovec_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(dispatch(nr::READV, 1, 0, 1, 0, 0, 0), Errno::EBADF.as_i64());
    assert_eq!(dispatch(nr::READV, 2, 0, 1, 0, 0, 0), Errno::EBADF.as_i64());
    assert_eq!(dispatch(nr::READV, 3, 0, 1, 0, 0, 0), Errno::EBADF.as_i64());
    assert_eq!(
        dispatch(nr::READV, 0, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::READV, 0, USER_LIMIT, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::READV, 0, USER_LIMIT - 4, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::READV, 0, u64::MAX, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn fcntl_models_descriptor_flags_and_duplication() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    assert_eq!(dispatch(nr::FCNTL, 0, F_GETFD, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::FCNTL, 0, F_SETFD, 1, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::FCNTL, 0, F_GETFD, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::FCNTL, 0, F_SETFD, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::FCNTL, 0, F_GETFD, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::FCNTL, 1, F_GETFL, 0, 0, 0, 0),
        i64::from(OpenFlags::WRONLY.bits())
    );
    assert_eq!(dispatch(nr::FCNTL, 1, F_SETFL, 0, 0, 0, 0), 0);

    let dup = dispatch(nr::FCNTL, 0, F_DUPFD, 0, 0, 0, 0);
    assert_eq!(dup, 3);
    assert_eq!(dispatch(nr::FCNTL, 0, F_DUPFD_CLOEXEC, 0, 0, 0, 0), 4);
    assert!(crate::vfs::get_cloexec(4).unwrap());
    crate::vfs::close(3).unwrap();
    crate::vfs::close(4).unwrap();

    assert_eq!(
        dispatch(nr::FCNTL, 999, F_GETFD, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::FCNTL, 999, F_DUPFD, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::FCNTL, 0, 99, USER_BASE, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    setup_vfs();
}

#[test]
fn ioctl_console_requests_validate_fd_and_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::IOCTL, 3, TIOCGWINSZ, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOCTL, 64, TCGETS, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    for fd in 0..3 {
        assert_eq!(
            dispatch(nr::IOCTL, fd, 0xdead, 0, 0, 0, 0),
            Errno::ENOTTY.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCGWINSZ, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCGWINSZ, USER_LIMIT - 7, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TCGETS, USER_LIMIT, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TCGETS, USER_LIMIT - 35, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        for request in [TCSETS, TCSETSW, TCSETSF] {
            assert_eq!(
                dispatch(nr::IOCTL, fd, request, 0, 0, 0, 0),
                Errno::EFAULT.as_i64()
            );
            assert_eq!(
                dispatch(nr::IOCTL, fd, request, USER_LIMIT - 35, 0, 0, 0),
                Errno::EFAULT.as_i64()
            );
        }
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCGPGRP, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCGPGRP, USER_LIMIT - 3, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCSPGRP, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOCTL, fd, TIOCSPGRP, USER_LIMIT - 3, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(dispatch(nr::IOCTL, fd, TIOCNOTTY, 0, 0, 0, 0), 0);
    }
    assert_eq!(ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN, 0x803b);
    assert_eq!(ICRNL, 0x100);
    assert_eq!(OPOST, 0x1);
    assert_eq!(B38400, 0x0f);
    assert_eq!((VMIN, VTIME), (6, 5));
}

#[test]
fn relative_paths_resolve_against_the_root_before_init() {
    assert_eq!(
        resolve_user_path("hello.txt"),
        Ok(String::from("/hello.txt"))
    );
    assert_eq!(resolve_user_path("./a/../b"), Ok(String::from("/b")));
    assert_eq!(resolve_user_path("../../etc"), Ok(String::from("/etc")));
    assert_eq!(resolve_user_path("").unwrap_err(), Errno::EINVAL);
    assert_eq!(resolve_path("/a/./b").unwrap(), "/a/b");
}

#[test]
fn getcwd_checks_size_before_the_pointer() {
    assert_eq!(
        dispatch(nr::GETCWD, 0, 0, 0, 0, 0, 0),
        Errno::ERANGE.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETCWD, 0, 1, 0, 0, 0, 0),
        Errno::ERANGE.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETCWD, 0, 2, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETCWD, USER_LIMIT, 2, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETCWD, u64::MAX, 2, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn chdir_rejects_invalid_user_pointers() {
    assert_eq!(
        dispatch(nr::CHDIR, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CHDIR, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::CHDIR, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn rt_sigaction_validates_sigset_and_pointers() {
    assert_eq!(
        dispatch(nr::RT_SIGACTION, 0, 0, 0, 8, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, 65, 0, 0, 8, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, 2, 0, 0, 7, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, 2, USER_LIMIT, 0, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, 2, 0, USER_LIMIT, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(dispatch(nr::RT_SIGACTION, 2, 0, 0, 8, 0, 0), 0);
    assert_eq!(dispatch(nr::RT_SIGACTION, 64, 0, 0, 8, 0, 0), 0);
}

#[test]
fn rt_sigaction_validates_sigchld_pointers() {
    let sigchld = crate::signals::SIGCHLD;
    assert_eq!(
        dispatch(nr::RT_SIGACTION, sigchld, 0, 0, 7, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, sigchld, USER_LIMIT, 0, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGACTION, sigchld, 0, USER_LIMIT, 8, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // A valid action pointer needs real user memory, which host tests do
    // not map; the store path is exercised by the QEMU diagnostic.
}

#[test]
fn rt_sigprocmask_validates_how_sigset_and_pointers() {
    assert_eq!(
        dispatch(nr::RT_SIGPROCMASK, 0, 0, 0, 7, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGPROCMASK, 3, 0, 0, 8, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::RT_SIGPROCMASK,
            sig::BLOCK as u64,
            USER_LIMIT,
            0,
            8,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
    // Without a process table a non-null set cannot be stored; a null set
    // is a pure query and succeeds.
    for how in [sig::BLOCK, sig::UNBLOCK, sig::SETMASK] {
        assert_eq!(dispatch(nr::RT_SIGPROCMASK, how as u64, 0, 0, 8, 0, 0), 0);
    }
}

#[test]
fn signal_mask_updates_follow_the_how_operation() {
    assert_eq!(
        crate::process::signal_mask_after(0b0011, 0b1100, 0),
        Ok(0b1111)
    );
    assert_eq!(
        crate::process::signal_mask_after(0b1111, 0b0101, 1),
        Ok(0b1010)
    );
    assert_eq!(
        crate::process::signal_mask_after(0b1111, 0b0101, 2),
        Ok(0b0101)
    );
}

#[test]
fn rt_sigpending_writes_an_empty_mask() {
    assert_eq!(
        dispatch(nr::RT_SIGPENDING, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGPENDING, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn rt_sigsuspend_validates_the_mask_and_blocks_outside_the_host() {
    assert_eq!(
        dispatch(nr::RT_SIGSUSPEND, 0, 7, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGSUSPEND, USER_LIMIT, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::RT_SIGSUSPEND, u64::MAX, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // Host tests have no process table: the call is a no-op that reports
    // success instead of blocking forever.
    assert_eq!(dispatch(nr::RT_SIGSUSPEND, 0, 8, 0, 0, 0, 0), 0);
}

#[test]
fn rt_sigreturn_requires_a_live_syscall_frame() {
    assert_eq!(
        dispatch(nr::RT_SIGRETURN, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn kill_checks_targets_and_queues_signals() {
    assert_eq!(dispatch(nr::KILL, 1, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::KILL, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::KILL, u64::MAX, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::KILL, (-2i64) as u64, 0, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::KILL, 999, 0, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    // Host tests have no process table, so live delivery is EAGAIN while
    // the existence check above still succeeds.
    assert_eq!(dispatch(nr::KILL, 1, 9, 0, 0, 0, 0), Errno::EAGAIN.as_i64());
    assert_eq!(
        dispatch(nr::KILL, 999, 9, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::KILL, 1, 65, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::KILL, 1, u64::MAX, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

#[test]
fn tgkill_requires_one_thread_per_process() {
    assert_eq!(dispatch(nr::TGKILL, 1, 1, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::TGKILL, 1, 2, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::TGKILL, 2, 2, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::TGKILL, 1, 1, 65, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TGKILL, 1, 1, 9, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn group_and_session_ids_before_init() {
    assert_eq!(dispatch(nr::GETPGRP, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::GETPGID, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::GETPGID, 1, 0, 0, 0, 0, 0), 1);
    assert_eq!(
        dispatch(nr::GETPGID, 7, 0, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETPGID, 1, 2, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETSID, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(dispatch(nr::GETSID, 0, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::GETSID, 1, 0, 0, 0, 0, 0), 1);
    assert_eq!(
        dispatch(nr::GETSID, 7, 0, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
}

#[test]
fn clone_classifies_fork_like_flags() {
    assert!(clone_is_fork(CLONE_VM));
    assert!(clone_is_fork(CLONE_VFORK));
    assert!(clone_is_fork(CLONE_VM | CLONE_VFORK));
    assert!(clone_is_fork(0));
    assert!(!clone_is_fork(CLONE_VM | CLONE_THREAD));
    assert!(!clone_is_fork(CLONE_THREAD));

    // In host tests there is no syscall frame, so an accepted fork-like
    // clone fails with EAGAIN before touching the process table.
    assert_eq!(
        dispatch(nr::CLONE, CLONE_VM, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLONE, CLONE_VFORK, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLONE, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    // A thread clone needs a live syscall frame; `CLONE_THREAD` alone is
    // rejected before reaching the process table.
    assert_eq!(
        dispatch(nr::CLONE, CLONE_VM | CLONE_THREAD, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLONE, CLONE_THREAD, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::CLONE,
            CLONE_VM | CLONE_THREAD | 0x2000_0000,
            0,
            0,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::VFORK, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn umask_needs_the_process_table() {
    assert_eq!(
        dispatch(nr::UMASK, 0o077, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn poll_and_ppoll_validate_the_user_buffers() {
    // Serializing with the fake-table tests keeps this slot-less probe without
    // a process table even while other tests run in parallel.
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    // No process table is needed while the pointers are invalid.
    assert_eq!(
        dispatch(nr::PPOLL, 0, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::PPOLL, 0, 0, USER_LIMIT, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // A null timespec means "wait forever"; without a process table the call
    // cannot block and reports EAGAIN instead of succeeding.
    assert_eq!(
        dispatch(nr::PPOLL, 0, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
}

#[test]
fn epoll_syscalls_validate_flags_operations_and_buffers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    assert_eq!(
        dispatch(nr::EPOLL_CREATE1, 1, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_CTL, 0, 9, 0, USER_BASE, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // DEL with a non-epoll descriptor fails before the event pointer is read.
    assert_eq!(
        dispatch(nr::EPOLL_CTL, 0, 2, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // ADD/MOD require a readable event pointer.
    assert_eq!(
        dispatch(nr::EPOLL_CTL, 0, 1, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_WAIT, 0, USER_BASE, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_WAIT, 0, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // Descriptor 0 is the console, not an epoll instance.
    assert_eq!(
        dispatch(nr::EPOLL_WAIT, 0, USER_BASE, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_PWAIT, 0, USER_BASE, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // epoll_pwait2 reuses the epoll validation; maxevents is checked before
    // the timespec pointer and an invalid pointer is EFAULT.
    assert_eq!(
        dispatch(nr::EPOLL_PWAIT2, 0, USER_BASE, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_PWAIT2, 0, USER_BASE, 0, USER_LIMIT, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_PWAIT2, 0, USER_BASE, 1, USER_LIMIT, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_PWAIT2, 0, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn poll_validates_count_and_pointer() {
    assert_eq!(dispatch(nr::POLL, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::POLL, 0, MAX_POLL_FDS + 1, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::POLL, 0, 1, 0, 0, 0, 0), Errno::EFAULT.as_i64());
    assert_eq!(
        dispatch(nr::POLL, USER_LIMIT, 1, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::POLL, u64::MAX, 1, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn sendfile_rejects_bad_descriptors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    for in_fd in [1, 2, 3, 64] {
        assert_eq!(
            dispatch(nr::SENDFILE, 1, in_fd, 0, 4, 0, 0),
            Errno::EBADF.as_i64()
        );
    }
    let in_fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    for out_fd in [0, 64, u64::MAX] {
        assert_eq!(
            dispatch(nr::SENDFILE, out_fd, in_fd, 0, 4, 0, 0),
            Errno::EBADF.as_i64()
        );
    }
    crate::vfs::close(in_fd).unwrap();
}

#[test]
fn sendfile_rejects_invalid_offset_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let in_fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    for ptr in [USER_LIMIT, USER_LIMIT - 4, u64::MAX] {
        assert_eq!(
            dispatch(nr::SENDFILE, 1, in_fd, ptr, 4, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }
    crate::vfs::close(in_fd).unwrap();
}

#[test]
fn sendfile_copies_between_files_and_stops_at_eof() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let in_fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let out_fd = crate::vfs::open(
        "/tmp/sendfile-out",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    let copied = dispatch(nr::SENDFILE, out_fd, in_fd, 0, u64::MAX, 0, 0);
    assert_eq!(copied, b"hello from tmpfs\n".len() as i64);

    assert_eq!(crate::vfs::lseek(out_fd, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 32];
    let read = crate::vfs::read(out_fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"hello from tmpfs\n");
    assert_eq!(dispatch(nr::SENDFILE, out_fd, in_fd, 0, 4096, 0, 0), 0);

    crate::vfs::close(in_fd).unwrap();
    crate::vfs::close(out_fd).unwrap();
}

#[test]
fn mount_syscalls_reject_invalid_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();

    assert_eq!(
        dispatch(nr::MOUNT, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOUNT, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOUNT, 0, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOUNT, 0, u64::MAX, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UMOUNT2, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UMOUNT2, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::UMOUNT2, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn pread_reads_at_an_explicit_offset_and_keeps_the_cursor() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let fd = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = [0u8; 16];
    let read = crate::fd::fd_pread(0, fd, &mut buffer, 6).unwrap();
    assert_eq!(&buffer[..read], b"from tmpfs\n");
    // Positional reads never move the descriptor cursor.
    assert_eq!(crate::vfs::lseek(fd, 0, seek::CUR).unwrap(), 0);
    // An offset past EOF reads zero bytes instead of failing.
    assert_eq!(crate::fd::fd_pread(0, fd, &mut buffer, 4096).unwrap(), 0);
    crate::vfs::close(fd).unwrap();
}

#[test]
fn pread_reports_espipe_for_streams_and_ebadf_for_closed_fds() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let mut buffer = [0u8; 4];
    for fd in [0, 1, 2] {
        assert_eq!(
            crate::fd::fd_pread(0, fd, &mut buffer, 0)
                .unwrap_err()
                .as_errno(),
            Errno::ESPIPE
        );
    }
    assert_eq!(
        crate::fd::fd_pread(0, 64, &mut buffer, 0)
            .unwrap_err()
            .as_errno(),
        Errno::EBADF
    );
    let (read, write) = crate::vfs::pipe(false, false).unwrap();
    for fd in [read, write] {
        assert_eq!(
            crate::fd::fd_pread(0, fd, &mut buffer, 0)
                .unwrap_err()
                .as_errno(),
            Errno::ESPIPE
        );
    }
    crate::vfs::close(read).unwrap();
    crate::vfs::close(write).unwrap();

    let epfd = crate::fd::fd_epoll_create(0, false).unwrap();
    assert_eq!(
        crate::fd::fd_pread(0, epfd, &mut buffer, 0)
            .unwrap_err()
            .as_errno(),
        Errno::EINVAL
    );
    crate::vfs::close(epfd).unwrap();
}

#[test]
fn pread64_validates_buffer_offset_and_descriptor() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    assert_eq!(
        dispatch(nr::PREAD64, 0, 0, 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::PREAD64, 0, USER_LIMIT, 4, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // A negative off_t arrives as a large unsigned value.
    assert_eq!(
        dispatch(nr::PREAD64, 0, USER_BASE, 4, u64::MAX, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // A zero count still validates the descriptor without touching the buffer.
    assert_eq!(
        dispatch(nr::PREAD64, 0, 0, 0, 0, 0, 0),
        Errno::ESPIPE.as_i64()
    );
    assert_eq!(
        dispatch(nr::PREAD64, 64, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
}

#[test]
fn madvise_accepts_known_advice_and_rejects_unknown_values() {
    for advice in [
        0u64, 1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 100, 101,
        102, 103,
    ] {
        assert_eq!(dispatch(nr::MADVISE, USER_BASE, 0x1000, advice, 0, 0, 0), 0);
    }
    // Linux accepts a zero length and this no-op does not inspect the address.
    assert_eq!(dispatch(nr::MADVISE, 0, 0, 0, 0, 0, 0), 0);
    for advice in [5u64, 6, 7, 24, u64::MAX] {
        assert_eq!(
            dispatch(nr::MADVISE, USER_BASE, 1, advice, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
}

#[test]
fn readlink_returns_the_symlink_target_and_rejects_non_links() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    crate::vfs::mount_readlink_fixture().unwrap();

    let target = crate::vfs::readlink("/tmp/link").unwrap();
    assert_eq!(target.as_slice(), b"/hello.txt");
    // Relative paths resolve against the test cwd ("/").
    let target = readlink_at(i64::from(at::FDCWD), "tmp/link").unwrap();
    assert_eq!(target.as_slice(), b"/hello.txt");
    // An absolute path is accepted with any descriptor.
    let target = readlink_at(123, "/tmp/link").unwrap();
    assert_eq!(target.as_slice(), b"/hello.txt");
    // A real directory descriptor resolves the link relative to its path.
    let dir = crate::vfs::open(
        "/tmp",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let target = readlink_at(dir as i64, "link").unwrap();
    assert_eq!(target.as_slice(), b"/hello.txt");
    crate::vfs::close(dir).unwrap();
    assert_eq!(
        readlink_at(123, "tmp/link").unwrap_err().as_errno(),
        Errno::EBADF
    );
    assert_eq!(
        crate::vfs::readlink("/hello.txt").unwrap_err().as_errno(),
        Errno::EINVAL
    );
    assert_eq!(
        crate::vfs::readlink("/tmp/missing").unwrap_err().as_errno(),
        Errno::ENOENT
    );

    crate::vfs::umount("/tmp").unwrap();
}

#[test]
fn o_path_nofollow_references_the_symlink_inode() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    crate::vfs::mount_readlink_fixture().unwrap();

    let link = crate::vfs::open(
        "/tmp/link",
        OpenFlags::PATH | OpenFlags::NOFOLLOW,
        Mode::new(0),
    )
    .unwrap();
    let link_meta = crate::vfs::stat_fd(link).unwrap();
    assert_eq!(link_meta.mode & 0o170000, 0o120000);
    assert_eq!(
        metadata_at(link as i64, "", at::EMPTY_PATH as u32).unwrap(),
        link_meta
    );
    // A symlink reference is not a directory for `*at` resolution.
    assert_eq!(
        resolve_dirfd_nofollow(link as i64, "x").unwrap_err(),
        Errno::ENOTDIR
    );
    crate::vfs::close(link).unwrap();
    crate::vfs::umount("/tmp").unwrap();
}

#[test]
fn readlink_syscalls_require_a_positive_size_and_valid_paths() {
    assert_eq!(
        dispatch(nr::READLINK, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::READLINK, 0, USER_BASE, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::READLINKAT, 0, 0, USER_BASE, 1, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::READLINKAT, 0, USER_LIMIT, USER_BASE, 1, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn rlimit_defaults_cover_the_dynamic_fixture() {
    assert_eq!(
        rlimit_for(RLIMIT_STACK).unwrap(),
        Rlimit {
            rlim_cur: 8 * 1024 * 1024,
            rlim_max: 8 * 1024 * 1024,
        }
    );
    assert_eq!(
        rlimit_for(RLIMIT_NOFILE).unwrap(),
        Rlimit {
            rlim_cur: crate::fd::FD_MAX as u64,
            rlim_max: crate::fd::FD_MAX as u64,
        }
    );
    // Data, process count and address space are unlimited.
    for resource in [2u64, 6, 9] {
        let limit = rlimit_for(resource).unwrap();
        assert_eq!(limit.rlim_cur, u64::MAX);
        assert_eq!(limit.rlim_max, u64::MAX);
    }
    // File size is unlimited by default; core dumps are disabled. Unknown
    // resources are EINVAL.
    assert_eq!(rlimit_for(1).unwrap().rlim_cur, u64::MAX);
    assert_eq!(
        rlimit_for(4).unwrap(),
        Rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        }
    );
    for resource in [16u64, u64::MAX] {
        assert_eq!(rlimit_for(resource).unwrap_err(), Errno::EINVAL);
    }
}

#[test]
fn getrlimit_and_prlimit64_validate_arguments() {
    assert_eq!(
        dispatch(nr::GETRLIMIT, 16, USER_BASE, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRLIMIT, RLIMIT_STACK, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETRLIMIT, RLIMIT_STACK, USER_LIMIT, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    // Only pid 0 and the calling process are accepted.
    assert_eq!(
        dispatch(nr::PRLIMIT64, 7, RLIMIT_STACK, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::PRLIMIT64, u64::MAX, RLIMIT_STACK, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    // A null new/old pair is a successful query of the global defaults.
    assert_eq!(dispatch(nr::PRLIMIT64, 0, RLIMIT_STACK, 0, 0, 0, 0), 0);
    let current_pid = crate::process::current_pid();
    assert_eq!(
        dispatch(nr::PRLIMIT64, current_pid, RLIMIT_STACK, 0, 0, 0, 0),
        0
    );
    assert_eq!(
        dispatch(nr::PRLIMIT64, 0, 16, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PRLIMIT64, 0, RLIMIT_STACK, USER_LIMIT, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::PRLIMIT64, 0, RLIMIT_STACK, 0, USER_LIMIT, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn mknod_syscalls_are_dispatched_and_create_fifos() {
    use kernel_fs::vfs::{S_IFCHR, S_IFIFO, S_IFMT};

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Los dos números llegan a su implementación: un path nulo es EFAULT, no
    // ENOSYS, y no inspecciona el modo.
    let fifo_mode = u64::from(S_IFIFO | 0o600);
    assert_eq!(
        dispatch(nr::MKNOD, 0, fifo_mode, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::MKNODAT, at::FDCWD as i64 as u64, 0, fifo_mode, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    // El wrapper del kernel crea la FIFO y el tipo queda en `st_mode`.
    let path = "/tmp/mknod-dispatch-fifo";
    let _ = crate::vfs::unlink(path);
    crate::vfs::mknod(path, Mode::new(S_IFIFO | 0o600), 0).unwrap();
    let metadata = crate::vfs::stat_path(path).unwrap();
    assert_eq!(metadata.mode & S_IFMT, S_IFIFO);
    assert_eq!(metadata.size, 0);
    crate::vfs::unlink(path).unwrap();

    // Los nodos de dispositivo se materializan con sus números `rdev`.
    crate::vfs::mknod(path, Mode::new(S_IFCHR | 0o600), 0x103).unwrap();
    let device = crate::vfs::stat_path(path).unwrap();
    assert_eq!(device.mode & S_IFMT, S_IFCHR);
    assert_eq!(device.rdev, 0x103);
    crate::vfs::unlink(path).unwrap();
    setup_vfs();
}

#[test]
fn sched_getaffinity_reports_one_cpu_and_checks_arguments() {
    assert_eq!(CPU_AFFINITY_MASK.to_le_bytes(), [1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        dispatch(nr::SCHED_GETAFFINITY, 0, 8, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SCHED_GETAFFINITY, 0, 7, USER_BASE, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // Foreign or negative pids are ESRCH before the buffer is inspected.
    for pid in [7u64, u64::MAX] {
        assert_eq!(
            dispatch(nr::SCHED_GETAFFINITY, pid, 8, USER_BASE, 0, 0, 0),
            Errno::ESRCH.as_i64()
        );
    }
}

#[test]
fn socket_syscalls_validate_arguments_and_report_no_stack() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Dominio, tipo y protocolo se validan antes de tocar descriptores.
    // AF_UNIX is supported now; AF_INET6 still reaches the family check.
    assert_eq!(
        dispatch(nr::SOCKET, 10, 2, 0, 0, 0, 0),
        Errno::EAFNOSUPPORT.as_i64()
    );
    let unix = dispatch(nr::SOCKET, 1, 2, 0, 0, 0, 0);
    assert!(unix >= 0, "AF_UNIX datagram socket: {unix}");
    dispatch(nr::CLOSE, unix as u64, 0, 0, 0, 0, 0);
    assert_eq!(
        dispatch(nr::SOCKET, 2, 2, 253, 0, 0, 0),
        Errno::EPROTONOSUPPORT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 2, 99, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // Un socket UDP válido se instala como descriptor y las direcciones
    // cortas no llegan a leer memoria de usuario.
    let udp = dispatch(nr::SOCKET, 2, 2, 0, 0, 0, 0);
    assert!(udp >= 0, "socket UDP: {udp}");
    let udp = udp as u64;
    assert_eq!(
        dispatch(nr::BIND, udp, 0, 8, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::CONNECT, udp, 0, 8, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDTO, udp, 0, 0, 1, 0, 16),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDTO, udp, 0, 0, 0, 0, 16),
        Errno::EDESTADDRREQ.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, 1, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GETSOCKNAME, udp, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SHUTDOWN, udp, 3, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::SHUTDOWN, udp, 0, 0, 0, 0, 0), 0);

    // SOCK_STREAM crea un descriptor TCP; sendto/recvfrom operan sobre el
    // stream conectado y shutdown/read/write sin pila no bloquean.
    let tcp = dispatch(nr::SOCKET, 2, 1, 0, 0, 0, 0);
    assert!(tcp >= 0, "socket TCP: {tcp}");
    let tcp = tcp as u64;
    assert_eq!(
        crate::fd::fd_stat(0, tcp).unwrap().mode,
        kernel_fs::vfs::S_IFSOCK | 0o600
    );
    assert_eq!(
        dispatch(nr::CONNECT, tcp, 0, 8, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // A null destination selects the connected TCP stream; without a stack
    // the send fails with ENETDOWN instead of EOPNOTSUPP.
    assert_eq!(
        dispatch(nr::SENDTO, tcp, 0, 0, 0, 0, 16),
        Errno::ENETDOWN.as_i64()
    );
    // A destination on a connected stream is EISCONN, like Linux.
    assert_eq!(
        dispatch(nr::SENDTO, tcp, 0, 0, 0, USER_BASE, 16),
        Errno::EISCONN.as_i64()
    );
    // recvfrom treats TCP as a read and ignores addr/addrlen. A zero-length
    // read succeeds without reaching the network stack.
    assert_eq!(
        dispatch(nr::RECVFROM, tcp, 0, 0, 0, USER_LIMIT, USER_LIMIT),
        0
    );
    assert_eq!(
        dispatch(nr::RECVFROM, tcp, USER_BASE, 4, 0, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    // Sin pila ambos shutdown son no-ops: no hay puerto que cerrar.
    assert_eq!(dispatch(nr::SHUTDOWN, tcp, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::SHUTDOWN, tcp, 1, 0, 0, 0, 0), 0);

    // listen/accept now exist: the console descriptor is not a socket.
    for number in [nr::ACCEPT, nr::ACCEPT4, nr::LISTEN] {
        assert_eq!(
            dispatch(number, 0, 0, 0, 0, 0, 0),
            Errno::ENOTSOCK.as_i64(),
            "syscall {number}"
        );
    }
    // sendmsg reaches the socket layer (ENOTSOCK on a console fd); socketpair
    // remains unsupported and is not ENOSYS.
    assert_eq!(
        dispatch(nr::SENDMSG, 0, 0, 0, 0, 0, 0),
        Errno::ENOTSOCK.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKETPAIR, 0, 0, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVMSG, 0, 0, 0, 0, 0, 0),
        Errno::ENOTSOCK.as_i64()
    );

    // Sin pila de red, leer es ENETDOWN y no bloquea; escribir un UDP sin
    // peer es EDESTADDRREQ y un TCP sin pila es ENETDOWN.
    let mut buffer = [0u8; 4];
    for (fd, write_errno) in [(udp, Errno::EDESTADDRREQ), (tcp, Errno::ENETDOWN)] {
        assert_eq!(
            crate::fd::fd_read(0, fd, &mut buffer).unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            crate::fd::fd_write(0, fd, b"x").unwrap_err(),
            KernelError::Abi(write_errno)
        );
        dispatch(nr::CLOSE, fd, 0, 0, 0, 0, 0);
    }
    setup_vfs();
}

#[test]
fn socket_type_flags_and_protocols_follow_the_linux_abi() {
    const SOCK_CLOEXEC: u64 = 0x0008_0000;
    const SOCK_NONBLOCK: u64 = 0x0000_0800;
    const IPPROTO_TCP: u64 = 6;
    const IPPROTO_UDP: u64 = 17;

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Both type flags are stripped before matching, and SOCK_CLOEXEC is
    // recorded on the new descriptor.
    let udp = dispatch(
        nr::SOCKET,
        2,
        2 | SOCK_CLOEXEC | SOCK_NONBLOCK,
        IPPROTO_UDP,
        0,
        0,
        0,
    );
    assert!(udp >= 0, "flagged UDP socket: {udp}");
    let udp = udp as u64;
    assert!(crate::fd::fd_get_cloexec(0, udp).unwrap());
    dispatch(nr::CLOSE, udp, 0, 0, 0, 0, 0);

    let tcp = dispatch(
        nr::SOCKET,
        2,
        1 | SOCK_CLOEXEC | SOCK_NONBLOCK,
        IPPROTO_TCP,
        0,
        0,
        0,
    );
    assert!(tcp >= 0, "flagged TCP socket: {tcp}");
    let tcp = tcp as u64;
    assert!(crate::fd::fd_get_cloexec(0, tcp).unwrap());
    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);

    // Protocol 0 keeps the old default and matches both socket types.
    for kind in [1u64, 2] {
        let fd = dispatch(nr::SOCKET, 2, kind, 0, 0, 0, 0);
        assert!(fd >= 0, "socket type {kind}: {fd}");
        dispatch(nr::CLOSE, fd as u64, 0, 0, 0, 0, 0);
    }

    // Explicit protocols must match the socket type; unknown protocols and
    // unknown type bits are rejected before a descriptor is installed.
    assert_eq!(
        dispatch(nr::SOCKET, 2, 2, IPPROTO_TCP, 0, 0, 0),
        Errno::EPROTONOSUPPORT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 2, 1, IPPROTO_UDP, 0, 0, 0),
        Errno::EPROTONOSUPPORT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 2, 1, 99, 0, 0, 0),
        Errno::EPROTONOSUPPORT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 2, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 2, 1 | 0x4, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, 10, 1 | SOCK_CLOEXEC, 0, 0, 0, 0),
        Errno::EAFNOSUPPORT.as_i64()
    );
    setup_vfs();
}

#[test]
fn getsockopt_validates_socket_fds_and_option_arguments() {
    const SOL_SOCKET: u64 = 1;
    const SO_TYPE: u64 = 3;
    const SO_ERROR: u64 = 4;

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Console descriptors are not sockets, and closed descriptors stay EBADF.
    for fd in 0..3 {
        assert_eq!(
            net::sys_getsockopt(fd, SOL_SOCKET, SO_ERROR, 0, 0),
            Errno::ENOTSOCK.as_i64()
        );
    }
    assert_eq!(
        net::sys_getsockopt(99, SOL_SOCKET, SO_ERROR, USER_BASE, USER_BASE),
        Errno::EBADF.as_i64()
    );

    let udp = dispatch(nr::SOCKET, 2, 2, 0, 0, 0, 0);
    assert!(udp >= 0, "socket UDP: {udp}");
    let udp = udp as u64;

    // Unknown levels/options fail before any user pointer is dereferenced.
    assert_eq!(
        net::sys_getsockopt(udp, 6, SO_ERROR, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    assert_eq!(
        net::sys_getsockopt(udp, SOL_SOCKET, 0xdead, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );

    // A supported option still validates the optlen pointer.
    for ptr in [0, USER_LIMIT, u64::MAX] {
        assert_eq!(
            net::sys_getsockopt(udp, SOL_SOCKET, SO_TYPE, 0, ptr),
            Errno::EFAULT.as_i64()
        );
    }

    dispatch(nr::CLOSE, udp, 0, 0, 0, 0, 0);
    setup_vfs();
}

#[test]
fn descriptor_table_grows_past_64_and_reports_emfile() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    let mut opened = Vec::new();
    loop {
        let fd = dispatch(nr::EVENTFD, 0, 0, 0, 0, 0, 0);
        if fd < 0 {
            assert_eq!(fd, Errno::EMFILE.as_i64());
            break;
        }
        opened.push(fd as u64);
        assert!(opened.len() <= crate::fd::FD_MAX);
    }
    assert!(opened.len() > 64);
    assert_eq!(opened.len(), crate::fd::FD_MAX - 3);
    assert_eq!(
        dispatch(nr::EVENTFD, 0, 0, 0, 0, 0, 0),
        Errno::EMFILE.as_i64()
    );
    // Descriptors above the old 64-entry limit remain usable.
    assert_eq!(
        dispatch(
            nr::FCNTL,
            opened.last().copied().unwrap_or(0),
            F_GETFD,
            0,
            0,
            0,
            0
        ),
        0
    );

    // Freeing one slot makes room for exactly one descriptor again.
    assert_eq!(dispatch(nr::CLOSE, opened[0], 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::EVENTFD, 0, 0, 0, 0, 0, 0), opened[0] as i64);

    setup_vfs();
}

#[test]
fn eventfd_syscalls_validate_flags_and_install_descriptors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    // Unknown flag bits are rejected before a descriptor is installed.
    assert_eq!(
        dispatch(nr::EVENTFD2, 0, 2, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EVENTFD2, 0, 0x1_0000, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // eventfd(initval) is eventfd2(initval, 0): no close-on-exec bit.
    let fd = dispatch(nr::EVENTFD, 5, 0, 0, 0, 0, 0);
    assert_eq!(fd, 3);
    assert!(!crate::vfs::get_cloexec(fd as u64).unwrap());
    let mut buffer = [0u8; 8];
    assert_eq!(crate::vfs::read(fd as u64, &mut buffer).unwrap(), 8);
    assert_eq!(u64::from_le_bytes(buffer), 5);

    // Semaphore reads consume one, the nonblocking bit is reported by fcntl
    // and the close-on-exec bit is recorded on the slot.
    let sem = dispatch(
        nr::EVENTFD2,
        2,
        crate::fd::EFD_SEMAPHORE | crate::fd::EFD_NONBLOCK | crate::fd::EFD_CLOEXEC,
        0,
        0,
        0,
        0,
    );
    assert_eq!(sem, 4);
    assert!(crate::vfs::get_cloexec(sem as u64).unwrap());
    assert_eq!(
        crate::vfs::status_flags(sem as u64).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(crate::vfs::read(sem as u64, &mut buffer).unwrap(), 8);
    assert_eq!(u64::from_le_bytes(buffer), 1);
    assert_eq!(crate::vfs::read(sem as u64, &mut buffer).unwrap(), 8);
    assert_eq!(u64::from_le_bytes(buffer), 1);
    assert_eq!(
        crate::vfs::read(sem as u64, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );

    setup_vfs();
}

#[test]
fn statfs_magics_and_capacity_are_coherent() {
    use kernel_abi::statfs as magic;

    assert_eq!(
        super::fs::statfs_for_name("tmpfs", false).f_type,
        magic::TMPFS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("devtmpfs", false).f_type,
        magic::TMPFS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("proc", true).f_type,
        magic::PROC_SUPER_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("cgroup2", false).f_type,
        0x6367_7270
    );
    assert_eq!(
        super::fs::statfs_for_name("ext4", false).f_type,
        magic::EXT4_SUPER_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("rootfs", false).f_type,
        magic::RAMFS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("pipe", false).f_type,
        magic::PIPEFS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("sockfs", false).f_type,
        magic::SOCKFS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("anon_inodefs", false).f_type,
        magic::ANON_INODE_FS_MAGIC
    );
    assert_eq!(
        super::fs::statfs_for_name("proc", true).f_flags & magic::st::RDONLY,
        magic::st::RDONLY
    );

    for (name, readonly) in [
        ("tmpfs", false),
        ("devtmpfs", false),
        ("proc", true),
        ("cgroup2", false),
        ("ext4", false),
        ("rootfs", false),
        ("overlay", false),
    ] {
        let statfs = super::fs::statfs_for_name(name, readonly);
        assert_ne!(statfs.f_type, 0);
        assert!(statfs.f_bsize > 0 && statfs.f_frsize > 0);
        assert_eq!(statfs.f_frsize, statfs.f_bsize);
        assert!(statfs.f_namelen > 0);
        assert!(statfs.f_bfree <= statfs.f_blocks);
        assert!(statfs.f_bavail <= statfs.f_bfree);
        assert!(statfs.f_ffree <= statfs.f_files);
    }
}

#[test]
fn statfs_and_fstatfs_validate_descriptors_and_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    assert_eq!(
        dispatch(nr::STATFS, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::STATFS, USER_LIMIT, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSTATFS, 63, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    // Valid descriptors with a null output buffer fail after classification.
    for fd in [0u64, 1, 2] {
        assert_eq!(
            dispatch(nr::FSTATFS, fd, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::FSTATFS, fd, USER_LIMIT, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }

    let (read_fd, write_fd) = crate::fd::fd_pipe(0, false, false).unwrap();
    let epfd = crate::fd::fd_epoll_create(0, false).unwrap();
    let event_fd = crate::fd::fd_eventfd(0, 0, crate::fd::EFD_NONBLOCK).unwrap();
    let signal_fd = crate::fd::fd_signalfd(0, 1 << 9, crate::fd::SFD_NONBLOCK).unwrap();
    let timer_fd =
        crate::fd::fd_timerfd_create(0, CLOCK_MONOTONIC, crate::fd::TFD_NONBLOCK).unwrap();
    let socket_fd = crate::fd::fd_socket_alloc(0, false).unwrap();

    assert!(matches!(
        crate::fd::fd_fs_class(0, 0),
        Ok(crate::fd::FdFsClass::Console)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, read_fd),
        Ok(crate::fd::FdFsClass::Pipe)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, epfd),
        Ok(crate::fd::FdFsClass::Epoll)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, event_fd),
        Ok(crate::fd::FdFsClass::Eventfd)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, signal_fd),
        Ok(crate::fd::FdFsClass::Signalfd)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, timer_fd),
        Ok(crate::fd::FdFsClass::Timerfd)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, socket_fd),
        Ok(crate::fd::FdFsClass::Socket)
    ));
    assert!(matches!(
        crate::fd::fd_fs_class(0, 0),
        Ok(crate::fd::FdFsClass::Console)
    ));
    assert_eq!(
        crate::fd::fd_fs_class(0, 63).err(),
        Some(KernelError::Abi(Errno::EBADF))
    );

    for fd in [
        read_fd, write_fd, epfd, event_fd, signal_fd, timer_fd, socket_fd,
    ] {
        assert_eq!(
            dispatch(nr::FSTATFS, fd, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        crate::fd::fd_close(0, fd).unwrap();
    }
    setup_vfs();
}

#[test]
fn signalfd4_and_timerfd_syscalls_validate_arguments() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    let signal_bit = crate::signals::signal_bit(crate::signals::SIGUSR1);

    assert_eq!(
        dispatch(nr::SIGNALFD4, u64::MAX, USER_BASE, 4, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SIGNALFD4, u64::MAX, USER_BASE, 8, 0x10, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SIGNALFD4, u64::MAX, 0, 8, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    assert_eq!(
        dispatch(nr::TIMERFD_CREATE, 99, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMERFD_CREATE, CLOCK_MONOTONIC as u64, 0x40, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMERFD_SETTIME, 0, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMERFD_SETTIME, 0, 0x8, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMERFD_GETTIME, 63, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::TIMERFD_GETTIME, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // A valid timerfd with a missing output buffer reaches the copy helper.
    let timer_fd =
        crate::fd::fd_timerfd_create(0, CLOCK_MONOTONIC, crate::fd::TFD_NONBLOCK).unwrap();
    assert_eq!(
        dispatch(nr::TIMERFD_GETTIME, timer_fd, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    crate::fd::fd_close(0, timer_fd).unwrap();

    // The synthetic signal bit is only used to check the mask constant is
    // available to userspace-facing tests.
    assert_eq!(signal_bit, 1 << 9);
    setup_vfs();
}

fn waitid_setup() {
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 1, TaskState::Running);
    crate::process::test_support::set_current(0);
}

fn waitid_cleanup() {
    for slot in 0..crate::process::MAX_PROCESSES {
        crate::process::clear_pending(slot);
    }
    crate::process::test_support::clear();
}

#[test]
fn waitid_validates_selectors_options_and_infop() {
    // At least one of WEXITED/WSTOPPED/WCONTINUED is required.
    assert_eq!(
        dispatch(nr::WAITID, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // Unknown option bits are rejected.
    assert_eq!(
        dispatch(
            nr::WAITID,
            0,
            0,
            USER_BASE,
            (waitid_abi::WEXITED | 0x20) as u64,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    // Unknown idtype is EINVAL; P_PIDFD with a non-pidfd descriptor is EBADF.
    assert_eq!(
        dispatch(
            nr::WAITID,
            7,
            0,
            USER_BASE,
            waitid_abi::WEXITED as u64,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::WAITID,
            3,
            1,
            USER_BASE,
            waitid_abi::WEXITED as u64,
            0,
            0
        ),
        Errno::EBADF.as_i64()
    );
    // P_PID requires a positive id; P_PGID rejects negative ids.
    assert_eq!(
        dispatch(
            nr::WAITID,
            1,
            0,
            USER_BASE,
            waitid_abi::WEXITED as u64,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::WAITID,
            2,
            (-1i64) as u64,
            USER_BASE,
            waitid_abi::WEXITED as u64,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    // A null infop is EFAULT once the selector and options are valid.
    assert_eq!(
        dispatch(nr::WAITID, 0, 0, 0, waitid_abi::WEXITED as u64, 0, 0),
        Errno::EFAULT.as_i64()
    );
}

#[test]
fn waitid_without_children_is_echild() {
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    assert_eq!(
        dispatch(
            nr::WAITID,
            0,
            0,
            USER_BASE,
            waitid_abi::WEXITED as u64,
            0,
            0
        ),
        Errno::ECHILD.as_i64()
    );
    waitid_cleanup();
}

#[test]
fn waitid_wnohang_and_zombie_exit_status() {
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::process::test_support::install_child(1, 2, 1, TaskState::Runnable);
    assert_eq!(
        waitid_test(
            waitid_abi::P_ALL,
            0,
            0x1000,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Running)
    );

    crate::process::test_support::install_child(1, 2, 1, TaskState::Zombie);
    crate::process::test_support::set_exit_status(1, 7 << 8);
    assert_eq!(
        waitid_test(
            waitid_abi::P_ALL,
            0,
            0x1000,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_EXITED,
            status: 7
        }))
    );
    assert!(crate::process::process_info(2).is_none());
    waitid_cleanup();
}

#[test]
fn waitid_wnowait_keeps_the_zombie_reaperable() {
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::process::test_support::install_child(1, 2, 1, TaskState::Zombie);
    crate::process::test_support::set_exit_status(1, 9 << 8);
    assert_eq!(
        waitid_test(
            waitid_abi::P_PID,
            2,
            0x1000,
            waitid_abi::WEXITED | waitid_abi::WNOWAIT | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_EXITED,
            status: 9
        }))
    );
    assert!(crate::process::process_info(2).is_some());
    crate::process::test_support::clear_root(1);
    assert_eq!(crate::process::wait4(-1, 0, 0), Ok(2));
    assert!(crate::process::process_info(2).is_none());
    waitid_cleanup();
}

#[test]
fn waitid_matches_p_all_and_process_groups() {
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::process::test_support::set_pgid(0, 5);
    crate::process::test_support::install_child(1, 2, 1, TaskState::Zombie);
    crate::process::test_support::set_pgid(1, 5);
    crate::process::test_support::set_exit_status(1, 3 << 8);
    crate::process::test_support::install_child(2, 3, 1, TaskState::Zombie);
    crate::process::test_support::set_pgid(2, 6);
    crate::process::test_support::set_exit_status(2, 4 << 8);

    assert_eq!(
        waitid_test(
            waitid_abi::P_PGID,
            5,
            0x1000,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_EXITED,
            status: 3
        }))
    );
    assert_eq!(
        waitid_test(
            waitid_abi::P_ALL,
            0,
            0x1000,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 3,
            code: waitid_abi::CLD_EXITED,
            status: 4
        }))
    );
    waitid_cleanup();
}

#[test]
fn waitid_reports_stop_and_continue_once_per_event() {
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::process::test_support::install_child(1, 2, 1, TaskState::Runnable);
    crate::process::test_support::set_stop_state(1, SIGTSTP);
    assert_eq!(
        waitid_test(
            waitid_abi::P_PID,
            2,
            0x1000,
            waitid_abi::WSTOPPED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_STOPPED,
            status: SIGTSTP as i32
        }))
    );
    assert_eq!(
        waitid_test(
            waitid_abi::P_PID,
            2,
            0x1000,
            waitid_abi::WSTOPPED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Running)
    );

    // WNOWAIT does not consume the stop report.
    crate::process::test_support::set_stop_state(1, SIGTSTP);
    for _ in 0..2 {
        assert_eq!(
            waitid_test(
                waitid_abi::P_PID,
                2,
                0x1000,
                waitid_abi::WSTOPPED | waitid_abi::WNOWAIT | waitid_abi::WNOHANG
            ),
            Ok(WaitIdOutcome::Event(WaitIdEvent {
                pid: 2,
                code: waitid_abi::CLD_STOPPED,
                status: SIGTSTP as i32
            }))
        );
    }

    crate::process::test_support::set_continue_pending(1);
    assert_eq!(
        waitid_test(
            waitid_abi::P_PID,
            2,
            0x1000,
            waitid_abi::WCONTINUED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_CONTINUED,
            status: SIGCONT as i32
        }))
    );
    assert_eq!(
        waitid_test(
            waitid_abi::P_PID,
            2,
            0x1000,
            waitid_abi::WCONTINUED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Running)
    );
    waitid_cleanup();
}

#[test]
fn waitid_siginfo_layout_and_empty_record() {
    let bytes = waitid_siginfo(Some(WaitIdEvent {
        pid: 42,
        code: waitid_abi::CLD_EXITED,
        status: 7,
    }));
    assert_eq!(bytes.len(), 128);
    assert_eq!(i32::from_le_bytes(bytes[0..4].try_into().unwrap()), 17);
    assert_eq!(i32::from_le_bytes(bytes[4..8].try_into().unwrap()), 0);
    assert_eq!(
        i32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        waitid_abi::CLD_EXITED
    );
    assert_eq!(i32::from_le_bytes(bytes[16..20].try_into().unwrap()), 42);
    assert_eq!(i32::from_le_bytes(bytes[20..24].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(bytes[24..28].try_into().unwrap()), 7);

    let empty = waitid_siginfo(None);
    assert_eq!(i32::from_le_bytes(empty[0..4].try_into().unwrap()), 17);
    assert_eq!(i32::from_le_bytes(empty[8..12].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(empty[16..20].try_into().unwrap()), 0);
}

#[test]
fn pidfd_open_and_send_signal_validate_arguments() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::vfs::fd_init(0).unwrap();

    assert_eq!(
        dispatch(nr::PIDFD_OPEN, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_OPEN, (-1i64) as u64, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_OPEN, 999, 0, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_OPEN, 1, 1, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    let fd = dispatch(nr::PIDFD_OPEN, 1, 0, 0, 0, 0, 0);
    assert_eq!(fd, 3);
    assert_eq!(dispatch(nr::FCNTL, fd as u64, F_GETFD, 0, 0, 0, 0), 0);
    // Signal 0 only checks the target; SIGTERM reaches the pre-init table
    // fallback and reports EAGAIN like `kill`.
    assert_eq!(dispatch(nr::PIDFD_SEND_SIGNAL, fd as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(
            nr::PIDFD_SEND_SIGNAL,
            fd as u64,
            kernel_abi::signal::SIGTERM as u64,
            0,
            0,
            0,
            0
        ),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, fd as u64, 65, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, fd as u64, 0, USER_BASE, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, fd as u64, 0, 0, 1, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, 0, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, 999, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );

    crate::fd::fd_close(0, fd as u64).unwrap();
    assert_eq!(
        dispatch(nr::PIDFD_SEND_SIGNAL, fd as u64, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );

    crate::fd::fd_close_all(0);
    crate::vfs::fd_init(0).unwrap();
    waitid_cleanup();
}

#[test]
fn waitid_pidfd_resolves_to_the_target_child() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    waitid_setup();
    crate::vfs::fd_init(0).unwrap();
    crate::process::test_support::install_child(2, 2, 1, TaskState::Runnable);

    let fd = crate::fd::fd_pidfd_open(2, 0).unwrap();
    assert_eq!(
        waitid_test(
            waitid_abi::P_PIDFD,
            fd as i64,
            0,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        ),
        Ok(WaitIdOutcome::Running)
    );

    crate::process::test_support::install_child(2, 2, 1, TaskState::Zombie);
    let outcome = waitid_test(
        waitid_abi::P_PIDFD,
        fd as i64,
        0,
        waitid_abi::WEXITED | waitid_abi::WNOHANG,
    );
    assert!(matches!(
        outcome,
        Ok(WaitIdOutcome::Event(WaitIdEvent {
            pid: 2,
            code: waitid_abi::CLD_EXITED,
            status: 0,
        }))
    ));
    assert_eq!(
        waitid_test(
            waitid_abi::P_PIDFD,
            fd as i64,
            0,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        )
        .unwrap_err(),
        KernelError::Abi(Errno::ECHILD)
    );
    assert_eq!(
        waitid_test(
            waitid_abi::P_PIDFD,
            63,
            0,
            waitid_abi::WEXITED | waitid_abi::WNOHANG
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    crate::fd::fd_close_all(0);
    crate::vfs::fd_init(0).unwrap();
    waitid_cleanup();
}

#[test]
fn inotify_init_and_watch_dispatch_validate_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();

    assert_eq!(
        dispatch(nr::INOTIFY_INIT1, 0xdead, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let flags = u64::from(OpenFlags::NONBLOCK.bits() | OpenFlags::CLOEXEC.bits());
    let fd = dispatch(nr::INOTIFY_INIT1, flags, 0, 0, 0, 0, 0);
    assert!(fd >= 0);
    let fd = fd as u64;
    assert_ne!(
        crate::fd::fd_status_flags(0, fd).unwrap() & OpenFlags::NONBLOCK.bits(),
        0
    );
    assert!(crate::fd::fd_get_cloexec(0, fd).unwrap());
    assert_eq!(
        dispatch(nr::INOTIFY_ADD_WATCH, fd, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::INOTIFY_ADD_WATCH, fd, 0, 0x100, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::INOTIFY_RM_WATCH, 63, 1, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    crate::fd::fd_close(0, fd).unwrap();

    let fd = dispatch(nr::INOTIFY_INIT, 0, 0, 0, 0, 0, 0);
    assert!(fd >= 0);
    crate::fd::fd_close(0, fd as u64).unwrap();
    assert_eq!(
        dispatch(nr::INOTIFY_INIT1, 0x8000_0000, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
}

#[test]
fn sysfs_dev_link_o_path_nofollow_stays_a_symlink() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_vfs();
    crate::vfs::mount("/sys", "sysfs", "sysfs", 0).unwrap();
    let fd = crate::vfs::open(
        "/sys/dev/char/226:0",
        OpenFlags::PATH | OpenFlags::NOFOLLOW,
        Mode::new(0),
    )
    .unwrap();
    let meta = crate::vfs::stat_fd(fd).unwrap();
    println!("META {:o}", meta.mode);
    assert_eq!(meta.mode & 0o170000, 0o120000, "mode {:o}", meta.mode);
    crate::vfs::close(fd).unwrap();
    crate::vfs::umount("/sys").unwrap();
}
