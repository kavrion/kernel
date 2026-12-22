//! Host tests for classic BPF verification, seccomp actions and syscalls.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_ADMIN;
use kernel_abi::seccomp::{
    AUDIT_ARCH_X86_64, BPF_MAXINSNS, SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_NEW_LISTENER,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
    SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
    SeccompData, SockFilter,
};
use kernel_abi::signal::SIGSYS;
use kernel_abi::syscall::nr;
use kernel_core::KernelError;
use kernel_core::task::TaskState;

use crate::process::test_support;
use crate::process::{CapabilitySets, Credentials};
use crate::syscall::dispatch;

use super::*;

const PAGE_BASE: usize = 0x005B_0000;
const PAGE_SIZE: usize = 0x8000;

fn scratch_page() -> u64 {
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
    static PAGE: AtomicU64 = AtomicU64::new(0);
    let current = PAGE.load(Ordering::Relaxed);
    if current != 0 {
        return current;
    }
    // SAFETY: test-only fixed anonymous mapping in the low user window; the
    // arguments match the Linux mmap ABI.
    let ptr = unsafe {
        mmap(
            PAGE_BASE as *mut c_void,
            PAGE_SIZE,
            1 | 2,
            0x02 | 0x20 | 0x10_0000,
            -1,
            0,
        )
    };
    assert_ne!(ptr as isize, -1);
    PAGE.store(ptr as u64, Ordering::Relaxed);
    ptr as u64
}

fn write_program(page: u64, filters: &[SockFilter]) -> u64 {
    let filter_ptr = page + 0x100;
    for (index, insn) in filters.iter().enumerate() {
        let base = (filter_ptr as usize + index * 8) as *mut u8;
        let bytes = [
            insn.code.to_le_bytes()[0],
            insn.code.to_le_bytes()[1],
            insn.jt,
            insn.jf,
            insn.k.to_le_bytes()[0],
            insn.k.to_le_bytes()[1],
            insn.k.to_le_bytes()[2],
            insn.k.to_le_bytes()[3],
        ];
        // SAFETY: `base` is inside the mapped scratch page.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), base, 8) };
    }
    let fprog = page as *mut u8;
    // SAFETY: mapped scratch page; SockFprog layout is len@0, filter@8.
    unsafe {
        core::ptr::write_bytes(fprog, 0, 16);
        *(fprog as *mut u16) = filters.len() as u16;
        *(fprog.add(8) as *mut u64) = filter_ptr;
    }
    page
}

fn setup() {
    crate::process::test_support::clear();
    crate::process::seccomp_reset_all();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    test_support::set_credentials(0, Credentials::root());
}

fn cleanup() {
    crate::process::seccomp_reset_all();
    test_support::clear();
}

fn nonroot_caps(caps: &[u32]) -> Credentials {
    let mut mask = 0u64;
    for cap in caps {
        mask |= 1u64 << cap;
    }
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.suid = 1000;
    creds.gid = 1000;
    creds.egid = 1000;
    creds.sgid = 1000;
    creds.fsuid = 1000;
    creds.fsgid = 1000;
    creds.caps = CapabilitySets::empty();
    creds.caps.effective = mask;
    creds.caps.permitted = mask;
    creds.caps.bounding = CapabilitySets::ALL_KNOWN;
    creds
}

fn load_nr() -> SockFilter {
    SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter {
        code: 0x15,
        jt,
        jf,
        k,
    }
}

fn ret(k: u32) -> SockFilter {
    SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    }
}

fn deny_nr_filter(nr: u32, action: u32) -> Vec<SockFilter> {
    alloc::vec![
        load_nr(),
        jeq(nr, 0, 1),
        ret(action),
        ret(SECCOMP_RET_ALLOW),
    ]
}

fn arch_filter() -> Vec<SockFilter> {
    alloc::vec![
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        },
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        ret(SECCOMP_RET_ALLOW),
    ]
}

#[test]
fn verifier_rejects_malformed_programs_and_accepts_valid_ones() {
    let valid = deny_nr_filter(39, SECCOMP_RET_ERRNO | 1);
    assert_eq!(verify_filter(&valid), Ok(()));

    assert_eq!(verify_filter(&[]), Err(KernelError::Abi(Errno::EINVAL)));
    let too_long = alloc::vec![ret(SECCOMP_RET_ALLOW); BPF_MAXINSNS + 1];
    assert_eq!(
        verify_filter(&too_long),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // Invalid opcode.
    let bad_opcode = alloc::vec![
        SockFilter {
            code: 0xff,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_filter(&bad_opcode),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // Misaligned and out-of-range seccomp_data loads.
    for offset in [1u32, 2, 64, 100] {
        let bad = alloc::vec![
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: offset,
            },
            ret(SECCOMP_RET_ALLOW),
        ];
        assert_eq!(
            verify_filter(&bad),
            Err(KernelError::Abi(Errno::EINVAL)),
            "offset {offset}"
        );
    }
    // Indirect loads and pointer-like operations are rejected.
    let indirect = alloc::vec![
        SockFilter {
            code: 0x40,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_filter(&indirect),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    // Jumps past the end and missing final RET.
    let jump_out = alloc::vec![load_nr(), jeq(0, 5, 0), ret(SECCOMP_RET_ALLOW)];
    assert_eq!(
        verify_filter(&jump_out),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    let no_ret = alloc::vec![load_nr()];
    assert_eq!(verify_filter(&no_ret), Err(KernelError::Abi(Errno::EINVAL)));
    // Division by an immediate zero and unsupported actions.
    let div_zero = alloc::vec![
        SockFilter {
            code: 0x34,
            jt: 0,
            jf: 0,
            k: 0,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_filter(&div_zero),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    for action in [SECCOMP_RET_TRACE, SECCOMP_RET_USER_NOTIF, 0x1234_0000] {
        let bad = alloc::vec![ret(action)];
        assert_eq!(
            verify_filter(&bad),
            Err(KernelError::Abi(Errno::EINVAL)),
            "action {action:#x}"
        );
    }
    // Scratch memory out of bounds.
    let bad_mem = alloc::vec![
        SockFilter {
            code: 0x02,
            jt: 0,
            jf: 0,
            k: 16,
        },
        ret(SECCOMP_RET_ALLOW),
    ];
    assert_eq!(
        verify_filter(&bad_mem),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn interpreter_evaluates_nr_arch_args_and_errno_data() {
    let filter = deny_nr_filter(39, SECCOMP_RET_ERRNO | 13);
    assert_eq!(verify_filter(&filter), Ok(()));
    let mut data = SeccompData {
        nr: 39,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0x1000,
        args: [0; 6],
    };
    assert_eq!(run_program(&filter, &data), SeccompResult::Errno(13));
    data.nr = 186;
    assert_eq!(run_program(&filter, &data), SeccompResult::Allow);

    // Argument word loads (args[0] low word at offset 16, high at 20).
    let arg_filter = alloc::vec![
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 16,
        },
        jeq(0x1122_3344, 0, 1),
        ret(SECCOMP_RET_ALLOW),
        ret(SECCOMP_RET_ERRNO | 1),
    ];
    assert_eq!(verify_filter(&arg_filter), Ok(()));
    let mut data = SeccompData {
        nr: 0,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0,
        args: [0x1122_3344, 0, 0, 0, 0, 0],
    };
    assert_eq!(run_program(&arg_filter, &data), SeccompResult::Allow);
    data.args[0] = 0x1122_3355;
    assert_eq!(run_program(&arg_filter, &data), SeccompResult::Errno(1));

    // Architecture mismatch kills the process.
    let arch = arch_filter();
    assert_eq!(verify_filter(&arch), Ok(()));
    let data = SeccompData {
        nr: 0,
        arch: 0xC000_00B7, // AArch64
        instruction_pointer: 0,
        args: [0; 6],
    };
    assert_eq!(run_program(&arch, &data), SeccompResult::KillProcess);
    let data = SeccompData {
        arch: AUDIT_ARCH_X86_64,
        ..data
    };
    assert_eq!(run_program(&arch, &data), SeccompResult::Allow);
}

#[test]
fn syscall_filters_allow_deny_errno_log_and_kill_actions() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();

    // ERRNO action denies getpid with EPERM and allows gettid.
    let filter = deny_nr_filter(
        nr::GETPID as u32,
        SECCOMP_RET_ERRNO | Errno::EPERM.as_i32() as u32,
    );
    assert_eq!(verify_filter(&filter), Ok(()));
    install_filter(filter.clone(), false).unwrap();
    assert_eq!(
        dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0),
        -i64::from(Errno::EPERM.as_i32())
    );
    assert_eq!(dispatch(nr::GETTID, 0, 0, 0, 0, 0, 0), 1);

    // LOG and ALLOW both let the call run.
    reset(0);
    install_filter(alloc::vec![load_nr(), ret(SECCOMP_RET_LOG)], false).unwrap();
    assert!(dispatch(nr::GETTID, 0, 0, 0, 0, 0, 0) > 0);
    reset(0);
    install_filter(alloc::vec![load_nr(), ret(SECCOMP_RET_ALLOW)], false).unwrap();
    assert!(dispatch(nr::GETTID, 0, 0, 0, 0, 0, 0) > 0);

    let sigsys_bit = 1u64 << (SIGSYS - 1);

    // KILL_THREAD terminates the calling slot immediately and does not rely
    // on a deliverable SIGSYS.
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(0);
    install_filter(
        deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_KILL_THREAD),
        false,
    )
    .unwrap();
    assert_eq!(
        dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0),
        Errno::ENOSYS.as_i64()
    );
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    assert_eq!(test_support::state(1), Some(TaskState::Runnable));
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);

    // KILL_PROCESS terminates every thread of the group immediately.
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    install_filter(
        deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_KILL_PROCESS),
        false,
    )
    .unwrap();
    assert_eq!(
        dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0),
        Errno::ENOSYS.as_i64()
    );
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    assert_eq!(test_support::state(1), None);
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);

    // TRAP forces SIGSYS pending even when the caller blocked SIGSYS, so a
    // blocked signal can never swallow the seccomp verdict.
    setup();
    test_support::set_sig_blocked(0, sigsys_bit);
    install_filter(deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_TRAP), false).unwrap();
    assert_eq!(
        dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0),
        Errno::ENOSYS.as_i64()
    );
    assert_ne!(test_support::sig_pending(0) & sigsys_bit, 0);
    assert_ne!(test_support::state(0), Some(TaskState::Zombie));

    cleanup();
}

#[test]
fn seccomp_syscall_requires_no_new_privs_or_cap_sys_admin() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    let page = scratch_page();
    let program = write_program(
        page,
        &deny_nr_filter(nr::GETTID as u32, SECCOMP_RET_ERRNO | 1),
    );

    // Unprivileged caller without no_new_privs is denied.
    test_support::set_credentials(0, nonroot_caps(&[]));
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        Errno::EACCES.as_i64()
    );

    // PR_SET_NO_NEW_PRIVS is irreversible and reported by PR_GET_NO_NEW_PRIVS.
    assert_eq!(
        dispatch(nr::PRCTL, 38, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::PRCTL, 38, 1, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::PRCTL, 39, 0, 0, 0, 0, 0), 1);
    assert_eq!(dispatch(nr::PRCTL, 38, 1, 0, 0, 0, 0), 0);

    // With no_new_privs the filter installs and enforces gettid.
    assert_eq!(dispatch(nr::PRCTL, 38, 1, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(dispatch(nr::GETTID, 0, 0, 0, 0, 0, 0), -1);

    // Root/CAP_SYS_ADMIN can install a filter without no_new_privs.
    reset(0);
    test_support::set_credentials(0, Credentials::root());
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        0
    );
    reset(0);
    test_support::set_credentials(0, nonroot_caps(&[CAP_SYS_ADMIN]));
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        0
    );

    cleanup();
}

#[test]
fn syscall_validation_and_action_queries() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    let page = scratch_page();
    let program = write_program(
        page,
        &deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_ERRNO | 1),
    );

    // Invalid flags and pointers.
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0x100,
            program,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            0,
            0,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            u64::from(SECCOMP_FILTER_FLAG_NEW_LISTENER),
            program,
            0,
            0,
            0
        ),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            u64::from(SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
            program,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            u64::from(SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW),
            program,
            0,
            0,
            0
        ),
        0
    );
    // Invalid action bases are rejected by the verifier.
    let bad = write_program(page, &[ret(0x1234_0000)]);
    test_support::set_credentials(0, nonroot_caps(&[CAP_SYS_ADMIN]));
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            bad,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );

    // GET_ACTION_AVAIL and GET_NOTIF_SIZES.
    let action_ptr = page + 0x800;
    for (action, expected) in [
        (SECCOMP_RET_ALLOW, 0),
        (SECCOMP_RET_ERRNO, 0),
        (SECCOMP_RET_KILL_PROCESS, 0),
        (SECCOMP_RET_KILL_THREAD, 0),
        (SECCOMP_RET_TRAP, 0),
        (SECCOMP_RET_LOG, 0),
        (SECCOMP_RET_TRACE, Errno::EOPNOTSUPP.as_i64()),
        (SECCOMP_RET_USER_NOTIF, Errno::EOPNOTSUPP.as_i64()),
    ] {
        // SAFETY: action_ptr is inside the mapped scratch page.
        unsafe { core::ptr::write_unaligned(action_ptr as *mut u32, action) };
        assert_eq!(
            dispatch(
                nr::SECCOMP,
                u64::from(SECCOMP_GET_ACTION_AVAIL),
                0,
                action_ptr,
                0,
                0,
                0
            ),
            expected,
            "action {action:#x}"
        );
    }
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_GET_ACTION_AVAIL),
            1,
            action_ptr,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_GET_NOTIF_SIZES),
            0,
            action_ptr,
            0,
            0,
            0
        ),
        Errno::EOPNOTSUPP.as_i64()
    );
    cleanup();
}

#[test]
fn tsync_synchronizes_all_threads_of_the_group() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(1);
    test_support::set_credentials(0, nonroot_caps(&[CAP_SYS_ADMIN]));
    test_support::set_credentials(1, nonroot_caps(&[CAP_SYS_ADMIN]));
    let page = scratch_page();
    let program = write_program(
        page,
        &deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_ERRNO | 1),
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            u64::from(SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
            program,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), -1);
    test_support::set_current(0);
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), -1);

    cleanup();
}

#[test]
fn non_tsync_filter_only_applies_to_calling_thread() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    test_support::install_thread(1, 101, 100, 0, TaskState::Runnable);
    test_support::set_current(1);
    let page = scratch_page();
    let program = write_program(
        page,
        &deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_ERRNO | 1),
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), -1);
    test_support::set_current(0);
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), 1);
    cleanup();
}

#[test]
fn filters_and_no_new_privs_inherit_across_fork_and_preserve_on_exec() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    let page = scratch_page();
    let program = write_program(
        page,
        &deny_nr_filter(nr::GETPID as u32, SECCOMP_RET_ERRNO | 1),
    );
    assert_eq!(dispatch(nr::PRCTL, 38, 1, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_FILTER),
            0,
            program,
            0,
            0,
            0
        ),
        0
    );

    test_support::install_child(1, 101, 100, TaskState::Runnable);
    inherit(0, 1);
    test_support::set_current(1);
    assert!(no_new_privs());
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), -1);

    // Simulate the exec credential hook: seccomp state is preserved.
    let mut creds = Credentials::root();
    crate::process::apply_exec_credentials_current(
        &mut creds,
        &crate::process::ExecImage::default(),
    );
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), -1);

    // Resetting a freed slot drops its filters.
    reset(1);
    assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), 1);
    cleanup();
}

#[test]
fn strict_mode_only_allows_the_four_classic_syscalls() {
    let _vfs_lock = crate::vfs::TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    let _ = crate::vfs::init();
    setup();
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_STRICT),
            1,
            0,
            0,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SECCOMP,
            u64::from(SECCOMP_SET_MODE_STRICT),
            0,
            0,
            0,
            0,
            0
        ),
        0
    );
    assert_eq!(
        dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0),
        Errno::ENOSYS.as_i64()
    );
    let sigsys_bit = 1u64 << (SIGSYS - 1);
    assert_eq!(test_support::sig_pending(0) & sigsys_bit, 0);
    assert_eq!(test_support::state(0), Some(TaskState::Zombie));
    cleanup();
}
