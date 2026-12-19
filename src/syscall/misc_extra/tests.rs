//! Host tests for `add_key`, `name_to_handle_at`, `bpf` and `rseq`.

use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::task::TaskState;

use crate::process::Credentials;
use crate::process::test_support::{self, TABLE_TEST_LOCK};
use crate::syscall::dispatch;
use crate::vfs::{self, TEST_LOCK};

const PAGE_BASE: usize = 0x006A_0000;
const AT_FDCWD: u64 = (-100i32) as u32 as u64;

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
    // SAFETY: test-only fixed anonymous mapping in the low user window.
    let ptr = unsafe {
        mmap(
            PAGE_BASE as *mut c_void,
            0x1000,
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

fn write_bytes(page: u64, offset: usize, bytes: &[u8]) {
    // SAFETY: offset stays inside the mapped scratch page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (page + offset as u64) as *mut u8,
            bytes.len(),
        );
    }
}

fn setup() {
    vfs::init().unwrap();
    vfs::fd_close_all(0);
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::seccomp_reset_all();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_credentials(0, Credentials::root());
    test_support::set_current(0);
    vfs::fd_init(0).unwrap();
    let _ = vfs::unlink("/extra-handle");
}

fn cleanup() {
    let _ = vfs::unlink("/extra-handle");
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
}

#[test]
fn add_key_validates_and_reports_unsupported() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x000, b"user\0");
    write_bytes(page, 0x020, b"description\0");
    write_bytes(page, 0x060, b"payload");
    assert_eq!(
        dispatch(nr::ADD_KEY, page, page + 0x020, page + 0x060, 7, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::ADD_KEY, 0, page + 0x020, page + 0x060, 7, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::ADD_KEY, page, page + 0x030, page + 0x060, 7, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::ADD_KEY,
            page,
            page + 0x020,
            page + 0x060,
            64 * 1024,
            0,
            0
        ),
        Errno::E2BIG.as_i64()
    );
    assert_eq!(
        dispatch(nr::ADD_KEY, page, page + 0x020, u64::MAX, 7, 0, 0),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}

#[test]
fn name_to_handle_at_validates_and_reports_unsupported() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    let file = vfs::open(
        "/extra-handle",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(file).unwrap();
    write_bytes(page, 0x200, b"/extra-handle\0");
    write_bytes(page, 0x100, &64u32.to_le_bytes());
    write_bytes(page, 0x104, &0u32.to_le_bytes());
    write_bytes(page, 0x240, b"/extra-missing\0");

    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x200,
            page + 0x100,
            page + 0x120,
            0,
            0,
        ),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x200,
            page + 0x100,
            page + 0x120,
            1,
            0,
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x200,
            0,
            page + 0x120,
            0,
            0,
        ),
        Errno::EFAULT.as_i64()
    );
    write_bytes(page, 0x100, &200u32.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x200,
            page + 0x100,
            page + 0x120,
            0,
            0,
        ),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 0x100, &64u32.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x200,
            page + 0x100,
            u64::MAX,
            0,
            0,
        ),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            page + 0x240,
            page + 0x100,
            page + 0x120,
            0,
            0,
        ),
        Errno::ENOENT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::NAME_TO_HANDLE_AT,
            AT_FDCWD,
            0,
            page + 0x100,
            page + 0x120,
            0,
            0,
        ),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}

#[test]
fn bpf_and_rseq_validate_inputs_before_unsupported_errors() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();

    assert_eq!(
        dispatch(nr::BPF, 0, page, 16, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::BPF, 64, page, 16, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::BPF, (-1i64) as u64, page, 16, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::BPF, 0, page, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::BPF, 0, 0, 16, 0, 0, 0), Errno::EINVAL.as_i64());
    assert_eq!(
        dispatch(nr::BPF, 0, u64::MAX, 16, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    assert_eq!(
        dispatch(nr::RSEQ, page + 0x300, 32, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::RSEQ, page + 0x300, 31, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RSEQ, 0, 32, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::RSEQ, page + 0x300, 32, 2, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::RSEQ, page + 0x300, 0, 1, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::RSEQ, 0, 0, 1, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::RSEQ, page + 0x300, 32, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RSEQ, u64::MAX, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}

#[test]
fn ioperm_and_get_mempolicy_validate_arguments() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();

    // Port range checked first, then EPERM because no I/O bitmap exists.
    assert_eq!(
        dispatch(nr::IOPERM, 0, 8, 1, 0, 0, 0),
        Errno::EPERM.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOPERM, 65_535, 2, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOPERM, u64::MAX, 1, 1, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    let mode_ptr = page + 0x500;
    let mask_ptr = page + 0x540;
    write_bytes(mode_ptr, 0, &0x5555_5555i32.to_le_bytes());
    write_bytes(mask_ptr, 0, &[0xffu8; 16]);
    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, mode_ptr, mask_ptr, 64, 0, 0, 0),
        0
    );
    // SAFETY: mode_ptr is inside the mapped scratch page.
    let mode = unsafe { (mode_ptr as *const i32).read_unaligned() };
    assert_eq!(mode, 0);
    // SAFETY: mask_ptr..mask_ptr+8 stays inside the mapped scratch page.
    let mask = unsafe { (mask_ptr as *const u64).read_unaligned() };
    assert_eq!(mask, 0);

    write_bytes(mask_ptr, 0, &[0xffu8; 16]);
    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, mode_ptr, mask_ptr, 64, 0, 4, 0),
        0
    );
    // SAFETY: mask_ptr..mask_ptr+8 stays inside the mapped scratch page.
    let mask = unsafe { (mask_ptr as *const u64).read_unaligned() };
    assert_eq!(mask, 1);

    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, mode_ptr, mask_ptr, 64, 0, 0x80, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, mode_ptr, mask_ptr, 4096, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::GET_MEMPOLICY, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::GET_MEMPOLICY, 0, u64::MAX, 64, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}
