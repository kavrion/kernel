//! Host tests for UTS namespace syscalls and `/proc/.../ns/uts`.

use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::UtsName;
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::task::TaskState;

use crate::process::test_support::{self, TABLE_TEST_LOCK};
use crate::process::{CapabilitySets, Credentials};
use crate::syscall::dispatch;
use crate::vfs::{self, TEST_LOCK};

const PAGE_BASE: usize = 0x005E_0000;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;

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

fn read_bytes(page: u64, offset: usize, len: usize) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; len];
    // SAFETY: offset stays inside the mapped scratch page.
    unsafe {
        core::ptr::copy_nonoverlapping((page + offset as u64) as *const u8, out.as_mut_ptr(), len);
    }
    out
}

fn nonroot() -> Credentials {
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
    creds
}

fn setup() {
    vfs::init().unwrap();
    vfs::fd_close_all(0);
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::uts::reset_namespaces();
    crate::process::seccomp_reset_all();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_credentials(0, Credentials::root());
    test_support::set_current(0);
    vfs::fd_init(0).unwrap();
}

fn cleanup() {
    vfs::reset_namespaces();
    crate::process::uts::reset_namespaces();
    test_support::clear();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
}

fn set_name(page: u64, nr: u64, text: &[u8]) -> i64 {
    write_bytes(page, 0, text);
    dispatch(nr, page, text.len() as u64, 0, 0, 0, 0)
}

fn uname_bytes(page: u64) -> UtsName {
    write_bytes(page, 0x100, &[0u8; core::mem::size_of::<UtsName>()]);
    assert_eq!(dispatch(nr::UNAME, page + 0x100, 0, 0, 0, 0, 0), 0);
    let bytes = read_bytes(page, 0x100, core::mem::size_of::<UtsName>());
    let mut uts = UtsName::default();
    // SAFETY: both values are plain byte arrays with identical size.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&mut uts as *mut UtsName).cast::<u8>(),
            bytes.len(),
        );
    }
    uts
}

fn field(bytes: &[u8; 65]) -> &[u8] {
    let len = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..len]
}

#[test]
fn sethostname_setdomainname_and_uname_reflect_current_namespace() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();

    assert_eq!(set_name(page, nr::SETHOSTNAME, b"labhost"), 0);
    assert_eq!(set_name(page, nr::SETDOMAINNAME, b"lab.test"), 0);
    let uts = uname_bytes(page);
    assert_eq!(field(&uts.nodename), b"labhost");
    assert_eq!(field(&uts.domainname), b"lab.test");
    assert_eq!(field(&uts.sysname), b"Linux");
    assert_eq!(
        field(&uts.release),
        kernel_abi::identity::RELEASE.as_bytes()
    );
    assert_eq!(
        field(&uts.version),
        kernel_abi::identity::VERSION.as_bytes()
    );
    assert_eq!(
        field(&uts.machine),
        kernel_abi::identity::MACHINE.as_bytes()
    );

    let too_long = [b'x'; 65];
    assert_eq!(
        set_name(page, nr::SETHOSTNAME, &too_long),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        set_name(page, nr::SETDOMAINNAME, &too_long),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETHOSTNAME, page, (-1i64) as u64, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETHOSTNAME, 0, 4, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETDOMAINNAME, 0, 4, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    test_support::set_credentials(0, nonroot());
    assert_eq!(
        set_name(page, nr::SETHOSTNAME, b"denied"),
        Errno::EPERM.as_i64()
    );
    assert_eq!(
        set_name(page, nr::SETDOMAINNAME, b"denied"),
        Errno::EPERM.as_i64()
    );
    test_support::set_credentials(0, Credentials::root());

    cleanup();
}

#[test]
fn unshare_newuts_isolates_and_ns_uts_descriptor_supports_setns() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();

    assert_eq!(
        dispatch(nr::UNSHARE, CLONE_NEWUSER, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::UNSHARE, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWPID, 0, 0, 0, 0, 0), 0);
    assert_eq!(set_name(page, nr::SETHOSTNAME, b"base"), 0);

    test_support::install(1, 101, TaskState::Running);
    test_support::set_credentials(1, Credentials::root());

    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWUTS, 0, 0, 0, 0, 0), 0);
    assert_eq!(set_name(page, nr::SETHOSTNAME, b"private"), 0);
    assert_eq!(field(&uname_bytes(page).nodename), b"private");

    test_support::set_current(1);
    assert_eq!(field(&uname_bytes(page).nodename), b"base");
    test_support::set_current(0);

    let link = vfs::readlink("/proc/101/ns/uts").expect("readlink ns/uts");
    assert_eq!(link, b"uts:[1]");
    let self_link = vfs::readlink("/proc/self/ns/uts").expect("self readlink");
    assert!(self_link.starts_with(b"uts:["));
    assert_ne!(self_link, link);
    assert_eq!(
        vfs::stat_path("/proc/self/ns/uts").unwrap().mode & kernel_fs::vfs::S_IFMT,
        kernel_fs::vfs::S_IFLNK
    );

    let ns_fd = vfs::fd_open(
        0,
        "/proc/101/ns/uts",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0),
    )
    .unwrap();
    let mnt_fd = vfs::fd_open(
        0,
        "/proc/101/ns/mnt",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(
        dispatch(nr::SETNS, mnt_fd, CLONE_NEWUTS, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETNS, ns_fd, CLONE_NEWNS, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::SETNS, ns_fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(field(&uname_bytes(page).nodename), b"base");
    assert_eq!(
        dispatch(nr::SETNS, ns_fd, CLONE_NEWUSER, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETNS, 999, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    vfs::close(mnt_fd).unwrap();
    vfs::close(ns_fd).unwrap();

    // Combined unshare of mount and UTS namespaces.
    assert_eq!(
        dispatch(nr::UNSHARE, CLONE_NEWNS | CLONE_NEWUTS, 0, 0, 0, 0, 0),
        0
    );
    // Non-root callers are rejected before any namespace state changes.
    test_support::set_credentials(0, nonroot());
    assert_eq!(
        dispatch(nr::UNSHARE, CLONE_NEWUTS, 0, 0, 0, 0, 0),
        Errno::EPERM.as_i64()
    );
    assert_eq!(
        dispatch(nr::CLONE, CLONE_NEWUTS, 0, 0, 0, 0, 0),
        Errno::EPERM.as_i64()
    );
    test_support::set_credentials(0, Credentials::root());
    // Root reaches the fork backend, which reports EAGAIN without a frame.
    assert_eq!(
        dispatch(nr::CLONE, CLONE_NEWUTS, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );

    // clone3 accepts CLONE_NEWUTS on the fork path and rejects it for threads.
    write_bytes(page, 0x200, &[0u8; 88]);
    write_bytes(page, 0x200, &CLONE_NEWUTS.to_le_bytes());
    assert_eq!(
        dispatch(nr::CLONE3, page + 0x200, 88, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    write_bytes(page, 0x240, &[0u8; 88]);
    let thread_flags = CLONE_NEWUTS | 0x0000_0100 | 0x0000_0800 | 0x0001_0000;
    write_bytes(page, 0x240, &thread_flags.to_le_bytes());
    assert_eq!(
        dispatch(nr::CLONE3, page + 0x240, 88, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    cleanup();
}
