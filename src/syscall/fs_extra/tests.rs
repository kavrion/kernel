//! Host tests for `openat2`, `fadvise64`, `copy_file_range` and `setxattrat`.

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

const PAGE_BASE: usize = 0x005F_0000;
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

fn read_bytes(page: u64, offset: usize, len: usize) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; len];
    // SAFETY: offset stays inside the mapped scratch page.
    unsafe {
        core::ptr::copy_nonoverlapping((page + offset as u64) as *const u8, out.as_mut_ptr(), len);
    }
    out
}

fn write_open_how(page: u64, flags: u64, mode: u64, resolve: u64) {
    write_bytes(page, 0, &flags.to_le_bytes());
    write_bytes(page, 8, &mode.to_le_bytes());
    write_bytes(page, 16, &resolve.to_le_bytes());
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
    for path in ["/extra-open", "/extra-src", "/extra-dst", "/extra-xattr"] {
        let _ = vfs::unlink(path);
    }
}

fn cleanup() {
    for path in ["/extra-open", "/extra-src", "/extra-dst", "/extra-xattr"] {
        let _ = vfs::unlink(path);
    }
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
}

#[test]
fn openat2_validates_open_how_and_delegates_to_openat() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x400, b"/extra-open\0");

    write_open_how(page, 0o100 | 0o2, 0o600, 0);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0, "openat2 failed: {fd}");
    vfs::close(fd as u64).unwrap();

    write_open_how(page, 0o2, 0, 0);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0, "open existing failed: {fd}");
    vfs::close(fd as u64).unwrap();

    // Larger zero-extended how with trailing zero bytes is accepted.
    write_bytes(page, 24, &[0u8; 8]);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 32, 0, 0);
    assert!(fd >= 0, "openat2 size 32 failed: {fd}");
    vfs::close(fd as u64).unwrap();

    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 16, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o2, 0, 0);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0, "openat2 reopen failed: {fd}");
    vfs::close(fd as u64).unwrap();

    write_bytes(page, 24, &1u64.to_le_bytes());
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 32, 0, 0),
        Errno::EINVAL.as_i64()
    );

    write_open_how(page, 1 << 40, 0, 0);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o3, 0, 0);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o2, 0o600, 0);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o100 | 0o2, 0o10000, 0);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o2, 0, 0x04);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0, "openat2 with RESOLVE_NO_SYMLINKS failed: {fd}");
    vfs::close(fd as u64).unwrap();
    write_open_how(page, 0o2, 0, 0x40);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_open_how(page, 0o2, 0, 0);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, 0, 24, 0, 0),
        Errno::EFAULT.as_i64()
    );

    cleanup();
}

#[test]
fn fadvise64_validates_and_accepts_regular_file_hints() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let fd = vfs::open(
        "/extra-src",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"payload").unwrap();
    vfs::close(fd).unwrap();
    let fd = vfs::open("/extra-src", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(dispatch(nr::FADVISE64, fd, 0, 7, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::FADVISE64, fd, 0, 7, 5, 0, 0), 0);
    assert_eq!(
        dispatch(nr::FADVISE64, fd, 0, 7, 6, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FADVISE64, fd, (-1i64) as u64, 7, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FADVISE64, fd, 0, (-1i64) as u64, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FADVISE64, 999, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    vfs::close(fd).unwrap();

    let (read_fd, write_fd) = vfs::pipe(false, false).unwrap();
    assert_eq!(
        dispatch(nr::FADVISE64, read_fd, 0, 0, 0, 0, 0),
        Errno::ESPIPE.as_i64()
    );
    vfs::close(read_fd).unwrap();
    vfs::close(write_fd).unwrap();

    cleanup();
}

#[test]
fn copy_file_range_copies_with_explicit_and_cursor_offsets() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    let src = vfs::open(
        "/extra-src",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(src, b"hello world").unwrap();
    let dst = vfs::open(
        "/extra-dst",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let in_fd = vfs::open("/extra-src", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let out_fd = vfs::open("/extra-dst", OpenFlags::WRONLY, Mode::new(0)).unwrap();

    // Explicit offsets are read and updated.
    write_bytes(page, 0x300, &0i64.to_le_bytes());
    write_bytes(page, 0x308, &0i64.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::COPY_FILE_RANGE,
            in_fd,
            page + 0x300,
            out_fd,
            page + 0x308,
            5,
            0
        ),
        5
    );
    assert_eq!(read_bytes(page, 0x300, 8).as_slice(), &5i64.to_le_bytes());
    assert_eq!(read_bytes(page, 0x308, 8).as_slice(), &5i64.to_le_bytes());
    // Continue with descriptor cursors positioned after the first chunk.
    assert_eq!(vfs::lseek(in_fd, 5, kernel_abi::types::seek::SET), Ok(5));
    assert_eq!(vfs::lseek(out_fd, 5, kernel_abi::types::seek::SET), Ok(5));
    assert_eq!(dispatch(nr::COPY_FILE_RANGE, in_fd, 0, out_fd, 0, 6, 0), 6);
    assert_eq!(vfs::lseek(in_fd, 0, kernel_abi::types::seek::CUR), Ok(11));
    assert_eq!(vfs::lseek(out_fd, 0, kernel_abi::types::seek::CUR), Ok(11));
    // Read the destination content through a fresh read-only descriptor.
    let check = vfs::open("/extra-dst", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = [0u8; 11];
    let read = vfs::read(check, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"hello world");
    vfs::close(check).unwrap();

    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, in_fd, 0, out_fd, 0, 1, 1),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 0x310, &(-1i64).to_le_bytes());
    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, in_fd, page + 0x310, out_fd, 0, 1, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, 999, 0, out_fd, 0, 1, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, in_fd, 0, in_fd, 0, 1, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, in_fd, u64::MAX, out_fd, 0, 1, 0),
        Errno::EFAULT.as_i64()
    );
    let (read_fd, write_fd) = vfs::pipe(false, false).unwrap();
    assert_eq!(
        dispatch(nr::COPY_FILE_RANGE, read_fd, 0, out_fd, 0, 1, 0),
        Errno::EINVAL.as_i64()
    );

    vfs::close(read_fd).unwrap();
    vfs::close(write_fd).unwrap();
    vfs::close(in_fd).unwrap();
    vfs::close(out_fd).unwrap();
    vfs::close(src).unwrap();
    vfs::close(dst).unwrap();
    cleanup();
}

#[test]
fn setxattrat_wires_xattr_args_and_validates() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    let file_fd = vfs::open(
        "/extra-xattr",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    write_bytes(page, 0x000, b"/extra-xattr\0");
    write_bytes(page, 0x040, b"user.test\0");
    write_bytes(page, 0x080, b"value");
    write_bytes(page, 0x0c0, &(page + 0x080).to_le_bytes());
    write_bytes(page, 0x0c8, &5u32.to_le_bytes());
    write_bytes(page, 0x0cc, &0u32.to_le_bytes());

    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            AT_FDCWD,
            page,
            0,
            page + 0x040,
            page + 0x0c0,
            16,
        ),
        0
    );
    assert_eq!(dispatch(nr::GETXATTR, page, page + 0x040, 0, 0, 0, 0), 5);

    // Empty path with AT_EMPTY_PATH operates on the descriptor.
    write_bytes(page, 0x100, &[0u8; 1]);
    write_bytes(page, 0x080, b"second");
    write_bytes(page, 0x0c8, &6u32.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            file_fd,
            page + 0x100,
            0x1000,
            page + 0x040,
            page + 0x0c0,
            16,
        ),
        0
    );
    assert_eq!(dispatch(nr::GETXATTR, page, page + 0x040, 0, 0, 0, 0), 6);

    // Validation errors.
    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            AT_FDCWD,
            page,
            0x8000,
            page + 0x040,
            page + 0x0c0,
            16,
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            AT_FDCWD,
            page,
            0,
            page + 0x040,
            page + 0x0c0,
            8,
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            AT_FDCWD,
            page + 0x100,
            0,
            page + 0x040,
            page + 0x0c0,
            16,
        ),
        Errno::ENOENT.as_i64()
    );
    write_bytes(page, 0x0cc, &4u32.to_le_bytes());
    assert_eq!(
        dispatch(
            nr::SETXATTRAT,
            AT_FDCWD,
            page,
            0,
            page + 0x040,
            page + 0x0c0,
            16,
        ),
        Errno::EINVAL.as_i64()
    );
    write_bytes(page, 0x0cc, &0u32.to_le_bytes());
    assert_eq!(
        dispatch(nr::SETXATTRAT, AT_FDCWD, page, 0, page + 0x040, 0, 16,),
        Errno::EFAULT.as_i64()
    );

    vfs::close(file_fd).unwrap();
    cleanup();
}
