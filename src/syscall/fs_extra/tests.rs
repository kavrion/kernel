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
    for path in [
        "/extra-open",
        "/extra-src",
        "/extra-dst",
        "/extra-xattr",
        "/extra-link",
    ] {
        let _ = vfs::unlink(path);
    }
    let _ = vfs::rmdir("/extra-dir");
}

fn cleanup() {
    for path in [
        "/extra-open",
        "/extra-src",
        "/extra-dst",
        "/extra-xattr",
        "/extra-link",
    ] {
        let _ = vfs::unlink(path);
    }
    let _ = vfs::rmdir("/extra-dir");
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
}

#[test]
fn privileged_syscalls_deny_unprivileged_callers() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x400, b"/extra-open\0");

    let mut unprivileged = Credentials::nobody();
    unprivileged.uid = 1000;
    unprivileged.euid = 1000;
    unprivileged.suid = 1000;
    test_support::set_credentials(0, unprivileged);

    // chroot requires CAP_SYS_CHROOT.
    assert_eq!(
        dispatch(nr::CHROOT, page + 0x400, 0, 0, 0, 0, 0),
        Errno::EPERM.as_i64()
    );
    // reboot requires CAP_SYS_BOOT (valid magic, HALT command must not run).
    assert_eq!(
        dispatch(nr::REBOOT, 0xfee1_dead, 0x2812_1969, 0xcdef_0123, 0, 0, 0),
        Errno::EPERM.as_i64()
    );

    cleanup();
}

#[test]
fn openat2_resolve_flags_and_o_nofollow_enforce_containment() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x400, b"/extra-open\0");
    write_bytes(page, 0x500, b"/extra-link\0");
    write_bytes(page, 0x600, b"..\0");

    write_open_how(page, 0o100 | 0o2, 0o600, 0);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0);
    vfs::close(fd as u64).unwrap();
    vfs::symlink("/extra-open", "/extra-link").unwrap();

    // O_NOFOLLOW on a real symlink returns ELOOP, except O_PATH.
    let nofollow = OpenFlags::RDONLY.bits() as u64 | OpenFlags::NOFOLLOW.bits() as u64;
    assert_eq!(
        dispatch(nr::OPENAT, AT_FDCWD, page + 0x500, nofollow, 0, 0, 0),
        Errno::ELOOP.as_i64()
    );
    let path_nofollow = OpenFlags::PATH.bits() as u64 | OpenFlags::NOFOLLOW.bits() as u64;
    let fd = dispatch(nr::OPENAT, AT_FDCWD, page + 0x500, path_nofollow, 0, 0, 0);
    assert!(fd >= 0);
    vfs::close(fd as u64).unwrap();

    // RESOLVE_NO_SYMLINKS rejects the final symlink with ELOOP.
    write_open_how(page, 0o2, 0, 0x04);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x500, page, 24, 0, 0),
        Errno::ELOOP.as_i64()
    );

    // RESOLVE_BENEATH rejects absolute paths and `..` escapes with EXDEV.
    write_open_how(page, 0o2, 0, 0x08);
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0),
        Errno::EXDEV.as_i64()
    );
    assert_eq!(
        dispatch(nr::OPENAT2, AT_FDCWD, page + 0x600, page, 24, 0, 0),
        Errno::EXDEV.as_i64()
    );

    // RESOLVE_IN_ROOT anchors an absolute path at the root descriptor.
    write_open_how(page, 0o2, 0, 0x10);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0);
    vfs::close(fd as u64).unwrap();

    // RESOLVE_NO_XDEV succeeds inside the same mount.
    write_open_how(page, 0o2, 0, 0x01);
    let fd = dispatch(nr::OPENAT2, AT_FDCWD, page + 0x400, page, 24, 0, 0);
    assert!(fd >= 0);
    vfs::close(fd as u64).unwrap();

    cleanup();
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

fn file_bytes(path: &str, len: usize) -> alloc::vec::Vec<u8> {
    let fd = vfs::open(path, OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = alloc::vec![0u8; len];
    let read = crate::fd::fd_pread(0, fd, &mut buffer, 0).unwrap();
    vfs::close(fd).unwrap();
    buffer.truncate(read);
    buffer
}

fn write_clone_range(page: u64, src_fd: i64, src_offset: u64, src_length: u64, dest_offset: u64) {
    write_bytes(page, 0, &src_fd.to_le_bytes());
    write_bytes(page, 8, &src_offset.to_le_bytes());
    write_bytes(page, 16, &src_length.to_le_bytes());
    write_bytes(page, 24, &dest_offset.to_le_bytes());
}

#[test]
fn ficlone_and_ficlonerange_copy_ranges_and_validate() {
    const FICLONE: u64 = 0x4004_9409;
    const FICLONERANGE: u64 = 0x4020_940d;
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
    vfs::write(src, b"0123456789").unwrap();
    let dst = vfs::open(
        "/extra-dst",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let in_fd = vfs::open("/extra-src", OpenFlags::RDONLY, Mode::new(0)).unwrap();

    // FICLONE clones the whole file and leaves independent storage.
    assert_eq!(dispatch(nr::IOCTL, dst, FICLONE, in_fd, 0, 0, 0), 0);
    assert_eq!(file_bytes("/extra-dst", 10), b"0123456789");
    assert_eq!(vfs::lseek(dst, 0, kernel_abi::types::seek::SET), Ok(0));
    assert_eq!(vfs::write(dst, b"X").unwrap(), 1);
    assert_eq!(file_bytes("/extra-dst", 10), b"X123456789");
    assert_eq!(file_bytes("/extra-src", 10), b"0123456789");

    // FICLONERANGE copies a subrange to dest_offset and leaves the tail.
    assert_eq!(vfs::lseek(dst, 0, kernel_abi::types::seek::SET), Ok(0));
    assert_eq!(vfs::write(dst, b"AAAAAAAAAA").unwrap(), 10);
    write_clone_range(page, in_fd as i64, 2, 4, 3);
    assert_eq!(dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0), 0);
    assert_eq!(file_bytes("/extra-dst", 10), b"AAA2345AAA");

    // src_length == 0 means to EOF; bytes after the range stay untouched.
    assert_eq!(vfs::lseek(dst, 0, kernel_abi::types::seek::SET), Ok(0));
    assert_eq!(vfs::write(dst, b"AAAAAAAAAA").unwrap(), 10);
    write_clone_range(page, in_fd as i64, 5, 0, 0);
    assert_eq!(dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0), 0);
    assert_eq!(file_bytes("/extra-dst", 10), b"56789AAAAA");

    // Descriptor class and access-mode validation.
    assert_eq!(
        dispatch(nr::IOCTL, 999, FICLONE, in_fd, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONE, 999, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    let ro_dst = vfs::open("/extra-dst", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        dispatch(nr::IOCTL, ro_dst, FICLONE, in_fd, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    vfs::close(ro_dst).unwrap();
    let wo_src = vfs::open("/extra-src", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONE, wo_src, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    vfs::close(wo_src).unwrap();

    vfs::mkdir("/extra-dir", Mode::new(0o755)).unwrap();
    let dir = vfs::open(
        "/extra-dir",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONE, dir, 0, 0, 0),
        Errno::EISDIR.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOCTL, dir, FICLONE, in_fd, 0, 0, 0),
        Errno::EISDIR.as_i64()
    );
    vfs::close(dir).unwrap();

    let (pipe_read, pipe_write) = vfs::pipe(false, false).unwrap();
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONE, pipe_read, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    vfs::close(pipe_read).unwrap();
    vfs::close(pipe_write).unwrap();

    // Range, pointer and overlap validation.
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    write_clone_range(page, -1, 0, 1, 0);
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    write_clone_range(page, in_fd as i64, 10, 1, 0);
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_clone_range(page, in_fd as i64, 5, 6, 0);
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_clone_range(page, in_fd as i64, 0, 4, u64::MAX - 1);
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    write_clone_range(page, dst as i64, 0, 4, 2);
    assert_eq!(
        dispatch(nr::IOCTL, dst, FICLONERANGE, page, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );

    vfs::close(in_fd).unwrap();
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

#[test]
fn copy_file_range_and_clone_move_multi_chunk_files() {
    const FICLONE: u64 = 0x4004_9409;
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let len = super::COPY_CHUNK + 12_345;
    let data: alloc::vec::Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
    let src = vfs::open(
        "/extra-src",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let written = vfs::write(src, &data).unwrap();
    assert_eq!(written, len);
    let dst = vfs::open(
        "/extra-dst",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let in_fd = vfs::open("/extra-src", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let out_fd = vfs::open("/extra-dst", OpenFlags::WRONLY, Mode::new(0)).unwrap();

    let copied = dispatch(nr::COPY_FILE_RANGE, in_fd, 0, out_fd, 0, len as u64, 0);
    assert_eq!(copied, len as i64);
    assert_eq!(file_bytes("/extra-dst", len), data);

    // The clone ioctl shares the same multi-chunk paced copy path.
    assert_eq!(dispatch(nr::IOCTL, dst, FICLONE, in_fd, 0, 0, 0), 0);
    assert_eq!(file_bytes("/extra-dst", len), data);
    // Exact size is preserved and the tail beyond len stays absent.
    assert_eq!(crate::fd::fd_stat(0, dst).unwrap().size, len as u64);

    vfs::close(in_fd).unwrap();
    vfs::close(out_fd).unwrap();
    vfs::close(src).unwrap();
    vfs::close(dst).unwrap();
    cleanup();
}

#[test]
fn readlinkat_empty_path_reads_o_path_symlink_descriptor() {
    let _lock = TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x700, b"/extra-link\0");
    write_bytes(page, 0x720, b"\0");
    write_bytes(page, 0x300, &[0u8; 64]);
    vfs::symlink("/target", "/extra-link").unwrap();

    let path_flags = u64::from((OpenFlags::PATH | OpenFlags::NOFOLLOW).bits());
    let link_fd = dispatch(nr::OPENAT, AT_FDCWD, page + 0x700, path_flags, 0, 0, 0);
    assert!(link_fd >= 0, "O_PATH symlink open failed: {link_fd}");
    let read = dispatch(
        nr::READLINKAT,
        link_fd as u64,
        page + 0x720,
        page + 0x300,
        64,
        0,
        0,
    );
    assert_eq!(read, 7);
    assert_eq!(read_bytes(page, 0x300, 7), b"/target");

    // AT_FDCWD with an empty path is ENOENT, and a non-symlink O_PATH
    // descriptor reports EINVAL.
    assert_eq!(
        dispatch(
            nr::READLINKAT,
            AT_FDCWD,
            page + 0x720,
            page + 0x300,
            64,
            0,
            0
        ),
        Errno::ENOENT.as_i64()
    );
    let regular = vfs::open(
        "/extra-src",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(regular).unwrap();
    write_bytes(page, 0x740, b"/extra-src\0");
    let file_fd = dispatch(nr::OPENAT, AT_FDCWD, page + 0x740, path_flags, 0, 0, 0);
    assert!(file_fd >= 0);
    assert_eq!(
        dispatch(
            nr::READLINKAT,
            file_fd as u64,
            page + 0x720,
            page + 0x300,
            64,
            0,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    vfs::close(link_fd as u64).unwrap();
    vfs::close(file_fd as u64).unwrap();
    vfs::unlink("/extra-link").unwrap();
    cleanup();
}
