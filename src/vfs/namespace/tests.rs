//! Host tests for per-process mount namespaces and the new mount API.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::mount::{
    AT_EMPTY_PATH, AT_RECURSIVE, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY,
    MOVE_MOUNT_F_EMPTY_PATH, MountAttr, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE,
};
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::task::TaskState;
use kernel_fs::mount::MountFlags;
use kernel_fs::vfs::{S_IFDIR, S_IFMT};

use crate::process::test_support;
use crate::syscall::dispatch;
use crate::vfs::{self, TEST_LOCK};

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;

fn setup() {
    vfs::init().unwrap();
    vfs::fd_close_all(0);
    test_support::clear();
    vfs::reset_namespaces();
    crate::process::seccomp_reset_all();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    vfs::fd_init(0).unwrap();
}

fn cleanup() {
    vfs::reset_namespaces();
    test_support::clear();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
    let _ = vfs::umount("/mnt");
    let _ = vfs::unlink("/overlay/ns-overlay.txt");
    for file in ["/src/file", "/dst/file", "/ns-tree/sub"] {
        let _ = vfs::unlink(file);
    }
    for directory in [
        "/dst/sub",
        "/dst",
        "/src/sub",
        "/src",
        "/ns-tree/sub",
        "/ns-tree",
        "/ns-tree-dst/sub",
        "/ns-tree-dst",
    ] {
        let _ = vfs::rmdir(directory);
    }
}

fn create_mount_point(path: &str) {
    match vfs::mkdir(path, Mode::new(0o755)) {
        Ok(()) => {}
        Err(KernelError::AlreadyExists) => {}
        Err(_) => {
            let _ = vfs::stat_path(path);
        }
    }
}

#[test]
fn unshare_clone_new_isolation_and_rejects_other_namespaces() {
    let _lock = TEST_LOCK.lock();
    setup();

    assert_eq!(dispatch(nr::UNSHARE, 0, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        dispatch(nr::UNSHARE, CLONE_NEWUSER, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::UNSHARE, CLONE_NEWNS | CLONE_NEWUSER, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);

    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=0700").unwrap();
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & 0o777, 0o700);

    // The private mount is not visible from another process still in the
    // initial namespace.
    test_support::install(1, 101, TaskState::Running);
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    // Unsharing on slot 0 keeps the initial namespace untouched.
    test_support::set_current(0);
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    // Slot 0 now has a clone with /mnt mounted; slot 1 still has the initial
    // namespace (where the mount above was made after slot 0 unshared).
    test_support::set_current(1);
    vfs::umount_with_flags("/mnt", 2).unwrap();
    test_support::set_current(0);
    test_support::install_child(2, 102, 100, TaskState::Runnable);
    vfs::namespace_inherit(0, 2);
    test_support::set_current(2);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );
    // Unshare on the child isolates it from the parent.
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    let _ = vfs::umount("/mnt");
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    test_support::set_current(0);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn namespace_mount_bind_remount_tmpfs_options_and_overlay() {
    let _lock = TEST_LOCK.lock();
    setup();
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);

    create_mount_point("/src");
    create_mount_point("/dst");
    vfs::mount_with_data("/src", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"data").unwrap();
    vfs::close(fd).unwrap();
    vfs::mount_with_data("/dst", "/src", None, crate::vfs::MS_BIND, "").unwrap();
    let fd = vfs::open("/dst/file", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = [0u8; 4];
    assert_eq!(vfs::read(fd, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer, b"data");
    vfs::close(fd).unwrap();

    // tmpfs mount data: mode= and size= are applied, invalid data fails EINVAL.
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=0710,size=4K").unwrap();
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & 0o777, 0o710);
    assert_eq!(
        vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=999").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "size=nope").unwrap_err(),
        KernelError::InvalidArgument
    );
    let fd = vfs::open(
        "/mnt/fill",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        vfs::write(fd, &[0u8; 4097]).unwrap_err(),
        KernelError::Abi(Errno::ENOSPC)
    );
    vfs::close(fd).unwrap();

    // Remount read-only then back to read-write.
    vfs::mount_with_data("/mnt", "", None, crate::vfs::MS_REMOUNT | 1, "").unwrap();
    assert_eq!(
        vfs::open(
            "/mnt/x",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    vfs::mount_with_data("/mnt", "", None, crate::vfs::MS_REMOUNT, "").unwrap();

    // Overlay demo works in the namespace and its mount can be hidden only in
    // this namespace. Use a private file so the test is independent from the
    // overlay demo mutation test.
    let fd = vfs::open(
        "/overlay/ns-overlay.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"ns-overlay").unwrap();
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    vfs::umount("/overlay").unwrap();
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap_err(),
        KernelError::NotFound
    );

    test_support::install(1, 101, TaskState::Running);
    test_support::set_current(1);
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/src")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/dst")
    );

    test_support::set_current(0);
    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn fork_inherits_namespace_and_exec_preserves_it() {
    let _lock = TEST_LOCK.lock();
    setup();
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    test_support::install_child(1, 101, 100, TaskState::Runnable);
    vfs::namespace_inherit(0, 1);
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );
    let before = vfs::namespace_id_for_slot(1).unwrap();

    // The exec credential hook runs on execve; it must not disturb the mount
    // namespace.
    let mut creds = crate::process::Credentials::root();
    crate::process::apply_exec_credentials_current(
        &mut creds,
        &crate::process::ExecImage::default(),
    );
    assert_eq!(vfs::namespace_id_for_slot(1), Some(before));
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    // A later unshare on the parent does not affect the forked child.
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn setns_switches_to_clone_of_proc_namespace_fd() {
    let _lock = TEST_LOCK.lock();
    setup();
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/mnt/initial.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"initial").unwrap();
    vfs::close(fd).unwrap();

    test_support::install(1, 101, TaskState::Running);
    // Slot 1 remains in the initial namespace; slot 0 unshares and hides /mnt.
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    vfs::umount("/mnt").unwrap();
    assert_eq!(
        vfs::stat_path("/mnt/initial.txt").unwrap_err(),
        KernelError::NotFound
    );

    let ns_fd = vfs::fd_open(
        0,
        "/proc/101/ns/mnt",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0),
    )
    .unwrap();
    let link = vfs::readlink("/proc/101/ns/mnt").unwrap();
    assert_eq!(link, b"mnt:[1]");
    assert_eq!(
        vfs::stat_path("/proc/self/ns/mnt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFLNK
    );
    assert_eq!(dispatch(nr::SETNS, ns_fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        vfs::stat_path("/mnt/initial.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    // The descriptor stayed attached to the referenced namespace object, so
    // opening /proc/self/ns/mnt now reports the new private namespace id.
    let self_fd = vfs::fd_open(0, "/proc/self/ns/mnt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let self_link = vfs::readlink("/proc/self/ns/mnt").unwrap();
    let self_text = core::str::from_utf8(&self_link).unwrap();
    assert!(self_text.starts_with("mnt:["));
    assert_ne!(self_link, link);

    // Wrong descriptor and wrong namespace type are rejected.
    let file_fd = vfs::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        dispatch(nr::SETNS, file_fd, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETNS, self_fd, CLONE_NEWUSER, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SETNS, 999, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    vfs::close(file_fd).unwrap();
    vfs::close(self_fd).unwrap();
    vfs::close(ns_fd).unwrap();

    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn open_tree_clone_move_mount_and_mount_setattr_recursive() {
    let _lock = TEST_LOCK.lock();
    setup();
    // Work in a private namespace so nothing leaks if the test panics.
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    create_mount_point("/src");
    create_mount_point("/dst");
    create_mount_point("/dst/sub");
    let _ = vfs::umount("/src/sub");
    let _ = vfs::umount("/src");
    let _ = vfs::umount("/dst/sub");
    let _ = vfs::umount("/dst");
    vfs::mount_with_data("/src", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/top.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(fd).unwrap();
    vfs::mkdir("/src/sub", Mode::new(0o755)).unwrap();
    vfs::mount_with_data("/src/sub", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/sub/nested.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(fd).unwrap();

    // Need actual user memory for open_tree path pointers in syscalls; use the
    // VFS helper for the clone and syscalls for mount_setattr via scratch page.
    let tree = vfs::open_tree_current("/src", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let tree_fd = crate::fd::fd_open_tree_detached(0, tree, true).unwrap();
    crate::fd::fd_move_mount_to(0, tree_fd, "/dst").unwrap();
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/dst")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/dst/sub")
    );
    assert_eq!(
        vfs::stat_path("/dst/top.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert_eq!(
        vfs::stat_path("/dst/sub/nested.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    // Source tree is untouched.
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/src")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/src/sub")
    );
    // Second move on the consumed descriptor fails.
    assert_eq!(
        crate::fd::fd_move_mount_to(0, tree_fd, "/dst").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    // mount_setattr recursive set/clear through the syscall ABI.
    let attr = MountAttr {
        attr_set: u64::from(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID),
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let page = unsafe_mmap_page();
    // SAFETY: tests use a fixed low user page; the helper returns its address.
    unsafe { (page as *mut MountAttr).write_unaligned(attr) };
    let path = b"/dst\0";
    // SAFETY: path bytes are written into the mapped scratch page below.
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), (page + 0x100) as *mut u8, path.len());
    }
    assert_eq!(
        dispatch(
            nr::MOUNT_SETATTR,
            u64::from((-100i32) as u32),
            page + 0x100,
            u64::from(AT_RECURSIVE),
            page,
            32,
            0,
        ),
        0
    );
    for target in ["/dst", "/dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(mount.flags().contains(MountFlags::RDONLY));
        assert!(mount.flags().contains(MountFlags::NOSUID));
    }
    let clear = MountAttr {
        attr_set: 0,
        attr_clr: u64::from(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID),
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: same mapped page.
    unsafe { (page as *mut MountAttr).write_unaligned(clear) };
    assert_eq!(
        dispatch(
            nr::MOUNT_SETATTR,
            u64::from((-100i32) as u32),
            page + 0x100,
            u64::from(AT_RECURSIVE),
            page,
            32,
            0,
        ),
        0
    );
    for target in ["/dst", "/dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(!mount.flags().contains(MountFlags::RDONLY));
        assert!(!mount.flags().contains(MountFlags::NOSUID));
    }

    // AT_EMPTY_PATH applies to the directory descriptor mount.
    let dir_fd = vfs::fd_open(
        0,
        "/dst",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0),
    )
    .unwrap();
    let empty = MountAttr {
        attr_set: u64::from(MOUNT_ATTR_NODEV),
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: same mapped page.
    unsafe { (page as *mut MountAttr).write_unaligned(empty) };
    let empty_path = page + 0x200;
    // SAFETY: mapped scratch page byte.
    unsafe { *(empty_path as *mut u8) = 0 };
    assert_eq!(
        dispatch(
            nr::MOUNT_SETATTR,
            dir_fd,
            empty_path,
            u64::from(AT_EMPTY_PATH),
            page,
            32,
            0,
        ),
        0
    );
    let dst = vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == "/dst")
        .unwrap();
    let sub = vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == "/dst/sub")
        .unwrap();
    assert!(dst.flags().contains(MountFlags::NODEV));
    assert!(!sub.flags().contains(MountFlags::NODEV));
    vfs::close(dir_fd).unwrap();

    // Error paths: invalid flag, overlapping attr masks, nonzero propagation.
    assert_eq!(
        dispatch(nr::MOUNT_SETATTR, u64::MAX, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MOUNT_SETATTR, 0, 0, 0x800, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let bad = MountAttr {
        attr_set: u64::from(MOUNT_ATTR_RDONLY),
        attr_clr: u64::from(MOUNT_ATTR_RDONLY),
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: same mapped page.
    unsafe { (page as *mut MountAttr).write_unaligned(bad) };
    assert_eq!(
        dispatch(
            nr::MOUNT_SETATTR,
            u64::from((-100i32) as u32),
            page + 0x100,
            0,
            page,
            32,
            0,
        ),
        Errno::EINVAL.as_i64()
    );

    // move_mount error paths through the syscall ABI.
    let bad_target = vfs::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let tree = vfs::open_tree_current("/src", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let mfd = crate::fd::fd_open_tree_detached(0, tree, false).unwrap();
    assert_eq!(
        crate::fd::fd_move_mount_to(0, mfd, "/hello.txt").unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    assert_eq!(
        crate::fd::fd_move_mount_to(0, mfd, "/does-not-exist").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        crate::fd::fd_move_mount_to(0, bad_target, "/dst").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    let empty_path_ptr = page + 0x300;
    // SAFETY: mapped scratch page byte.
    unsafe { *(empty_path_ptr as *mut u8) = 0 };
    // Null source path without MOVE_MOUNT_F_EMPTY_PATH is EFAULT.
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, 0, 0, mfd, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    // Empty source path without MOVE_MOUNT_F_EMPTY_PATH is ENOENT.
    assert_eq!(
        dispatch(nr::MOVE_MOUNT, mfd, empty_path_ptr, 0, empty_path_ptr, 0, 0),
        Errno::ENOENT.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MOVE_MOUNT,
            mfd,
            0,
            0,
            page + 0x100,
            u64::from(MOVE_MOUNT_F_EMPTY_PATH | 0x200),
            0,
        ),
        Errno::EINVAL.as_i64()
    );
    vfs::close(bad_target).unwrap();
    vfs::close(mfd).unwrap();
    vfs::close(tree_fd).unwrap();

    // open_tree flags validation through the dispatch.
    assert_eq!(
        dispatch(nr::OPEN_TREE, 0, page + 0x100, 0x800, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::FSPICK, 0, page + 0x100, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    vfs::reset_namespaces();
    test_support::set_current(0);
    cleanup();
}

/// Reserve a writable host page in the low user window for pointer tests.
fn unsafe_mmap_page() -> u64 {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU64, Ordering};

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
            0x0059_0000 as *mut c_void,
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

#[test]
fn open_tree_syscall_and_detached_mount_setattr_fd() {
    let _lock = TEST_LOCK.lock();
    setup();
    assert_eq!(dispatch(nr::UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0), 0);
    create_mount_point("/ns-tree");
    create_mount_point("/ns-tree-dst");
    let _ = vfs::umount("/ns-tree/sub");
    let _ = vfs::umount("/ns-tree");
    let _ = vfs::umount("/ns-tree-dst/sub");
    let _ = vfs::umount("/ns-tree-dst");
    vfs::mount_with_data("/ns-tree", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    vfs::mkdir("/ns-tree/sub", Mode::new(0o755)).unwrap();
    vfs::mount_with_data("/ns-tree/sub", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    let page = unsafe_mmap_page();
    let path = b"/ns-tree\0";
    // SAFETY: mapped scratch page offset.
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), (page + 0x600) as *mut u8, path.len());
    }
    let fd = dispatch(
        nr::OPEN_TREE,
        u64::from((-100i32) as u32),
        page + 0x600,
        u64::from(OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE),
        0,
        0,
        0,
    );
    assert!(fd >= 0, "open_tree failed: {fd}");
    let fd = fd as u64;
    assert!(crate::fd::fd_get_cloexec(0, fd).unwrap());

    let attr = MountAttr {
        attr_set: u64::from(MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV),
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: mapped scratch page.
    unsafe { (page as *mut MountAttr).write_unaligned(attr) };
    // SAFETY: mapped scratch page.
    unsafe { *((page + 0x700) as *mut u8) = 0 };
    assert_eq!(
        dispatch(
            nr::MOUNT_SETATTR,
            fd,
            page + 0x700,
            u64::from(AT_EMPTY_PATH | AT_RECURSIVE),
            page,
            32,
            0,
        ),
        0
    );
    crate::fd::fd_move_mount_to(0, fd, "/ns-tree-dst").unwrap();
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/ns-tree-dst")
    );
    for target in ["/ns-tree-dst", "/ns-tree-dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(mount.flags().contains(MountFlags::NOSUID));
        assert!(mount.flags().contains(MountFlags::NODEV));
    }
    vfs::close(fd).unwrap();
    vfs::reset_namespaces();
    test_support::set_current(0);
    cleanup();
}
