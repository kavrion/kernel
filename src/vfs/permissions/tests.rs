//! Host tests for POSIX DAC and capability enforcement in the VFS.

use kernel_abi::Errno;
use kernel_abi::caps::{
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_SETFCAP, CAP_SYS_ADMIN,
};
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::task::TaskState;
use kernel_fs::vfs::{S_IFCHR, S_IFMT};

use crate::process::test_support;
use crate::process::{CapabilitySets, Credentials};
use crate::vfs::{self, TEST_LOCK};

fn cap_mask(caps: &[u32]) -> u64 {
    let mut mask = 0u64;
    for cap in caps {
        mask |= 1u64 << cap;
    }
    mask
}

fn credentials(uid: u32, gid: u32, caps: &[u32], groups: &[u32]) -> Credentials {
    let mask = cap_mask(caps);
    let mut creds = Credentials::root();
    creds.uid = uid;
    creds.euid = uid;
    creds.suid = uid;
    creds.gid = gid;
    creds.egid = gid;
    creds.sgid = gid;
    creds.fsuid = uid;
    creds.fsgid = gid;
    creds.caps = CapabilitySets::empty();
    creds.caps.effective = mask;
    creds.caps.permitted = mask;
    creds.caps.bounding = CapabilitySets::ALL_KNOWN;
    creds.set_groups(groups).unwrap();
    creds
}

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

fn set_creds(creds: Credentials) {
    test_support::set_credentials(0, creds);
}

fn cleanup() {
    vfs::reset_namespaces();
    test_support::clear();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
    for file in [
        "/perm-mode",
        "/perm-open/new",
        "/perm-open/dev",
        "/perm-owned",
        "/perm-own",
        "/perm-sticky/victim",
        "/perm-sticky/victim2",
        "/perm-sticky/own",
        "/perm-fd",
        "/perm-ro/file",
    ] {
        let _ = vfs::unlink(file);
    }
    for directory in [
        "/perm-open",
        "/perm-locked",
        "/perm-sticky",
        "/perm-ro",
        "/perm-shm",
    ] {
        let _ = vfs::umount(directory);
        let _ = vfs::rmdir(directory);
    }
}

fn make_file(path: &str, mode: u32) {
    let _ = vfs::unlink(path);
    let fd = vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(mode | 0o100000),
    )
    .expect("create file");
    vfs::close(fd).unwrap();
}

fn make_dir(path: &str, mode: u32) {
    let _ = vfs::rmdir(path);
    let _ = vfs::mkdir(path, Mode::new(mode));
}

#[test]
fn mode_denial_root_bypass_and_dac_capabilities() {
    let _lock = TEST_LOCK.lock();
    setup();
    make_file("/perm-mode", 0o600);

    let owner = credentials(1000, 1000, &[], &[]);
    set_creds(owner);
    assert_eq!(
        vfs::open("/perm-mode", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    assert_eq!(
        vfs::stat_path("/perm-mode").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert_eq!(
        vfs::access_path_mode("/perm-mode", Mode::new(4)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    assert!(vfs::access_path_mode("/perm-mode", Mode::new(0)).is_ok());

    // CAP_DAC_READ_SEARCH grants read but not write.
    set_creds(credentials(2000, 2000, &[CAP_DAC_READ_SEARCH], &[]));
    let fd = vfs::open("/perm-mode", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::open("/perm-mode", OpenFlags::WRONLY, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );

    // CAP_DAC_OVERRIDE grants both; root bypass does too.
    set_creds(credentials(2000, 2000, &[CAP_DAC_OVERRIDE], &[]));
    let fd = vfs::open("/perm-mode", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();

    set_creds(Credentials::root());
    let fd = vfs::open("/perm-mode", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();
    cleanup();
}

#[test]
fn create_mkdir_mknod_and_ownership_follow_credentials() {
    let _lock = TEST_LOCK.lock();
    setup();
    make_dir("/perm-open", 0o777);
    set_creds(credentials(1000, 1000, &[], &[50]));

    let fd = vfs::open(
        "/perm-open/new",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    vfs::write(fd, b"owned").unwrap();
    vfs::close(fd).unwrap();
    let metadata = vfs::stat_path("/perm-open/new").unwrap();
    assert_eq!(metadata.uid, 1000);
    assert_eq!(metadata.gid, 1000);
    assert_eq!(metadata.mode & 0o777, 0o600);

    // The owner can read/write its own file; a stranger needs permissions.
    let fd = vfs::open("/perm-open/new", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::write(fd, b"more").unwrap();
    vfs::close(fd).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-open/new", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );

    // A non-writable directory denies creation for non-root callers.
    set_creds(Credentials::root());
    make_dir("/perm-locked", 0o755);
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open(
            "/perm-locked/file",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    assert_eq!(
        vfs::mkdir("/perm-locked/sub", Mode::new(0o755)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    assert_eq!(
        vfs::symlink("/target", "/perm-locked/link").unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    // Device nodes additionally require CAP_MKNOD.
    assert_eq!(
        vfs::mknod("/perm-open/dev", Mode::new(S_IFCHR | 0o600), 0).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );

    // CAP_FOWNER allows chmod on another user's file but a UID change still
    // requires CAP_CHOWN.
    set_creds(Credentials::root());
    make_file("/perm-owned", 0o600);
    set_creds(credentials(1000, 1000, &[CAP_FOWNER], &[]));
    vfs::chmod("/perm-owned", Mode::new(0o640)).unwrap();
    assert_eq!(
        vfs::chown("/perm-owned", 1000, 1000).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    set_creds(credentials(1000, 1000, &[CAP_CHOWN], &[]));
    vfs::chown("/perm-owned", 1000, 1000).unwrap();

    // Unprivileged callers without CAP_SETFCAP cannot set security.capability.
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::require_setfcap().unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    set_creds(credentials(1000, 1000, &[CAP_SETFCAP], &[]));
    vfs::require_setfcap().unwrap();
    cleanup();
}

#[test]
fn sticky_directory_deletion_rules() {
    let _lock = TEST_LOCK.lock();
    setup();
    make_dir("/perm-sticky", 0o1777);
    set_creds(Credentials::root());
    make_file("/perm-sticky/victim", 0o666);
    vfs::chown("/perm-sticky/victim", 2000, 2000).unwrap();

    set_creds(credentials(3000, 3000, &[], &[]));
    make_file("/perm-sticky/own", 0o666);
    assert_eq!(
        vfs::unlink("/perm-sticky/victim").unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    vfs::unlink("/perm-sticky/own").unwrap();

    // The owner of the victim, the sticky directory owner and CAP_FOWNER win.
    set_creds(credentials(2000, 2000, &[], &[]));
    vfs::unlink("/perm-sticky/victim").unwrap();
    set_creds(Credentials::root());
    make_file("/perm-sticky/victim2", 0o666);
    vfs::chown("/perm-sticky/victim2", 2000, 2000).unwrap();
    set_creds(credentials(3000, 3000, &[CAP_FOWNER], &[]));
    vfs::unlink("/perm-sticky/victim2").unwrap();
    cleanup();
}

#[test]
fn chmod_and_chown_owner_and_capability_checks() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_file("/perm-own", 0o600);
    vfs::chown("/perm-own", 1000, 1000).unwrap();
    vfs::chmod("/perm-own", Mode::new(0o600)).unwrap();

    // Owner can chmod; stranger cannot; CAP_FOWNER can.
    set_creds(credentials(1000, 1000, &[], &[50]));
    vfs::chmod("/perm-own", Mode::new(0o640)).unwrap();
    // Owner can change the group to one of its supplementary groups without
    // CAP_CHOWN, but cannot change the user ID.
    vfs::chown("/perm-own", 1000, 50).unwrap();
    assert_eq!(
        vfs::chown("/perm-own", 2000, 50).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::chmod("/perm-own", Mode::new(0o777)).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    assert_eq!(
        vfs::chown("/perm-own", 2000, 2000).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    set_creds(credentials(2000, 2000, &[CAP_FOWNER], &[]));
    vfs::chmod("/perm-own", Mode::new(0o644)).unwrap();
    assert_eq!(
        vfs::chown("/perm-own", 2000, 2000).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    set_creds(credentials(2000, 2000, &[CAP_CHOWN], &[]));
    vfs::chown("/perm-own", 2000, 2000).unwrap();
    cleanup();
}

#[test]
fn fd_operations_use_open_mode_and_survive_chmod_zero() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_file("/perm-fd", 0o644);

    // DAC is enforced when opening the descriptor, not re-checked on every
    // write/truncate/fallocate of an already-open regular file.
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );
    let ro = vfs::open("/perm-fd", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        crate::fd::fd_write(0, ro, b"x").unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        crate::fd::fd_pwrite(0, ro, b"x", 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        crate::fd::fd_truncate(0, ro, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        crate::fd::fd_fallocate(0, ro, 0, 0, 4).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    vfs::close(ro).unwrap();

    // A descriptor opened writable stays writable after the owner removes all
    // mode bits: the Wayland SHM-pair pattern (fchmod(fd, 0) then ftruncate).
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-fd");
    make_file("/perm-fd", 0o600);
    vfs::chown("/perm-fd", 1000, 1000).unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    let fd = vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::chmod("/perm-fd", Mode::new(0o000)).unwrap();
    crate::fd::fd_truncate(0, fd, 4).unwrap();
    assert_eq!(vfs::write(fd, b"data").unwrap(), 4);
    assert_eq!(crate::fd::fd_pwrite(0, fd, b"xy", 1).unwrap(), 2);
    crate::fd::fd_fallocate(0, fd, 0, 0, 8).unwrap();
    assert_eq!(crate::fd::fd_stat(0, fd).unwrap().size, 8);
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EACCES)
    );

    // Opening as a privileged caller and later dropping credentials keeps
    // the access granted at open time, as on Linux.
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-fd");
    make_file("/perm-fd", 0o600);
    let fd = vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(vfs::write(fd, b"open-granted").unwrap(), 12);
    crate::fd::fd_truncate(0, fd, 4).unwrap();
    crate::fd::fd_fallocate(0, fd, 0, 0, 6).unwrap();
    vfs::close(fd).unwrap();
    cleanup();
}

#[test]
fn default_tmpfs_mount_allows_unprivileged_shm_pair() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_dir("/perm-shm", 0o755);
    vfs::mount_with_data("/perm-shm", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::stat_path("/perm-shm").unwrap().mode,
        kernel_fs::vfs::S_IFDIR | 0o1777
    );
    // Wayland SHM-pair flow: create in /dev/shm as the user, chmod 0, then
    // truncate the still-writable descriptor.
    let fd = vfs::open(
        "/perm-shm/shm-obj",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    vfs::chmod("/perm-shm/shm-obj", Mode::new(0o000)).unwrap();
    crate::fd::fd_truncate(0, fd, 4096).unwrap();
    vfs::close(fd).unwrap();
    set_creds(Credentials::root());
    cleanup();
}

#[test]
fn read_only_mount_erofs_wins_over_permission_checks() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    let _ = vfs::umount("/perm-ro");
    let _ = vfs::rmdir("/perm-ro");
    let _ = vfs::mkdir("/perm-ro", Mode::new(0o755));
    vfs::mount_with_data("/perm-ro", "tmpfs", Some("tmpfs"), 0, "mode=0777").unwrap();
    make_file("/perm-ro/file", 0o644);
    vfs::mount_with_data("/perm-ro", "", None, crate::vfs::MS_REMOUNT | 1, "").unwrap();

    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-ro/file", OpenFlags::WRONLY, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::open(
            "/perm-ro/new",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::unlink("/perm-ro/file").unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::mkdir("/perm-ro/sub", Mode::new(0o755)).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::chmod("/perm-ro/file", Mode::new(0o777)).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::chown("/perm-ro/file", 1000, 1000).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    assert_eq!(
        vfs::truncate_path("/perm-ro/file", 0).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );

    // Mount and unmount require CAP_SYS_ADMIN.
    assert_eq!(
        vfs::mount_with_data("/perm-ro", "", None, crate::vfs::MS_REMOUNT, "").unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    assert_eq!(
        vfs::umount("/perm-ro").unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );

    set_creds(credentials(1000, 1000, &[CAP_SYS_ADMIN], &[]));
    vfs::umount("/perm-ro").unwrap();
    cleanup();
}
