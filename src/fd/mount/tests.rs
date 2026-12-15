use super::*;
use crate::fd::ops::{fd_close, fd_close_all, fd_init};
use crate::fd::{fd_dir_path, fd_dup, fd_get_cloexec, fd_stat};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn mount_api_roundtrip_attaches_tmpfs_at_target() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    let fs_fd = fd_fsopen(SLOT, "tmpfs", true).unwrap();
    assert!(fd_get_cloexec(SLOT, fs_fd).unwrap());
    fd_fsconfig(
        SLOT,
        fs_fd,
        FsConfigCommand::SetString {
            key: "mode",
            value: "0700",
        },
    )
    .unwrap();
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::SetFlag { key: "noswap" }).unwrap();
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();

    let mfd = fd_fsmount(
        SLOT,
        fs_fd,
        true,
        kernel_abi::mount::MOUNT_ATTR_NOSUID
            | kernel_abi::mount::MOUNT_ATTR_NODEV
            | kernel_abi::mount::MOUNT_ATTR_NOEXEC,
    )
    .unwrap();
    assert!(fd_get_cloexec(SLOT, mfd).unwrap());
    assert_eq!(
        fd_stat(SLOT, mfd).unwrap().mode & kernel_fs::vfs::S_IFMT,
        kernel_fs::vfs::S_IFDIR
    );
    // The mount descriptor works as a directory before being attached.
    let hidden = fd_dir_path(SLOT, mfd).unwrap().unwrap();
    assert!(vfs::is_detached_mount_path(&hidden));
    assert!(!vfs::mount_table().iter().any(|m| m.target() == hidden));

    // Reconfigure to read-only before moving it into the visible tree.
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::SetFlag { key: "ro" }).unwrap();
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Reconfigure).unwrap();

    fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
    assert_eq!(
        fd_dir_path(SLOT, mfd).unwrap().unwrap(),
        String::from("/mnt")
    );

    let mounts = vfs::mount_table();
    let mount = mounts
        .iter()
        .find(|mount| mount.target() == "/mnt")
        .expect("tmpfs mounted at /mnt");
    assert!(mount.flags().contains(MountFlags::RDONLY));
    assert!(mount.flags().contains(MountFlags::NOSUID));
    assert!(mount.flags().contains(MountFlags::NODEV));
    assert!(mount.flags().contains(MountFlags::NOEXEC));

    // The attached tree is writable only if not read-only; this one is RO.
    assert_eq!(
        crate::vfs::open(
            "/mnt/file",
            kernel_abi::flags::OpenFlags::CREAT | kernel_abi::flags::OpenFlags::WRONLY,
            kernel_abi::types::Mode::new(0o600),
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );

    // A second move on the same descriptor must fail.
    assert_eq!(
        fd_move_mount_to(SLOT, mfd, "/tmp").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    let _ = crate::vfs::umount("/mnt");
    fd_close(SLOT, mfd).unwrap();
    fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn move_mount_validates_target_exists_and_is_a_directory() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
    let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();

    assert_eq!(
        fd_move_mount_to(SLOT, mfd, "/does-not-exist").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        fd_move_mount_to(SLOT, mfd, "/hello.txt").unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    // A failed move leaves the mount detached and retryable.
    fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
    assert!(vfs::mount_table().iter().any(|m| m.target() == "/mnt"));
    let _ = vfs::umount("/mnt");

    fd_close(SLOT, mfd).unwrap();
    fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn closed_context_and_mount_cleanup_the_hidden_mount() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    assert_eq!(
        fd_fsmount(SLOT, fs_fd, false, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
    let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
    let hidden = fd_dir_path(SLOT, mfd).unwrap().unwrap();
    fd_close(SLOT, mfd).unwrap();
    assert!(!vfs::mount_table().iter().any(|m| m.target() == hidden));
    // The internal entry is gone from the registry too.
    assert_eq!(vfs::stat_path(&hidden).unwrap_err(), KernelError::NotFound);
    fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn fsopen_rejects_unknown_filesystems_and_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    // procfs is supported by the new mount API for systemd namespace setup.
    let proc_fd = fd_fsopen(SLOT, "proc", false).unwrap();
    fd_fsconfig(
        SLOT,
        proc_fd,
        FsConfigCommand::SetString {
            key: "hidepid",
            value: "invisible",
        },
    )
    .unwrap();
    fd_fsconfig(SLOT, proc_fd, FsConfigCommand::Create).unwrap();
    fd_close(SLOT, proc_fd).unwrap();
    assert_eq!(
        fd_fsopen(SLOT, "ramfs", false).unwrap_err(),
        KernelError::Abi(Errno::ENODEV)
    );
    cleanup();
}

#[test]
fn invalid_fsconfig_options_and_mount_attrs_are_rejected() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    assert_eq!(
        fd_fsconfig(
            SLOT,
            fs_fd,
            FsConfigCommand::SetFd {
                key: "adefinitelynotexistingmountoption",
            },
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Reconfigure).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
    assert_eq!(
        fd_fsmount(SLOT, fs_fd, false, 0x100).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_fsmount(
            SLOT,
            fs_fd,
            false,
            kernel_abi::mount::MOUNT_ATTR_NOATIME | kernel_abi::mount::MOUNT_ATTR_STRICTATIME,
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    fd_close(SLOT, fs_fd).unwrap();
    // Closed context: EBADF.
    assert_eq!(
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    cleanup();
}

#[test]
fn fsconfig_mode_and_size_options_apply_to_tmpfs_root() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    fd_fsconfig(
        SLOT,
        fs_fd,
        FsConfigCommand::SetString {
            key: "mode",
            value: "0700",
        },
    )
    .unwrap();
    fd_fsconfig(
        SLOT,
        fs_fd,
        FsConfigCommand::SetString {
            key: "size",
            value: "4096",
        },
    )
    .unwrap();
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
    let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
    let _ = crate::vfs::umount("/mnt");
    fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
    let metadata = crate::vfs::stat_path("/mnt").unwrap();
    assert_eq!(metadata.mode & 0o777, 0o700);
    let file = crate::vfs::open(
        "/mnt/data",
        kernel_abi::flags::OpenFlags::CREAT | kernel_abi::flags::OpenFlags::RDWR,
        kernel_abi::types::Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        crate::vfs::write(file, &[0u8; 4097]).unwrap_err(),
        KernelError::Abi(Errno::ENOSPC)
    );
    crate::vfs::close(file).unwrap();
    let _ = crate::vfs::umount("/mnt");
    fd_close(SLOT, mfd).unwrap();
    fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn fsconfig_rejects_invalid_tmpfs_mode_size_values() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    fd_fsconfig(
        SLOT,
        fs_fd,
        FsConfigCommand::SetString {
            key: "mode",
            value: "not-octal",
        },
    )
    .unwrap();
    assert_eq!(
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap_err(),
        KernelError::InvalidArgument
    );
    let second = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    fd_fsconfig(
        SLOT,
        second,
        FsConfigCommand::SetString {
            key: "size",
            value: "4T",
        },
    )
    .unwrap();
    assert_eq!(
        fd_fsconfig(SLOT, second, FsConfigCommand::Create).unwrap_err(),
        KernelError::InvalidArgument
    );
    fd_close(SLOT, fs_fd).unwrap();
    fd_close(SLOT, second).unwrap();
    cleanup();
}

#[test]
fn dup_shares_context_and_mount_state() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    let dup_fs = fd_dup(SLOT, fs_fd, 0).unwrap();
    fd_fsconfig(SLOT, dup_fs, FsConfigCommand::Create).unwrap();
    let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
    let dup_mfd = fd_dup(SLOT, mfd, 0).unwrap();

    // Closing the original mount descriptor keeps the hidden mount alive
    // through the duplicate.
    fd_close(SLOT, mfd).unwrap();
    assert!(fd_mount_fd_path(SLOT, dup_mfd).is_ok());
    fd_move_mount_to(SLOT, dup_mfd, "/mnt").unwrap();
    assert_eq!(
        fd_move_mount_to(SLOT, dup_mfd, "/tmp").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    let _ = vfs::umount("/mnt");
    fd_close(SLOT, dup_mfd).unwrap();
    fd_close(SLOT, dup_fs).unwrap();
    fd_close(SLOT, fs_fd).unwrap();
    cleanup();
}

#[test]
fn fsconfig_uid_gid_and_nr_inodes_reach_tmpfs() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    for (key, value) in [
        ("mode", "0770"),
        ("uid", "1000"),
        ("gid", "2000"),
        ("nr_inodes", "2"),
    ] {
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::SetString { key, value }).unwrap();
    }
    fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
    let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
    let _ = crate::vfs::umount("/mnt");
    fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
    let metadata = crate::vfs::stat_path("/mnt").unwrap();
    assert_eq!(metadata.mode & 0o777, 0o770);
    assert_eq!(metadata.uid, 1000);
    assert_eq!(metadata.gid, 2000);
    // The root counts as the first live inode; one child fits, the next is
    // ENOSPC.
    assert_eq!(
        crate::vfs::mkdir("/mnt/one", kernel_abi::types::Mode::new(0o755)),
        Ok(())
    );
    assert_eq!(
        crate::vfs::mkdir("/mnt/two", kernel_abi::types::Mode::new(0o755))
            .unwrap_err()
            .as_errno(),
        Errno::ENOSPC
    );
    // Invalid values are EINVAL at realize time.
    let bad = fd_fsopen(SLOT, "tmpfs", false).unwrap();
    fd_fsconfig(
        SLOT,
        bad,
        FsConfigCommand::SetString {
            key: "nr_inodes",
            value: "0",
        },
    )
    .unwrap();
    assert_eq!(
        fd_fsconfig(SLOT, bad, FsConfigCommand::Create).unwrap_err(),
        KernelError::InvalidArgument
    );
    let _ = crate::vfs::umount("/mnt");
    fd_close(SLOT, mfd).unwrap();
    fd_close(SLOT, fs_fd).unwrap();
    fd_close(SLOT, bad).unwrap();
    cleanup();
}
