use super::*;

#[test]
fn mount_rejects_unknown_filesystems_and_bad_targets() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/proc");

    assert_eq!(
        mount("/proc", "nonesuch", "nonesuch", 0).unwrap_err(),
        KernelError::Abi(Errno::ENODEV)
    );
    assert_eq!(
        mount("proc", "proc", "proc", 0).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount("/missing", "proc", "proc", 0).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        mount("/hello.txt", "proc", "proc", 0).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
}

#[test]
fn mount_tmpfs_and_map_ms_flags() {
    let flags = mount_flags_from_ms(MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | 0x8000);
    assert!(flags.contains(MountFlags::RDONLY));
    assert!(flags.contains(MountFlags::NOSUID));
    assert!(flags.contains(MountFlags::NODEV));
    assert!(flags.contains(MountFlags::NOEXEC));
    assert_eq!(flags.bits(), 1 | 2 | 4 | 8);

    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/tmp");

    mount("/tmp", "tmpfs", "tmpfs", MS_NOEXEC).unwrap();
    assert_eq!(stat_path("/tmp").unwrap().mode, S_IFDIR | 0o1777);
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .find(|point| point.target() == "/tmp")
            .map(|point| point.flags()),
        Some(MountFlags::NOEXEC)
    );
    umount("/tmp").unwrap();
}

#[test]
fn mount_bind_directory_and_file_with_null_fstype() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/bind-dst");
    let _ = umount("/bind-file");
    let _ = mkdir("/bind-src", Mode::new(0o755));
    let _ = mkdir("/bind-dst", Mode::new(0o755));

    let fd = open(
        "/bind-src/file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();
    let fd = open(
        "/bind-file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();

    mount_with_data("/bind-dst", "/bind-src", None, MS_BIND | MS_REC, "").unwrap();
    assert_eq!(stat_path("/bind-dst/file").unwrap().mode, S_IFREG | 0o644);

    mount_with_data("/bind-file", "/hello.txt", None, MS_BIND, "").unwrap();
    let fd = open("/bind-file", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    let mut buffer = [0u8; 32];
    let read = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], HELLO);
    close(fd).unwrap();

    umount("/bind-file").unwrap();
    umount("/bind-dst").unwrap();
}

#[test]
fn overmount_replaces_the_previous_mount_and_copies_data() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/tmp");

    mount_with_data("/tmp", "tmpfs", Some("tmpfs"), 0, "mode=1777,size=4096").unwrap();
    let fd = open(
        "/tmp/first",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();

    mount_with_data("/tmp", "tmpfs", Some("tmpfs"), 0, "size=8192").unwrap();
    assert_eq!(stat_path("/tmp/first").unwrap_err(), KernelError::NotFound);
    let fd = open(
        "/tmp/second",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .filter(|point| point.target() == "/tmp")
            .count(),
        1
    );

    umount("/tmp").unwrap();
}

#[test]
fn mount_remount_changes_flags_only_for_the_request() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/tmp");

    mount("/tmp", "tmpfs", "tmpfs", MS_NOEXEC).unwrap();
    let fd = open(
        "/tmp/data",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();

    // A classic remount replaces the mutable flag set.
    mount_with_data("/tmp", "", None, MS_REMOUNT | MS_RDONLY, "").unwrap();
    let flags = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/tmp")
        .map(|point| point.flags())
        .unwrap();
    assert!(flags.contains(MountFlags::RDONLY));
    assert!(!flags.contains(MountFlags::NOEXEC));
    assert_eq!(
        open("/tmp/data", OpenFlags::RDWR, Mode::new(0o644)).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );

    // An empty remount clears the mutable set again.
    mount_with_data("/tmp", "", None, MS_REMOUNT, "").unwrap();
    let fd = open("/tmp/data", OpenFlags::RDWR, Mode::new(0o644)).unwrap();
    close(fd).unwrap();

    // Bind-style remount merges only the requested flags.
    mount("/tmp", "tmpfs", "tmpfs", MS_NOEXEC).unwrap();
    mount_with_data("/tmp", "", None, MS_REMOUNT | MS_BIND | MS_RDONLY, "").unwrap();
    mount_with_data("/tmp", "", None, MS_REMOUNT | MS_BIND, "").unwrap();
    let flags = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/tmp")
        .map(|point| point.flags())
        .unwrap();
    assert!(flags.contains(MountFlags::RDONLY));
    assert!(flags.contains(MountFlags::NOEXEC));

    umount("/tmp").unwrap();
}

#[test]
fn mount_move_relocates_the_mount_and_keeps_its_id() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/mnt");
    let _ = umount("/tmp");

    mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    let fd = open(
        "/tmp/file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    close(fd).unwrap();
    let id = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/tmp")
        .map(|point| point.id())
        .unwrap();

    mount_with_data("/mnt", "/tmp", None, MS_MOVE, "").unwrap();

    assert_eq!(stat_path("/mnt/file").unwrap().mode, S_IFREG | 0o644);
    assert_eq!(stat_path("/tmp/file").unwrap_err(), KernelError::NotFound);
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .find(|point| point.target() == "/mnt")
            .map(|point| point.id()),
        Some(id)
    );
    umount("/mnt").unwrap();
}

#[test]
fn umount_detach_removes_nested_mounts() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/tmp/sub");
    let _ = umount("/tmp");

    mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    mkdir("/tmp/sub", Mode::new(0o755)).unwrap();
    mount("/tmp/sub", "tmpfs", "tmpfs", 0).unwrap();
    assert_eq!(umount("/tmp").unwrap_err(), KernelError::Busy);

    umount_with_flags("/tmp", MNT_DETACH).unwrap();
    let mounts = VFS.lock().mounts().to_vec();
    assert!(
        !mounts
            .iter()
            .any(|point| point.target() == "/tmp" || point.target() == "/tmp/sub")
    );
    assert_eq!(stat_path("/tmp").unwrap().mode, S_IFDIR | 0o755);
}

#[test]
fn null_fstype_propagation_is_a_checked_noop() {
    let _guard = TEST_LOCK.lock();
    setup();

    mount_with_data("/", "", None, MS_REC | MS_PRIVATE, "").unwrap();
    mount_with_data("/", "", None, MS_SHARED, "").unwrap();
    mount_with_data("/", "", None, MS_SLAVE, "").unwrap();
    mount_with_data("/", "", None, MS_UNBINDABLE, "").unwrap();

    assert_eq!(
        mount_with_data("/", "", None, 0, "").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_with_data("/", "", None, MS_REC, "").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_with_data("/", "", None, MS_SHARED | MS_PRIVATE, "").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        mount_with_data("/missing-prop", "", None, MS_REC | MS_PRIVATE, "").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn mount_ignores_unknown_flag_bits_for_known_drivers() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/tmp");

    mount_with_data("/tmp", "tmpfs", Some("tmpfs"), MS_RDONLY | 0x8000_0000, "").unwrap();
    let flags = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/tmp")
        .map(|point| point.flags())
        .unwrap();
    assert_eq!(flags, MountFlags::RDONLY);
    umount("/tmp").unwrap();

    assert_eq!(
        mount_with_data("/tmp", "", None, 0x8000_0000, "").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        umount_with_flags("/tmp", 4).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        umount_with_flags("/tmp", 0x8000_0000).unwrap_err(),
        KernelError::InvalidArgument
    );
    mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    umount_with_flags("/tmp", MNT_FORCE).unwrap();
}

#[test]
fn mount_bind_move_and_remount_reject_missing_targets() {
    let _guard = TEST_LOCK.lock();
    setup();

    assert_eq!(
        mount_with_data("/missing-bind", "/hello.txt", None, MS_BIND, "").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        mount_with_data("/missing-move", "/tmp", None, MS_MOVE, "").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        mount_with_data("/missing-remount", "", None, MS_REMOUNT, "").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn overlay_demo_serves_lower_and_writes_upper() {
    let _guard = TEST_LOCK.lock();
    setup();

    let hello = stat_path("/overlay/hello.txt").unwrap();
    assert_eq!(hello.mode, S_IFREG | 0o644);
    assert_eq!(hello.size, 19);
    let fd = open("/overlay/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    let mut buffer = [0u8; 19];
    assert_eq!(read(fd, &mut buffer).unwrap(), 19);
    assert_eq!(&buffer, b"hello from overlay\n");
    close(fd).unwrap();

    let a = stat_path("/overlay/dir/a").unwrap();
    assert_eq!(a.mode, S_IFREG | 0o644);
    assert_eq!(a.size, 2);

    let fd = open(
        "/overlay/new.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(write(fd, b"upper").unwrap(), 5);
    close(fd).unwrap();
    assert_eq!(stat_path("/overlay/new.txt").unwrap().size, 5);
    let fd = open("/overlay/new.txt", OpenFlags::RDONLY, Mode::new(0o600)).unwrap();
    let mut upper = [0u8; 5];
    assert_eq!(read(fd, &mut upper).unwrap(), 5);
    assert_eq!(&upper, b"upper");
    close(fd).unwrap();

    VFS.lock().unlink("/overlay/hello.txt").unwrap();
    assert_eq!(
        stat_path("/overlay/hello.txt").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn symlink_link_rename_and_metadata_operations() {
    let _guard = TEST_LOCK.lock();
    setup();

    for path in ["/t-file", "/t-link", "/t-hard", "/t-renamed"] {
        let _ = unlink(path);
    }
    let fd = open(
        "/t-file",
        OpenFlags::WRONLY | OpenFlags::CREAT,
        Mode::new(0o644),
    )
    .unwrap();
    write(fd, b"payload").unwrap();
    close(fd).unwrap();

    symlink("/t-file", "/t-link").unwrap();
    assert_eq!(readlink("/t-link").unwrap(), b"/t-file");
    let link_meta = lstat_path("/t-link").unwrap();
    assert_eq!(link_meta.mode & S_IFMT, S_IFLNK);
    assert_eq!(link_meta.size, 7);

    rename("/t-file", "/t-renamed").unwrap();
    assert_eq!(stat_path("/t-file").unwrap_err(), KernelError::NotFound);
    assert_eq!(stat_path("/t-renamed").unwrap().size, 7);
    rename("/t-renamed", "/t-file").unwrap();
    assert_eq!(stat_path("/t-file").unwrap().size, 7);

    link("/t-file", "/t-hard").unwrap();
    assert_eq!(stat_path("/t-hard").unwrap().nlink, 2);
    assert_eq!(stat_path("/t-file").unwrap().nlink, 2);
    unlink("/t-hard").unwrap();
    assert_eq!(stat_path("/t-file").unwrap().nlink, 1);

    chmod("/t-file", Mode::new(0o600)).unwrap();
    let meta = stat_path("/t-file").unwrap();
    assert_eq!(meta.mode, S_IFREG | 0o600);
    chown("/t-file", 1000, 1000).unwrap();
    let meta = stat_path("/t-file").unwrap();
    assert_eq!((meta.uid, meta.gid), (1000, 1000));
    let atime = Timespec {
        tv_sec: 10,
        tv_nsec: 11,
    };
    let mtime = Timespec {
        tv_sec: 20,
        tv_nsec: 21,
    };
    set_times("/t-file", Some(atime), Some(mtime)).unwrap();
    let meta = stat_path("/t-file").unwrap();
    assert_eq!((meta.atime, meta.mtime), (atime, mtime));

    unlink("/t-file").unwrap();
    unlink("/t-link").unwrap();
}

#[test]
fn devtmpfs_exposes_registered_block_devices() {
    let _guard = TEST_LOCK.lock();
    setup();
    kernel_fs::devfs::reset_block_devices();
    let _reset = BlockRegistryReset;

    register_mock_block("vda1", 4);
    let meta = stat_path("/dev/vda1").unwrap();
    assert_eq!(meta.mode, S_IFBLK | 0o660);
    assert_eq!(meta.size, 4 * 512);

    let fd = open("/dev/vda1", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut sector = [0u8; 512];
    assert_eq!(read(fd, &mut sector).unwrap(), 512);
    assert_eq!(sector, [0u8; 512]);
    assert_eq!(lseek(fd, 512, seek::SET).unwrap(), 512);
    assert_eq!(read(fd, &mut sector).unwrap(), 512);
    assert_eq!(sector, [1u8; 512]);
    close(fd).unwrap();

    let fd = open("/dev/vda1", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(write(fd, b"x").unwrap_err(), KernelError::Abi(Errno::EROFS));
    close(fd).unwrap();

    let dir = open(
        "/dev",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut buffer = [0u8; 1024];
    let written = getdents64(dir, &mut buffer).unwrap();
    let entries = parse_dirents(&buffer, written);
    let entry = entries
        .iter()
        .find(|entry| entry.name == "vda1")
        .unwrap_or_else(|| panic!("missing /dev/vda1"));
    assert_eq!(entry.file_type, 6, "/dev/vda1 is not a block device");
    close(dir).unwrap();
}

#[test]
fn mount_ext4_resolves_sources_and_reports_errors() {
    let _guard = TEST_LOCK.lock();
    setup();
    kernel_fs::devfs::reset_block_devices();
    let _reset = BlockRegistryReset;

    register_mock_block("vdb1", 8);
    assert_eq!(
        mount("/mnt", "/dev/vdb1/extra", "ext4", 0).unwrap_err(),
        KernelError::Abi(Errno::ENODEV)
    );
    assert_eq!(
        mount("/mnt", "", "ext4", 0).unwrap_err(),
        KernelError::Abi(Errno::ENODEV)
    );
    assert_eq!(
        mount("/mnt", "/dev/missing", "ext4", 0).unwrap_err(),
        KernelError::Abi(Errno::ENODEV)
    );

    let device = block_device_from_source("/dev/vdb1").unwrap();
    let mut sector = [0u8; 512];
    device.read_blocks(0, &mut sector).unwrap();
    assert_eq!(sector, [0u8; 512]);

    // Ambas formas llegan a Ext4Fs; la imagen a cero falla al parsear el
    // superbloque con un error de sistema de ficheros, no con ENODEV.
    assert_eq!(
        mount("/mnt", "/dev/vdb1", "ext4", 0).unwrap_err(),
        KernelError::Corrupted
    );
    assert_eq!(
        mount("/mnt", "vdb1", "ext4", 0).unwrap_err(),
        KernelError::Corrupted
    );
    assert_eq!(stat_path("/mnt").unwrap().mode, S_IFDIR | 0o555);
}

#[test]
fn resolve_root_path_walks_a_cgroup_mount_behind_a_chroot_prefix() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/mnt/sys/fs/cgroup");
    let _ = umount("/mnt");
    mount("/mnt", "tmpfs", "tmpfs", 0).unwrap();
    mkdir("/mnt/sys", Mode::new(0o755)).unwrap();
    mkdir("/mnt/sys/fs", Mode::new(0o755)).unwrap();
    mkdir("/mnt/sys/fs/cgroup", Mode::new(0o755)).unwrap();
    mount("/mnt/sys/fs/cgroup", "cgroup2", "cgroup2", 0).unwrap();

    // systemd runs inside a chroot and resolves its cgroup names against the
    // global mount; the result must stay anchored at the logical root.
    let absolute = resolve_root_path("/mnt", "/mnt/sys/fs/cgroup", "init.scope", false).unwrap();
    assert_eq!(absolute, "/mnt/sys/fs/cgroup/init.scope");
    mkdir(&absolute, Mode::new(0o755)).unwrap();
    assert_eq!(stat_path(&absolute).unwrap().mode & 0o170000, 0o040000);

    let dir = open(
        "/mnt/sys/fs/cgroup",
        OpenFlags::PATH | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(
        crate::fd::fd_dir_path(0, dir).unwrap(),
        Some(String::from("/mnt/sys/fs/cgroup"))
    );
    assert_eq!(
        resolve_root_path("/mnt", "/mnt/sys/fs/cgroup", "system.slice", false).unwrap(),
        "/mnt/sys/fs/cgroup/system.slice"
    );
    close(dir).unwrap();

    umount("/mnt/sys/fs/cgroup").unwrap();
    umount("/mnt").unwrap();
}

#[test]
fn mount_table_try_reports_a_held_registry_instead_of_blocking() {
    let _guard = TEST_LOCK.lock();
    setup();
    assert!(!mount_table().is_empty());
    assert!(mount_table_try().is_some());

    // A filesystem callback reached from a path walk runs with the registry
    // already locked; the try variant must decline instead of spinning.
    let vfs = VFS.lock();
    assert!(mount_table_try().is_none());
    drop(vfs);
    assert!(mount_table_try().is_some());
}
