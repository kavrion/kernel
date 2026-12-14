use super::*;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;

static CMDLINE_TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn boot_cmdline_is_stored_and_bounded() {
    let _guard = CMDLINE_TEST_LOCK.lock();
    let previous = boot_cmdline();
    set_boot_cmdline(b"root=/dev/vda1 rw init=/sbin/init");
    assert_eq!(boot_cmdline(), b"root=/dev/vda1 rw init=/sbin/init");

    let long = [b'x'; BOOT_CMDLINE_MAX + 16];
    set_boot_cmdline(&long);
    assert_eq!(boot_cmdline().len(), BOOT_CMDLINE_MAX);
    set_boot_cmdline(&previous);
}

#[test]
fn filesystems_lists_builtins_and_mounted_drivers() {
    let text = String::from_utf8(filesystems_text()).expect("utf8");
    assert!(text.contains("nodev\tdevpts\n"));
    assert!(text.contains("nodev\tproc\n"));
    assert!(text.contains("nodev\tcgroup2\n"));
    assert!(text.contains("ext4\n"));
    assert!(!text.contains("nodev\text4"));
}

#[test]
fn cgroup_reports_the_unified_root() {
    assert_eq!(BACKEND.cgroup(), b"0::/\n");
}

#[test]
fn mountinfo_reports_a_cgroup2_mount() {
    let tmpfs = kernel_fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root, MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new(
            "/sys/fs/cgroup",
            tmpfs.root(),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            "cgroup2",
        )
        .expect("cgroup2 mount"),
    ];
    let text = String::from_utf8(format_mountinfo(&mounts, "/")).expect("utf8");
    assert!(text.contains(
        "2 1 0:1 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw,nosuid,nodev,noexec\n"
    ));
}

#[test]
fn mountinfo_uses_the_linux_field_layout() {
    let tmpfs = kernel_fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root, MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/proc", tmpfs.root(), MountFlags::RDONLY, "proc").expect("proc mount"),
    ];
    let text = String::from_utf8(format_mountinfo(&mounts, "/")).expect("utf8");
    assert!(text.contains("1 1 0:0 / / rw - tmpfs tmpfs rw\n"));
    assert!(text.contains("2 1 0:1 / /proc ro - proc proc ro\n"));
}

#[test]
fn devices_reports_the_tty_aliases() {
    let text = String::from_utf8(devices_text()).expect("utf8");
    assert!(text.starts_with("Character devices:\n"));
    assert!(text.contains("  4 ttyS0\n"));
    assert!(text.contains("  5 console\n"));
    assert!(text.contains("Block devices:\n"));
}

#[test]
fn partitions_reports_the_header() {
    let text = String::from_utf8(partitions_text()).expect("utf8");
    assert!(text.starts_with("major minor  #blocks  name\n"));
}

#[test]
fn cmdline_is_nul_separated_and_bounded() {
    let argv = [
        String::from("bash"),
        String::from("-c"),
        String::from("true"),
    ];
    let mut buffer = [0u8; 32];
    let len = encode_cmdline(&argv, &mut buffer);
    assert_eq!(&buffer[..len], b"bash\0-c\0true\0");

    let long = [String::from("x"), String::from("y")];
    let mut small = [0u8; 4];
    let len = encode_cmdline(&long, &mut small);
    assert_eq!(&small[..len], b"x\0y\0");
}

#[test]
fn state_letters_cover_every_scheduler_state() {
    assert_eq!(state_letter(TaskState::Running), b'R');
    assert_eq!(state_letter(TaskState::Runnable), b'R');
    assert_eq!(state_letter(TaskState::Blocked), b'S');
    assert_eq!(state_letter(TaskState::Sleeping), b'S');
    assert_eq!(state_letter(TaskState::Zombie), b'Z');
    assert_eq!(state_letter(TaskState::Dead), b'X');
}

#[test]
fn meminfo_has_linux_fields() {
    let text = String::from_utf8(meminfo_text()).expect("utf8");
    for key in [
        "MemTotal:",
        "MemFree:",
        "MemAvailable:",
        "Buffers:",
        "Cached:",
        "PageTables:",
        "PageCachePages:",
        "PageCachePinned:",
        "PageCacheRefs:",
    ] {
        assert!(text.contains(key), "missing {key}");
    }
}

#[test]
fn mounts_use_the_mounted_driver_names_and_flags() {
    let tmpfs = kernel_fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root, MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/mnt", tmpfs.root(), MountFlags::RDONLY, "ext4").expect("ext4 mount"),
    ];
    let text = String::from_utf8(format_mounts(&mounts)).expect("utf8");
    assert!(text.contains("tmpfs / tmpfs rw 0 0\n"));
    assert!(text.contains("ext4 /mnt ext4 ro 0 0\n"));
}

#[test]
fn permissions_match_the_vma_protection_bits() {
    assert_eq!(permissions(0b111), "rwxp");
    assert_eq!(permissions(0b101), "r-xp");
    assert_eq!(permissions(0), "---p");
}

#[test]
fn fdinfo_reports_regular_files_and_pidfds() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().expect("vfs init");
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 7, TaskState::Running);
    crate::fd::fd_init(0).expect("fd init");
    let fd =
        crate::fd::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).expect("open hello");
    let info = BACKEND.fdinfo(7, fd).expect("regular fdinfo");
    assert_ne!(info.mnt_id, 0);
    crate::fd::fd_close(0, fd).expect("close");
    assert_eq!(BACKEND.fdinfo(7, fd), None);
    let pidfd = crate::fd::fd_pidfd_open(7, 0).expect("pidfd");
    let info = BACKEND.fdinfo(7, pidfd).expect("pidfd info");
    assert_eq!((info.pid, info.flags), (Some(7), OpenFlags::RDWR.bits()));
    crate::fd::fd_close(0, pidfd).expect("close pidfd");
    crate::process::test_support::clear();
}

#[test]
fn backend_reads_a_fake_process_table() {
    let _lock = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(1, 7, TaskState::Running);
    let process = BACKEND.process(7).expect("fake process");
    assert_eq!(process.pid, 7);
    assert_eq!(process.ppid, 0);
    assert_eq!(process.state, b'R');
    crate::process::test_support::clear();
}

#[test]
fn readlink_reports_the_real_file_path() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().expect("vfs init");
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 7, TaskState::Running);
    crate::fd::fd_init(0).expect("fd init");
    let fd =
        crate::fd::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).expect("open hello");
    assert_eq!(
        BACKEND.readlink(7, &format!("fd/{fd}")),
        Some(b"/hello.txt".to_vec())
    );
    crate::fd::fd_close(0, fd).expect("close");
    assert_eq!(BACKEND.readlink(7, &format!("fd/{fd}")), None);
    crate::process::test_support::clear();
}
