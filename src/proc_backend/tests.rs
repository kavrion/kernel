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
fn cgroup_for_reports_the_recorded_membership_path() {
    clear_process_cgroups();
    set_process_cgroup(
        4242,
        "/user.slice/user-1000.slice/user@1000.service/init.scope",
    );
    assert_eq!(
        BACKEND.cgroup_for(4242),
        b"0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
    );
    assert_eq!(BACKEND.cgroup_for(9999), b"0::/\n");
    // Moving the PID updates the path in place.
    set_process_cgroup(4242, "/user.slice/user-1000.slice/session-c1.scope");
    assert_eq!(
        BACKEND.cgroup_for(4242),
        b"0::/user.slice/user-1000.slice/session-c1.scope\n"
    );
    clear_process_cgroups();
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
    let root_id = mounts[0].id();
    let cgroup_id = mounts[1].id();
    assert!(text.contains(&format!(
        "{cgroup_id} {root_id} 0:1 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw,nosuid,nodev,noexec\n"
    )));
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
    let root_id = mounts[0].id();
    let proc_id = mounts[1].id();
    assert!(text.contains(&format!(
        "{root_id} {root_id} 0:0 / / rw - tmpfs tmpfs rw\n"
    )));
    assert!(text.contains(&format!(
        "{proc_id} {root_id} 0:1 / /proc ro - proc proc ro\n"
    )));
}

fn mountinfo_line(text: &str, target: &str) -> Option<(u64, u64)> {
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(4) == Some(target))?;
    let mut fields = line.split_whitespace();
    let id = fields.next()?.parse().ok()?;
    let parent = fields.next()?.parse().ok()?;
    Some((id, parent))
}

#[test]
fn mountinfo_ids_match_statx_mount_ids_for_the_same_path() {
    let tmpfs = kernel_fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root, MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/dev", tmpfs.root(), MountFlags::empty(), "devtmpfs").expect("dev mount"),
        MountPoint::new("/sys", tmpfs.root(), MountFlags::empty(), "sysfs").expect("sys mount"),
        MountPoint::new(
            "/sys/fs/cgroup",
            tmpfs.root(),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            "cgroup2",
        )
        .expect("cgroup2 mount"),
    ];
    let text = String::from_utf8(format_mountinfo(&mounts, "/")).expect("utf8");

    for (path, target) in [
        ("/", "/"),
        ("/hello.txt", "/"),
        ("/dev", "/dev"),
        ("/dev/ttyS0", "/dev"),
        ("/sys", "/sys"),
        ("/sys/class/tty/ttyS0", "/sys"),
        ("/sys/fs/cgroup", "/sys/fs/cgroup"),
        ("/sys/fs/cgroup/system.slice", "/sys/fs/cgroup"),
    ] {
        // Same lookup as statx: longest covering mount, falling back to the
        // root mount when no path-specific mount exists.
        let statx_mnt_id = kernel_fs::mount::covering_mount(&mounts, path)
            .or_else(|| kernel_fs::mount::covering_mount(&mounts, "/"))
            .map(MountPoint::id)
            .expect("statx mount id");
        let (mountinfo_id, _) = mountinfo_line(&text, target).expect("mountinfo line");
        assert_eq!(mountinfo_id, statx_mnt_id, "path {path}");
        assert_eq!(
            mountinfo_id,
            kernel_fs::mount::mount_id_for_path(&mounts, path).expect("mount id for path"),
            "path {path}"
        );
    }

    let root_id = mounts[0].id();
    let sys_id = mounts[2].id();
    let cgroup_id = mounts[3].id();
    assert_eq!(mountinfo_line(&text, "/").unwrap().1, root_id);
    assert_eq!(mountinfo_line(&text, "/sys").unwrap().1, root_id);
    assert_eq!(mountinfo_line(&text, "/sys/fs/cgroup").unwrap().1, sys_id);
    assert_ne!(root_id, cgroup_id);
}

#[test]
fn mountinfo_ids_follow_the_live_mount_table_order() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().expect("vfs init");
    let mounts = crate::vfs::mount_table();
    let try_mounts = crate::vfs::mount_table_try().expect("mount table try");
    let ids: Vec<u64> = mounts.iter().map(MountPoint::id).collect();
    let try_ids: Vec<u64> = try_mounts.iter().map(MountPoint::id).collect();
    assert_eq!(ids, try_ids, "visible mount order must match");

    let text = String::from_utf8(format_mountinfo(&mounts, "/")).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), mounts.len());
    for (line, mount) in lines.iter().zip(&mounts) {
        let mut fields = line.split_whitespace();
        let id: u64 = fields.next().expect("id").parse().expect("numeric id");
        assert_eq!(id, mount.id());
        let target = fields.nth(3).expect("mount point field");
        assert_eq!(target, mount.target());
    }

    let dev_id = mountinfo_line(&text, "/dev").expect("/dev line").0;
    assert_eq!(
        dev_id,
        kernel_fs::mount::mount_id_for_path(&mounts, "/dev").expect("statx mount id")
    );
}

#[test]
fn mountinfo_chroot_keeps_ids_and_hides_outside_mounts() {
    let tmpfs = kernel_fs::Tmpfs::new();
    let root = tmpfs.root();
    let mounts = [
        MountPoint::new("/", root, MountFlags::empty(), "tmpfs").expect("root mount"),
        MountPoint::new("/mnt", tmpfs.root(), MountFlags::empty(), "ext4").expect("mnt mount"),
        MountPoint::new("/mnt/sys", tmpfs.root(), MountFlags::empty(), "sysfs").expect("sys mount"),
        MountPoint::new("/var", tmpfs.root(), MountFlags::empty(), "tmpfs").expect("var mount"),
    ];
    let text = String::from_utf8(format_mountinfo(&mounts, "/mnt")).expect("utf8");
    assert_eq!(text.lines().count(), 2);
    assert!(!text.contains("/var"));

    let mnt_id = mounts[1].id();
    let sys_id = mounts[2].id();
    let (root_line_id, root_parent) = mountinfo_line(&text, "/").expect("chroot root line");
    assert_eq!(root_line_id, mnt_id);
    assert_eq!(root_parent, mnt_id);
    let (sys_line_id, sys_parent) = mountinfo_line(&text, "/sys").expect("chroot sys line");
    assert_eq!(sys_line_id, sys_id);
    assert_eq!(sys_parent, mnt_id);
    assert_eq!(
        kernel_fs::mount::mount_id_for_path(&mounts, "/mnt/sys/fs").expect("statx id"),
        sys_line_id
    );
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
    let text = String::from_utf8(format_mounts(&mounts, "/")).expect("utf8");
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
    assert_eq!(BACKEND.readlink(7, "root"), Some(b"/".to_vec()));
    assert_eq!(BACKEND.readlink(7, "cwd"), Some(b"/".to_vec()));
    crate::fd::fd_close(0, fd).expect("close");
    assert_eq!(BACKEND.readlink(7, &format!("fd/{fd}")), None);
    crate::process::test_support::clear();
}

#[test]
fn exe_readlink_strips_the_logical_root_prefix() {
    assert_eq!(
        visible_exe_path(b"/mnt/tmp/tool", "/mnt"),
        b"/tmp/tool".to_vec()
    );
    assert_eq!(visible_exe_path(b"/mnt", "/mnt"), b"/".to_vec());
    assert_eq!(
        visible_exe_path(b"/usr/bin/sh", "/mnt"),
        b"/usr/bin/sh".to_vec()
    );
    assert_eq!(visible_exe_path(b"/mnt/tool", "/"), b"/mnt/tool".to_vec());
    assert_eq!(
        visible_exe_path(b"/mntx/tool", "/mnt"),
        b"/mntx/tool".to_vec()
    );
}

#[test]
fn inherit_command_copies_parent_command_to_child() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8000, TaskState::Running);
    crate::process::test_support::install_child(1, 8001, 8000, TaskState::Runnable);
    update_command(
        8000,
        Some(b"/bin/parent\0--flag\0"),
        Some(b"/usr/bin/parent"),
    );
    assert!(command_for(8001).is_none());

    inherit_command(8000, 8001);
    let child = command_for(8001).expect("child command");
    assert_eq!(child.pid, 8001);
    assert_eq!(&child.argv[..child.argv_len], b"/bin/parent\0--flag\0");
    assert_eq!(&child.exe[..child.exe_len], b"/usr/bin/parent");
    assert_eq!(
        BACKEND.readlink(8001, "exe"),
        Some(b"/usr/bin/parent".to_vec())
    );

    let parent = command_for(8000).expect("parent command");
    assert_eq!(&parent.argv[..parent.argv_len], b"/bin/parent\0--flag\0");
    assert_eq!(&parent.exe[..parent.exe_len], b"/usr/bin/parent");
    crate::process::test_support::clear();
}

#[test]
fn update_command_prunes_dead_pids_before_assigning() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8100, TaskState::Running);
    crate::process::test_support::install(1, 8101, TaskState::Running);
    update_command(8100, Some(b"live\0"), Some(b"/bin/live"));
    update_command(8101, Some(b"dead\0"), Some(b"/bin/dead"));
    assert!(command_for(8101).is_some());

    // Drop PID 8101 from the process table and assign the next command; the
    // stale entry must be pruned and the live one retained.
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8100, TaskState::Running);
    update_command(8100, Some(b"live\0"), None);
    assert!(command_for(8101).is_none());
    let live = command_for(8100).expect("live command");
    assert_eq!(&live.exe[..live.exe_len], b"/bin/live");
    assert_eq!(&live.argv[..live.argv_len], b"live\0");
    crate::process::test_support::clear();
}

#[test]
fn process_capabilities_fall_back_to_root_only_for_pid_one() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();

    // Synthetic PID 1 without a process table entry gets conventional root
    // capability sets, never an all-ones mask.
    let synthetic = BACKEND.process(1).expect("synthetic pid 1");
    assert_eq!(synthetic.cap_effective, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_bounding, CapabilitySets::ALL_KNOWN);
    assert_eq!(synthetic.cap_inheritable, 0);
    assert_eq!(synthetic.cap_ambient, 0);
    assert_ne!(synthetic.cap_effective, u64::MAX);

    let info = ProcessInfo {
        slot: 0,
        pid: 999,
        ppid: 0,
        pgid: 999,
        sid: 999,
        state: TaskState::Running,
    };
    let untracked = build_process(&info);
    assert_eq!(untracked.cap_inheritable, 0);
    assert_eq!(untracked.cap_permitted, 0);
    assert_eq!(untracked.cap_effective, 0);
    assert_eq!(untracked.cap_bounding, 0);
    assert_eq!(untracked.cap_ambient, 0);
    assert_ne!(untracked.cap_effective, u64::MAX);
}

#[test]
fn proc_backend_ping_group_range_roundtrips_through_net() {
    let _lock = crate::net::RANGE_TEST_LOCK.lock();
    let backend: &dyn kernel_fs::procfs::ProcBackend = &BACKEND;
    let previous = backend.ping_group_range().expect("kernel range");
    assert_eq!(backend.set_ping_group_range(1000, 2000), Some(Ok(())));
    assert_eq!(backend.ping_group_range(), Some((1000, 2000)));
    assert_eq!(crate::net::ping_group_range(), (1000, 2000));
    assert_eq!(
        backend.set_ping_group_range(0, 0x7fff_ffff + 1),
        Some(Err(kernel_core::KernelError::Abi(
            kernel_abi::Errno::EINVAL
        )))
    );
    assert_eq!(
        backend.set_ping_group_range(previous.0, previous.1),
        Some(Ok(()))
    );
}

#[test]
fn proc_backend_hostname_follows_current_uts_namespace() {
    use crate::process::test_support::{self, TABLE_TEST_LOCK};
    use crate::process::{CapabilitySets, Credentials};
    use kernel_core::task::TaskState;

    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    crate::process::uts::reset_namespaces();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_credentials(0, Credentials::root());
    test_support::set_current(0);
    let backend: &dyn kernel_fs::procfs::ProcBackend = &BACKEND;

    assert_eq!(backend.hostname(), Some(b"kavrion".to_vec()));
    assert_eq!(backend.domainname(), Some(b"(none)".to_vec()));
    assert_eq!(backend.set_hostname("node-a"), Some(Ok(())));
    assert_eq!(backend.hostname(), Some(b"node-a".to_vec()));
    assert_eq!(backend.set_domainname("example.test"), Some(Ok(())));
    assert_eq!(backend.domainname(), Some(b"example.test".to_vec()));

    let mut nonroot = Credentials::root();
    nonroot.uid = 1000;
    nonroot.euid = 1000;
    nonroot.suid = 1000;
    nonroot.caps = CapabilitySets::empty();
    test_support::set_credentials(0, nonroot);
    assert_eq!(
        backend.set_hostname("denied"),
        Some(Err(kernel_core::KernelError::Abi(kernel_abi::Errno::EPERM)))
    );

    test_support::set_credentials(0, Credentials::root());
    assert_eq!(crate::process::uts::unshare_current(), Ok(()));
    assert_eq!(backend.set_hostname("private"), Some(Ok(())));
    assert_eq!(backend.hostname(), Some(b"private".to_vec()));

    test_support::install(1, 101, TaskState::Running);
    test_support::set_credentials(1, Credentials::root());
    test_support::set_current(1);
    assert_eq!(backend.hostname(), Some(b"node-a".to_vec()));

    test_support::clear();
    crate::process::uts::reset_namespaces();
}

#[test]
fn loadavg_reports_running_total_and_last_pid() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 1, TaskState::Running);
    crate::process::test_support::install(1, 42, TaskState::Blocked);
    let text = String::from_utf8(BACKEND.loadavg()).expect("utf8");
    assert_eq!(text, "0.00 0.00 0.00 1/2 42\n");
    crate::process::test_support::clear();
}

#[test]
fn process_stat_exposes_accumulated_cpu_ticks() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 7, TaskState::Running);
    crate::process::test_support::set_cpu_time_ns(0, 25_000_000, 15_000_000);
    let process = BACKEND.process(7).expect("fake process");
    assert_eq!(process.utime_ticks, 2);
    assert_eq!(process.stime_ticks, 1);
    crate::process::test_support::clear();
}
