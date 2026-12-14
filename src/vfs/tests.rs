use super::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kernel_abi::types::seek;
use kernel_fs::vfs::{S_IFBLK, S_IFLNK};

const HELLO: &[u8] = b"hello from tmpfs\n";

/// Dispositivo de bloque en memoria para los tests de devfs y mount.
struct MockBlockDevice {
    data: Vec<u8>,
}

impl BlockDevice for MockBlockDevice {
    fn block_size(&self) -> u32 {
        512
    }

    fn read_blocks(&self, first: u64, buffer: &mut [u8]) -> KernelResult<()> {
        if buffer.is_empty() || !buffer.len().is_multiple_of(512) {
            return Err(KernelError::InvalidArgument);
        }
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buffer.len())
            .ok_or(KernelError::InvalidArgument)?;
        let source = self.data.get(start..end).ok_or(KernelError::Io)?;
        buffer.copy_from_slice(source);
        Ok(())
    }
}

/// Vacía el registro global de bloque al terminar el test, incluso con panic.
struct BlockRegistryReset;

impl Drop for BlockRegistryReset {
    fn drop(&mut self) {
        kernel_fs::devfs::reset_block_devices();
    }
}

fn register_mock_block(name: &str, sectors: usize) -> Arc<dyn BlockDevice> {
    let mut data = vec![0u8; sectors * 512];
    for (index, chunk) in data.chunks_mut(512).enumerate() {
        chunk.fill(index as u8);
    }
    let size = data.len() as u64;
    let device: Arc<dyn BlockDevice> = Arc::new(MockBlockDevice { data });
    kernel_fs::devfs::register_block_device(name, Arc::clone(&device), size, true).unwrap();
    device
}

fn setup() {
    init().unwrap();
    fd_init(0).unwrap();
}

struct Entry {
    name: String,
    file_type: u8,
    ino: u64,
}

fn parse_dirents(buffer: &[u8], written: usize) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < written {
        let ino = u64::from_le_bytes(buffer[offset..offset + 8].try_into().unwrap());
        let d_off = i64::from_le_bytes(buffer[offset + 8..offset + 16].try_into().unwrap());
        let reclen =
            u16::from_le_bytes(buffer[offset + 16..offset + 18].try_into().unwrap()) as usize;
        let file_type = buffer[offset + 18];
        assert_eq!(reclen % DIRENT64_ALIGN, 0);
        assert!(reclen > DIRENT64_HEADER);
        let name_start = offset + DIRENT64_HEADER;
        let name_end = buffer[name_start..offset + reclen]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap()
            + name_start;
        let name = core::str::from_utf8(&buffer[name_start..name_end]).unwrap();
        entries.push(Entry {
            name: String::from(name),
            file_type,
            ino,
        });
        assert_eq!(d_off, entries.len() as i64);
        offset += reclen;
    }
    assert_eq!(offset, written);
    entries
}

#[test]
fn init_open_read_seek_and_close() {
    let _guard = TEST_LOCK.lock();
    setup();
    let fd = open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert!(fd >= 3);

    let mut buffer = [0u8; 32];
    let first = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..first], HELLO);
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let mut again = [0u8; 32];
    let second = read(fd, &mut again).unwrap();
    assert_eq!(&again[..second], HELLO);
    assert_eq!(lseek(fd, 0, seek::END).unwrap(), HELLO.len() as u64);
    close(fd).unwrap();
}

#[test]
fn open_missing_is_enoent_and_root_lists_demo_tree() {
    let _guard = TEST_LOCK.lock();
    setup();
    assert_eq!(
        open("/missing", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::NotFound
    );

    let fd = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut buffer = [0u8; 1024];
    let written = getdents64(fd, &mut buffer).unwrap();
    let entries = parse_dirents(&buffer, written);
    for name in [".", "..", "dev", "etc", "hello.txt", "motd", "tmp"] {
        assert!(
            entries.iter().any(|entry| entry.name == name),
            "missing {name}"
        );
    }
    let hello = entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .unwrap();
    assert_eq!(hello.file_type, 8);
    assert!(hello.ino > 0);
    let dev = entries.iter().find(|entry| entry.name == "dev").unwrap();
    assert_eq!(dev.file_type, 4);

    assert_eq!(getdents64(fd, &mut buffer).unwrap(), 0);
    close(fd).unwrap();
}

#[test]
fn getdents_respects_short_buffers_and_seek() {
    let _guard = TEST_LOCK.lock();
    setup();
    let fd = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();

    let mut tiny = [0u8; 8];
    assert_eq!(
        getdents64(fd, &mut tiny).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);

    let mut partial = [0u8; 32];
    let written = getdents64(fd, &mut partial).unwrap();
    assert_eq!(written, 24);
    let entries = parse_dirents(&partial, written);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, ".");
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let mut full = [0u8; 1024];
    assert!(getdents64(fd, &mut full).unwrap() > written);
    close(fd).unwrap();
}

#[test]
fn create_write_read_tracks_the_offset() {
    let _guard = TEST_LOCK.lock();
    setup();
    let path = "/vfs-create-test";
    let fd = open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(write(fd, b"abcdef").unwrap(), 6);
    assert_eq!(lseek(fd, 2, seek::SET).unwrap(), 2);
    assert_eq!(write(fd, b"XY").unwrap(), 2);
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 6];
    assert_eq!(read(fd, &mut buffer).unwrap(), 6);
    assert_eq!(&buffer, b"abXYef");
    assert_eq!(lseek(fd, 0, seek::END).unwrap(), 6);
    close(fd).unwrap();

    assert_eq!(
        open(
            path,
            OpenFlags::CREAT | OpenFlags::EXCL | OpenFlags::RDONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::AlreadyExists
    );
    VFS.lock().unlink(path).unwrap();
}

#[test]
fn error_paths() {
    let _guard = TEST_LOCK.lock();
    setup();

    close(0).unwrap();
    assert_eq!(close(0).unwrap_err(), KernelError::Abi(Errno::EBADF));
    close(1).unwrap();
    close(2).unwrap();
    assert_eq!(close(2).unwrap_err(), KernelError::Abi(Errno::EBADF));
    assert_eq!(close(999).unwrap_err(), KernelError::Abi(Errno::EBADF));
    assert_eq!(
        open("/hello.txt", OpenFlags(0o3), Mode::new(0)).unwrap_err(),
        KernelError::InvalidArgument
    );

    let fd = open("/motd", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        lseek(fd, -1, seek::SET).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(lseek(fd, 0, 99).unwrap_err(), KernelError::InvalidArgument);
    let mut buffer = [0u8; 64];
    assert_eq!(
        getdents64(fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    close(fd).unwrap();

    let mut empty = [];
    assert_eq!(
        read(1, &mut empty).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
}

#[test]
fn stat_path_reports_the_demo_tree() {
    use kernel_fs::vfs::{S_IFDIR, S_IFREG};

    let _guard = TEST_LOCK.lock();
    setup();

    let root = stat_path("/").unwrap();
    assert_eq!(root.ino, 1);
    assert_eq!(root.mode, S_IFDIR | 0o755);
    assert_eq!(root.size, 0);

    let hello = stat_path("/hello.txt").unwrap();
    assert!(hello.ino > 1);
    assert_eq!(hello.mode, S_IFREG | 0o644);
    assert_eq!(hello.size, HELLO.len() as u64);
    assert_eq!(stat_path("hello.txt").unwrap(), hello);
    assert_eq!(stat_path("./hello.txt").unwrap(), hello);

    assert_eq!(stat_path("").unwrap_err(), KernelError::InvalidArgument);
    assert_eq!(stat_path("/missing").unwrap_err(), KernelError::NotFound);
    assert!(access_path("/").is_ok());
    assert_eq!(access_path("/missing").unwrap_err(), KernelError::NotFound);
}

#[test]
fn devtmpfs_mount_exposes_character_devices() {
    let _guard = TEST_LOCK.lock();
    setup();

    let null = stat_path("/dev/null").unwrap();
    assert_eq!(null.mode, S_IFCHR | 0o666);
    assert_eq!(null.size, 0);
    assert_eq!(stat_path("/dev/zero").unwrap().mode, S_IFCHR | 0o666);
    assert_eq!(stat_path("/dev/full").unwrap().mode, S_IFCHR | 0o666);
    assert_eq!(stat_path("/dev/random").unwrap().mode, S_IFCHR | 0o666);
    assert_eq!(stat_path("/dev/urandom").unwrap().mode, S_IFCHR | 0o666);
    assert_eq!(stat_path("/dev/console").unwrap().mode, S_IFCHR | 0o600);
    assert_eq!(stat_path("/dev/tty").unwrap().mode, S_IFCHR | 0o600);

    let fd = open(
        "/dev",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut buffer = [0u8; 1024];
    let written = getdents64(fd, &mut buffer).unwrap();
    let entries = parse_dirents(&buffer, written);
    for name in [
        "null", "zero", "full", "random", "urandom", "console", "tty",
    ] {
        let entry = entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("missing /dev/{name}"));
        assert_eq!(entry.file_type, 2, "/dev/{name} is not a character device");
        assert!(entry.ino > 0);
    }
    close(fd).unwrap();
}

#[test]
fn devtmpfs_zero_null_and_full_semantics() {
    let _guard = TEST_LOCK.lock();
    setup();

    let fd = open("/dev/zero", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut zeros = [0xffu8; 64];
    assert_eq!(read(fd, &mut zeros).unwrap(), 64);
    assert_eq!(zeros, [0u8; 64]);
    close(fd).unwrap();

    let fd = open("/dev/null", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = [0xaau8; 4];
    assert_eq!(read(fd, &mut buffer).unwrap(), 0);
    assert_eq!(buffer, [0xaau8; 4]);
    close(fd).unwrap();

    let fd = open("/dev/null", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(write(fd, b"discard").unwrap(), 7);
    close(fd).unwrap();

    let fd = open("/dev/full", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(
        write(fd, b"x").unwrap_err(),
        KernelError::Abi(Errno::ENOSPC)
    );
    close(fd).unwrap();
}

#[test]
fn stat_fd_reports_console_and_open_files() {
    let _guard = TEST_LOCK.lock();
    setup();

    for fd in 0..3u64 {
        let meta = stat_fd(fd).unwrap();
        assert_eq!(meta.ino, fd + 1);
        assert_eq!(meta.mode, S_IFCHR | 0o620);
        assert_eq!(meta.size, 0);
    }
    assert_eq!(stat_fd(999).unwrap_err(), KernelError::Abi(Errno::EBADF));

    let dir = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(stat_fd(dir).unwrap(), stat_path("/").unwrap());
    close(dir).unwrap();

    let fd = open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(stat_fd(fd).unwrap(), stat_path("/hello.txt").unwrap());
    close(fd).unwrap();
    assert_eq!(stat_fd(fd).unwrap_err(), KernelError::Abi(Errno::EBADF));
}

#[test]
fn setup_creates_the_proc_and_ext4_mount_targets() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/proc");
    let _ = umount("/sys/fs/cgroup");
    let _ = umount("/sys");
    let proc_meta = stat_path("/proc").unwrap();
    assert_eq!(proc_meta.mode, S_IFDIR | 0o555);
    let mnt = stat_path("/mnt").unwrap();
    assert_eq!(mnt.mode, S_IFDIR | 0o555);
    let cgroup = stat_path("/sys/fs/cgroup").unwrap();
    assert_eq!(cgroup.mode, S_IFDIR | 0o755);
}

#[test]
fn mount_and_umount_proc() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/proc");

    mount("/proc", "proc", "proc", 0).unwrap();
    let version = stat_path("/proc/version").unwrap();
    assert_eq!(version.mode, kernel_fs::vfs::S_IFREG | 0o444);
    assert!(version.size > 0);
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .find(|point| point.target() == "/proc")
            .map(|point| point.flags()),
        Some(MountFlags::empty())
    );

    // Re-mounting an occupied target replaces the previous mount; the last
    // one wins and no EEXIST is reported.
    mount("/proc", "proc", "proc", 0).unwrap();
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .filter(|point| point.target() == "/proc")
            .count(),
        1
    );
    umount("/proc").unwrap();
    assert_eq!(stat_path("/proc").unwrap().mode, S_IFDIR | 0o555);
    assert_eq!(
        stat_path("/proc/version").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn mount_sysfs_exposes_class_tty_and_devpts_aliases_the_pty_layer() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/sys");
    let _ = umount("/dev/pts");
    let _ = mkdir("/sys", Mode::new(0o555));

    mount("/sys", "sysfs", "sysfs", 0).unwrap();
    let dev = stat_path("/sys/class/tty/ttyS0/dev").unwrap();
    assert_eq!(dev.mode, kernel_fs::vfs::S_IFREG | 0o444);
    assert!(dev.size > 0);
    let fd = open(
        "/sys/class/tty/ttyS0/dev",
        OpenFlags::RDONLY,
        Mode::new(0o444),
    )
    .unwrap();
    let mut buffer = [0u8; 16];
    let read = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"4:64\n");
    close(fd).unwrap();
    assert_eq!(
        VFS.lock()
            .mounts()
            .iter()
            .find(|point| point.target() == "/sys")
            .map(|point| point.flags()),
        Some(MountFlags::empty())
    );
    umount("/sys").unwrap();

    mount("/dev/pts", "devpts", "devpts", 0).unwrap();
    let ptmx = stat_path("/dev/pts/ptmx").unwrap();
    assert_eq!(ptmx.mode, kernel_fs::vfs::S_IFCHR | 0o666);
    let slave = stat_path("/dev/pts/3").unwrap();
    assert_eq!(slave.mode, kernel_fs::vfs::S_IFCHR | 0o620);
    umount("/dev/pts").unwrap();
}

#[test]
fn mount_cgroup2_exposes_controllers_and_creates_slices() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/sys/fs/cgroup");
    let _ = umount("/sys");
    let _ = mkdir("/sys/fs", Mode::new(0o755));
    let _ = mkdir("/sys/fs/cgroup", Mode::new(0o755));
    mount("/sys", "sysfs", "sysfs", 0).unwrap();

    mount(
        "/sys/fs/cgroup",
        "cgroup2",
        "cgroup2",
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
    )
    .unwrap();
    // mkdir on a mount root is EEXIST even when the parent filesystem (sysfs)
    // is read-only; systemd relies on this while creating the root slice.
    assert_eq!(
        mkdir("/sys/fs/cgroup", Mode::new(0o755)).unwrap_err(),
        KernelError::AlreadyExists
    );
    assert_eq!(
        mkdir("/sys", Mode::new(0o755)).unwrap_err(),
        KernelError::AlreadyExists
    );
    let flags = VFS
        .lock()
        .mounts()
        .iter()
        .find(|point| point.target() == "/sys/fs/cgroup")
        .map(|point| point.flags())
        .unwrap();
    assert!(flags.contains(MountFlags::NOSUID));
    assert!(flags.contains(MountFlags::NODEV));
    assert!(flags.contains(MountFlags::NOEXEC));
    assert!(!flags.contains(MountFlags::RDONLY));

    let controllers = stat_path("/sys/fs/cgroup/cgroup.controllers").unwrap();
    assert_eq!(controllers.mode, kernel_fs::vfs::S_IFREG | 0o644);
    let fd = open(
        "/sys/fs/cgroup/cgroup.controllers",
        OpenFlags::RDONLY,
        Mode::new(0o644),
    )
    .unwrap();
    let mut buffer = [0u8; 64];
    let count = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..count], b"cpuset cpu io memory pids\n");
    close(fd).unwrap();

    mkdir("/sys/fs/cgroup/system.slice", Mode::new(0o755)).unwrap();
    let slice = stat_path("/sys/fs/cgroup/system.slice").unwrap();
    assert_eq!(slice.mode, S_IFDIR | 0o755);
    assert_eq!(
        stat_path("/sys/fs/cgroup/system.slice/cgroup.procs")
            .unwrap()
            .mode,
        kernel_fs::vfs::S_IFREG | 0o644
    );

    let fd = open(
        "/sys/fs/cgroup/cgroup.subtree_control",
        OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    let written = b"+cpu +memory +pids";
    assert_eq!(write(fd, written).unwrap(), written.len());
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let count = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..count], b"cpu memory pids\n");
    close(fd).unwrap();
    umount("/sys/fs/cgroup").unwrap();

    mount(
        "/sys/fs/cgroup",
        "cgroup2",
        "cgroup2",
        MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
    )
    .unwrap();
    assert_eq!(
        mkdir("/sys/fs/cgroup/ro.slice", Mode::new(0o755)).unwrap_err(),
        KernelError::Abi(Errno::EROFS)
    );
    umount("/sys/fs/cgroup").unwrap();
    umount("/sys").unwrap();
}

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
    assert_eq!(stat_path("/tmp").unwrap().mode, S_IFDIR | 0o755);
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
