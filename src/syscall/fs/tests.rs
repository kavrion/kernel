//! Host tests for file-creation masks on `open`/`creat`/`mkdir`/`mknod`.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::task::TaskState;
use kernel_fs::vfs::{S_IFIFO, S_IFMT};

use crate::process::test_support;
use crate::vfs::TEST_LOCK;

use super::{apply_mknod_umask, apply_umask, masked_mknod_mode, masked_mode};

const PATHS: [&str; 11] = [
    "/tmp/umask-file-022",
    "/tmp/umask-file-077",
    "/tmp/umask-file-000",
    "/tmp/umask-dir-022",
    "/tmp/umask-dir-077",
    "/tmp/umask-dir-000",
    "/tmp/umask-fifo-022",
    "/tmp/umask-fifo-077",
    "/tmp/umask-fifo-000",
    "/tmp/umask-chmod",
    "/tmp/umask-setid",
];

fn setup() {
    crate::vfs::init().unwrap();
    crate::vfs::fd_close_all(0);
    test_support::clear();
    test_support::install(0, 700, TaskState::Running);
    test_support::set_current(0);
    crate::vfs::fd_init(0).unwrap();
    clear_paths();
}

fn clear_paths() {
    for path in PATHS {
        let _ = crate::vfs::unlink(path);
        let _ = crate::vfs::rmdir(path);
    }
}

fn cleanup() {
    clear_paths();
    test_support::clear();
    crate::vfs::fd_close_all(0);
    let _ = crate::vfs::fd_init(0);
}

#[test]
fn umask_masks_open_creat_mkdir_and_mknod_modes() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    // The running fake process carries the kernel default umask (022); the
    // explicit masks cover the other Linux cases without mutating the table.
    assert_eq!(crate::process::current_umask(), 0o022);
    let cases = [(0o022u32, "022"), (0o077, "077"), (0, "000")];
    for (umask, suffix) in cases {
        let expected = 0o666 & !umask;
        assert_eq!(apply_umask(0o666, umask), expected);
        assert_eq!(apply_umask(0o777, umask), 0o777 & !umask);
        assert_eq!(
            apply_mknod_umask(S_IFIFO | 0o666, umask),
            S_IFIFO | expected
        );

        let file_mode = if umask == crate::process::current_umask() {
            masked_mode(0o666)
        } else {
            Mode::new(apply_umask(0o666, umask))
        };
        let file = alloc::format!("/tmp/umask-file-{suffix}");
        let fd = crate::vfs::open(
            &file,
            OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
            file_mode,
        )
        .expect("create file");
        crate::vfs::close(fd).unwrap();
        let metadata = crate::vfs::stat_path(&file).unwrap();
        assert_eq!(
            metadata.mode & 0o777,
            expected,
            "file mode with umask {umask:o}"
        );

        let dir = alloc::format!("/tmp/umask-dir-{suffix}");
        let dir_mode = if umask == crate::process::current_umask() {
            masked_mode(0o777)
        } else {
            Mode::new(apply_umask(0o777, umask))
        };
        crate::vfs::mkdir(&dir, dir_mode).unwrap();
        let metadata = crate::vfs::stat_path(&dir).unwrap();
        assert_eq!(
            metadata.mode & 0o777,
            0o777 & !umask,
            "directory mode with umask {umask:o}"
        );

        let fifo = alloc::format!("/tmp/umask-fifo-{suffix}");
        let fifo_mode = if umask == crate::process::current_umask() {
            masked_mknod_mode(S_IFIFO | 0o666)
        } else {
            Mode::new(apply_mknod_umask(S_IFIFO | 0o666, umask))
        };
        crate::vfs::mknod(&fifo, fifo_mode, 0).unwrap();
        let metadata = crate::vfs::stat_path(&fifo).unwrap();
        assert_eq!(metadata.mode & S_IFMT, S_IFIFO);
        assert_eq!(
            metadata.mode & 0o777,
            expected,
            "mknod mode with umask {umask:o}"
        );
    }

    // The umask never clears setuid/setgid/sticky bits, only permission bits.
    assert_eq!(apply_umask(0o4755, 0o077), 0o4700);
    assert_eq!(apply_mknod_umask(S_IFIFO | 0o6755, 0o077), S_IFIFO | 0o6700);
    cleanup();
}

#[test]
fn chmod_is_not_filtered_by_umask() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    assert_eq!(crate::process::current_umask(), 0o022);
    let path = "/tmp/umask-chmod";
    let fd = crate::vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::TRUNC,
        masked_mode(0o666),
    )
    .unwrap();
    crate::vfs::close(fd).unwrap();
    assert_eq!(crate::vfs::stat_path(path).unwrap().mode & 0o777, 0o644);

    crate::vfs::chmod(path, Mode::new(0o666)).unwrap();
    assert_eq!(crate::vfs::stat_path(path).unwrap().mode & 0o777, 0o666);
    // The default mask still applies to the next creation, not to chmod.
    assert_eq!(masked_mode(0o666).get(), 0o644);
    cleanup();
}

#[test]
fn creat_is_wired_and_creation_syscalls_reach_their_validators() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();

    let at_fdcwd = kernel_abi::types::at::FDCWD as i64 as u64;
    assert_eq!(
        crate::syscall::dispatch(nr::CREAT, 0, 0o666, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::syscall::dispatch(nr::MKDIR, 0, 0o777, 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::syscall::dispatch(nr::MKDIRAT, at_fdcwd, 0, 0o777, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::syscall::dispatch(nr::MKNOD, 0, u64::from(S_IFIFO | 0o666), 0, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        crate::syscall::dispatch(
            nr::MKNODAT,
            at_fdcwd,
            0,
            u64::from(S_IFIFO | 0o666),
            0,
            0,
            0
        ),
        Errno::EFAULT.as_i64()
    );
    cleanup();
}

#[test]
fn fsync_fdatasync_syncfs_and_sync_reach_the_flush_path() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let path = "/tmp/umask-sync";
    let fd = crate::vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(crate::syscall::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        crate::syscall::dispatch(nr::FDATASYNC, fd, 0, 0, 0, 0, 0),
        0
    );
    assert_eq!(crate::syscall::dispatch(nr::SYNC_FS, fd, 0, 0, 0, 0, 0), 0);
    assert_eq!(crate::syscall::dispatch(nr::SYNC, 0, 0, 0, 0, 0, 0), 0);
    crate::vfs::close(fd).unwrap();
    assert_eq!(
        crate::syscall::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        crate::syscall::dispatch(nr::SYNC_FS, fd, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    let _ = crate::vfs::unlink(path);
    cleanup();
}

struct MemoryBlockDevice {
    data: std::sync::Mutex<Vec<u8>>,
}

impl kernel_fs::block::BlockDevice for MemoryBlockDevice {
    fn block_size(&self) -> u32 {
        512
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> kernel_core::KernelResult<()> {
        let guard = self.data.lock().map_err(|_| kernel_core::KernelError::Io)?;
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let source = guard.get(start..end).ok_or(kernel_core::KernelError::Io)?;
        buf.copy_from_slice(source);
        Ok(())
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn write_blocks(&self, first: u64, buf: &[u8]) -> kernel_core::KernelResult<()> {
        let mut guard = self.data.lock().map_err(|_| kernel_core::KernelError::Io)?;
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(kernel_core::KernelError::InvalidArgument)?;
        let target = guard
            .get_mut(start..end)
            .ok_or(kernel_core::KernelError::Io)?;
        target.copy_from_slice(buf);
        Ok(())
    }

    fn flush(&self) -> kernel_core::KernelResult<()> {
        Ok(())
    }
}

#[test]
fn mount_syscall_mounts_vfat_and_persists_files() {
    let _vfs = TEST_LOCK.lock();
    let _table = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let Ok(output) = std::process::Command::new("mkfs.vfat")
        .arg("--help")
        .output()
    else {
        cleanup();
        return;
    };
    let _ = output;
    let dir = std::env::temp_dir().join(format!("kfs-kernel-vfat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("esp.img");
    let status = std::process::Command::new("mkfs.vfat")
        .args(["-F", "12", "-C"])
        .arg(&image)
        .arg("1440")
        .output()
        .unwrap();
    assert!(status.status.success());
    let bytes = std::fs::read(&image).unwrap();
    let device = std::sync::Arc::new(MemoryBlockDevice {
        data: std::sync::Mutex::new(bytes.clone()),
    });
    kernel_fs::devfs::reset_block_devices();
    kernel_fs::devfs::register_block_device("vdtest", device.clone(), bytes.len() as u64, false)
        .unwrap();
    let _ = crate::vfs::umount("/tmp/vfat-mount");
    crate::vfs::mkdir("/tmp/vfat-mount", Mode::new(0o755)).unwrap();
    crate::vfs::mount("/tmp/vfat-mount", "/dev/vdtest", "vfat", 0).unwrap();
    let fd = crate::vfs::open(
        "/tmp/vfat-mount/kernel.txt",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(crate::vfs::write(fd, b"vfat from kernel\n").unwrap(), 17);
    assert_eq!(crate::syscall::dispatch(nr::FSYNC, fd, 0, 0, 0, 0, 0), 0);
    crate::vfs::close(fd).unwrap();
    // Fresh lookup sees the persisted directory entry and contents.
    let meta = crate::vfs::stat_path("/tmp/vfat-mount/kernel.txt").unwrap();
    assert_eq!(meta.size, 17);
    let fd = crate::vfs::open(
        "/tmp/vfat-mount/kernel.txt",
        OpenFlags::RDONLY,
        Mode::new(0),
    )
    .unwrap();
    let mut buffer = [0u8; 32];
    let read = crate::vfs::read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], b"vfat from kernel\n");
    crate::vfs::close(fd).unwrap();
    crate::vfs::umount("/tmp/vfat-mount").unwrap();
    let _ = crate::vfs::rmdir("/tmp/vfat-mount");
    kernel_fs::devfs::reset_block_devices();

    let final_bytes = device.data.lock().unwrap().clone();
    std::fs::write(&image, &final_bytes).unwrap();
    if std::process::Command::new("fsck.vfat")
        .arg("--help")
        .output()
        .is_ok()
    {
        let check = std::process::Command::new("fsck.vfat")
            .args(["-n"])
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "fsck.vfat failed: {}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    cleanup();
}
