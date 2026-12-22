//! Host tests for `security.capability` through the xattr syscalls.

use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_CHOWN, CAP_SETFCAP, CAP_SYS_ADMIN};
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::task::TaskState;

use crate::process::test_support;
use crate::process::{CapabilitySets, Credentials};
use crate::syscall::dispatch;
use crate::vfs::{self, TEST_LOCK};

const PAGE_BASE: usize = 0x005C_0000;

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

fn v2_value(permitted: u64, inheritable: u64, effective: bool) -> [u8; 20] {
    let mut out = [0u8; 20];
    let magic = 0x0200_0000u32 | u32::from(effective);
    out[..4].copy_from_slice(&magic.to_le_bytes());
    out[4..8].copy_from_slice(&(permitted as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(inheritable as u32).to_le_bytes());
    out[12..16].copy_from_slice(&((permitted >> 32) as u32).to_le_bytes());
    out[16..20].copy_from_slice(&((inheritable >> 32) as u32).to_le_bytes());
    out
}

fn nonroot_with(caps: &[u32]) -> Credentials {
    let mut mask = 0u64;
    for cap in caps {
        mask |= 1u64 << cap;
    }
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.suid = 1000;
    creds.gid = 1000;
    creds.egid = 1000;
    creds.sgid = 1000;
    creds.fsuid = 1000;
    creds.fsgid = 1000;
    creds.caps = CapabilitySets::empty();
    creds.caps.effective = mask;
    creds.caps.permitted = mask;
    creds.caps.bounding = CapabilitySets::ALL_KNOWN;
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
    test_support::set_credentials(0, Credentials::root());
    vfs::fd_init(0).unwrap();
    let _ = vfs::unlink("/caps-file");
    let fd = vfs::open(
        "/caps-file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o755),
    )
    .unwrap();
    vfs::close(fd).unwrap();
}

fn cleanup() {
    test_support::set_credentials(0, Credentials::root());
    let _ = vfs::unlink("/caps-file");
    vfs::reset_namespaces();
    test_support::clear();
    crate::process::seccomp_reset_all();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
}

#[test]
fn set_get_list_remove_security_capability_and_cap_setfcap_check() {
    let _vfs_lock = TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();
    let page = scratch_page();
    write_bytes(page, 0x000, b"/caps-file\0");
    write_bytes(page, 0x040, b"security.capability\0");
    let value = v2_value(1 << CAP_SYS_ADMIN, 1 << CAP_CHOWN, true);
    write_bytes(page, 0x080, &value);
    let path = page;
    let name = page + 0x040;
    let val = page + 0x080;

    assert_eq!(
        dispatch(nr::SETXATTR, path, name, val, value.len() as u64, 0, 0),
        0
    );
    assert_eq!(
        dispatch(nr::GETXATTR, path, name, 0, 0, 0, 0),
        value.len() as i64
    );
    assert_eq!(
        dispatch(
            nr::GETXATTR,
            path,
            name,
            page + 0x100,
            value.len() as u64,
            0,
            0
        ),
        value.len() as i64
    );
    assert_eq!(read_bytes(page, 0x100, value.len()), value);

    assert_eq!(dispatch(nr::LISTXATTR, path, 0, 0, 0, 0, 0), 20);
    assert_eq!(dispatch(nr::LISTXATTR, path, page + 0x200, 64, 0, 0, 0), 20);
    assert_eq!(read_bytes(page, 0x200, 20), b"security.capability\0");

    // Exec metadata reads the same attribute and mode bits.
    let image = crate::exec::load_exec_image("/caps-file").unwrap();
    let caps = image.file_caps.expect("file capabilities");
    assert_eq!(caps.permitted, 1 << CAP_SYS_ADMIN);
    assert_eq!(caps.inheritable, 1 << CAP_CHOWN);
    assert!(caps.effective);
    assert!(!image.setuid);
    vfs::chmod("/caps-file", Mode::new(0o4755)).unwrap();
    assert!(crate::exec::load_exec_image("/caps-file").unwrap().setuid);

    // Flags: CREATE conflicts with an existing value; REPLACE requires one.
    assert_eq!(
        dispatch(nr::SETXATTR, path, name, val, value.len() as u64, 1, 0),
        Errno::EEXIST.as_i64()
    );
    // Malformed values are rejected before touching the stored capability.
    write_bytes(page, 0x280, &[0u8; 4]);
    assert_eq!(
        dispatch(nr::SETXATTR, path, name, page + 0x280, 4, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // Non-root callers need CAP_SETFCAP to set or remove the attribute.
    test_support::set_credentials(0, nonroot_with(&[]));
    assert_eq!(
        dispatch(nr::SETXATTR, path, name, val, value.len() as u64, 0, 0),
        Errno::EPERM.as_i64()
    );
    assert_eq!(
        dispatch(nr::REMOVEXATTR, path, name, 0, 0, 0, 0),
        Errno::EPERM.as_i64()
    );
    test_support::set_credentials(0, nonroot_with(&[CAP_SETFCAP]));
    assert_eq!(
        dispatch(nr::SETXATTR, path, name, val, value.len() as u64, 0, 0),
        0
    );

    // The fd variants share the inode identity.
    test_support::set_credentials(0, Credentials::root());
    let fd = vfs::open("/caps-file", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        dispatch(
            nr::FGETXATTR,
            fd,
            name,
            page + 0x100,
            value.len() as u64,
            0,
            0
        ),
        value.len() as i64
    );
    assert_eq!(dispatch(nr::FLISTXATTR, fd, 0, 0, 0, 0, 0), 20);
    assert_eq!(dispatch(nr::FREMOVEXATTR, fd, name, 0, 0, 0, 0), 0);
    vfs::close(fd).unwrap();
    assert_eq!(
        dispatch(nr::GETXATTR, path, name, 0, 0, 0, 0),
        Errno::ENODATA.as_i64()
    );
    // REPLACE without an existing attribute is ENODATA.
    assert_eq!(
        dispatch(nr::SETXATTR, path, name, val, value.len() as u64, 2, 0),
        Errno::ENODATA.as_i64()
    );
    cleanup();
}

struct Ext4TestDevice {
    data: std::sync::Mutex<alloc::vec::Vec<u8>>,
}

impl kernel_fs::block::BlockDevice for Ext4TestDevice {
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
fn security_capability_persists_on_ext4_across_remount() {
    let _vfs_lock = TEST_LOCK.lock();
    let _table_lock = test_support::TABLE_TEST_LOCK.lock();
    setup();
    if std::process::Command::new("mkfs.ext4")
        .arg("-V")
        .output()
        .is_err()
    {
        cleanup();
        return;
    }
    let dir = std::env::temp_dir().join(format!("kfs-kernel-xattr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("fs.ext4");
    let status = std::process::Command::new("mkfs.ext4")
        .args(["-q", "-F", "-b", "4096", "-I", "256"])
        .arg(&image)
        .arg("8M")
        .output()
        .unwrap();
    assert!(status.status.success());
    let bytes = std::fs::read(&image).unwrap();
    let device = std::sync::Arc::new(Ext4TestDevice {
        data: std::sync::Mutex::new(bytes.clone()),
    });
    kernel_fs::devfs::reset_block_devices();
    kernel_fs::devfs::register_block_device("vdxattr", device.clone(), bytes.len() as u64, false)
        .unwrap();
    let _ = vfs::umount("/tmp/xattr-mount");
    vfs::mkdir("/tmp/xattr-mount", Mode::new(0o755)).unwrap();
    vfs::mount("/tmp/xattr-mount", "/dev/vdxattr", "ext4", 0).unwrap();
    let fd = vfs::open(
        "/tmp/xattr-mount/capfile",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o755),
    )
    .unwrap();
    vfs::close(fd).unwrap();
    // chmod/chown/utimens persist as ordinary inode metadata.
    vfs::chmod("/tmp/xattr-mount/capfile", Mode::new(0o600)).unwrap();
    vfs::chown("/tmp/xattr-mount/capfile", 1000, 1000).unwrap();
    let stamp = kernel_abi::structs::Timespec::new(1_700_000_000, 0);
    vfs::set_times("/tmp/xattr-mount/capfile", Some(stamp), Some(stamp)).unwrap();

    let page = scratch_page();
    write_bytes(page, 0x000, b"/tmp/xattr-mount/capfile\0");
    write_bytes(page, 0x040, b"security.capability\0");
    let value = v2_value(1 << CAP_SYS_ADMIN, 0, true);
    write_bytes(page, 0x080, &value);
    assert_eq!(
        dispatch(
            nr::SETXATTR,
            page,
            page + 0x040,
            page + 0x080,
            value.len() as u64,
            0,
            0
        ),
        0
    );
    vfs::umount("/tmp/xattr-mount").unwrap();
    kernel_fs::devfs::reset_block_devices();
    let _ = vfs::rmdir("/tmp/xattr-mount");

    // Remount a fresh device over the written image bytes.
    let written = device.data.lock().unwrap().clone();
    let device2 = std::sync::Arc::new(Ext4TestDevice {
        data: std::sync::Mutex::new(written.clone()),
    });
    kernel_fs::devfs::register_block_device("vdxattr2", device2, written.len() as u64, false)
        .unwrap();
    vfs::mkdir("/tmp/xattr-mount", Mode::new(0o755)).unwrap();
    vfs::mount("/tmp/xattr-mount", "/dev/vdxattr2", "ext4", 0).unwrap();
    let metadata = vfs::stat_path("/tmp/xattr-mount/capfile").unwrap();
    assert_eq!(metadata.mode & 0o777, 0o600);
    assert_eq!(metadata.uid, 1000);
    assert_eq!(metadata.gid, 1000);
    assert_eq!(metadata.mtime, stamp);
    assert_eq!(metadata.atime, stamp);
    assert_eq!(
        dispatch(
            nr::GETXATTR,
            page,
            page + 0x040,
            page + 0x100,
            value.len() as u64,
            0,
            0
        ),
        value.len() as i64
    );
    assert_eq!(read_bytes(page, 0x100, value.len()), value);
    vfs::umount("/tmp/xattr-mount").unwrap();
    kernel_fs::devfs::reset_block_devices();
    let _ = vfs::rmdir("/tmp/xattr-mount");
    let _ = std::fs::remove_dir_all(&dir);
    cleanup();
}
