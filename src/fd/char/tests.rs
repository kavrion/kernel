//! Descriptor-routing tests for dynamic character devices.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Mode, seek};
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFCHR;

use crate::fd::{
    POLLIN, fd_access, fd_close, fd_close_all, fd_getdents, fd_init, fd_is_tty, fd_lseek, fd_open,
    fd_poll, fd_read, fd_stat, fd_write,
};

use super::{fd_char_ioctl, fd_char_mmap};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
    kernel_fs::devfs::reset_char_devices();
}

/// Host-only dynamic character node used by the descriptor routing tests.
struct MockCharDevice;

impl kernel_fs::char::CharDevice for MockCharDevice {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> kernel_core::KernelResult<usize> {
        buffer.fill(b'z');
        Ok(buffer.len())
    }

    fn write(&self, _offset: u64, data: &[u8]) -> kernel_core::KernelResult<usize> {
        Ok(data.len())
    }

    fn ioctl(&self, request: u32, _arg: u64) -> kernel_core::KernelResult<i64> {
        Ok(i64::from(request) + 1)
    }

    fn poll(&self, events: i16) -> i16 {
        events & POLLIN
    }
}

#[test]
fn dynamic_character_descriptors_route_read_write_ioctl_and_poll() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    kernel_fs::devfs::register_char_device("test/char0", 240, 0, Arc::new(MockCharDevice)).unwrap();

    let fd = fd_open(SLOT, "/dev/test/char0", OpenFlags::RDWR, Mode::new(0o600)).unwrap();
    let metadata = fd_stat(SLOT, fd).unwrap();
    assert_eq!(metadata.mode, S_IFCHR | 0o600);
    assert_eq!(fd_is_tty(SLOT, fd), Some(false));
    assert_eq!(fd_access(SLOT, fd), Some((true, true)));
    assert_eq!(fd_poll(SLOT, fd, POLLIN | crate::fd::POLLOUT), POLLIN);

    let mut buffer = [0u8; 4];
    assert_eq!(fd_read(SLOT, fd, &mut buffer).unwrap(), 4);
    assert_eq!(buffer, *b"zzzz");
    assert_eq!(fd_write(SLOT, fd, b"abc").unwrap(), 3);
    assert_eq!(fd_char_ioctl(SLOT, fd, 0x1234, 0), Ok(Some(0x1235)));
    assert_eq!(fd_char_ioctl(SLOT, fd, 1, 0), Ok(Some(2)));
    assert_eq!(
        fd_lseek(SLOT, fd, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_getdents(SLOT, fd, &mut [0u8; 64]).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    assert!(matches!(
        fd_char_mmap(SLOT, fd, 0, 4096),
        Err(KernelError::Abi(Errno::ENODEV))
    ));

    fd_close(SLOT, fd).unwrap();
    let readonly = fd_open(SLOT, "/dev/test/char0", OpenFlags::RDONLY, Mode::new(0o600)).unwrap();
    assert_eq!(
        fd_write(SLOT, readonly, b"x").unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_close(SLOT, readonly).unwrap();

    let writeonly = fd_open(SLOT, "/dev/test/char0", OpenFlags::WRONLY, Mode::new(0o600)).unwrap();
    assert_eq!(
        fd_read(SLOT, writeonly, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_close(SLOT, writeonly).unwrap();

    kernel_fs::devfs::unregister_char_device("test/char0").unwrap();
    kernel_fs::devfs::reset_char_devices();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}
