//! Host tests for advisory `flock` over non-regular inodes.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::nr;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFIFO;

use crate::fd::{
    fd_close, fd_close_all, fd_dup, fd_flock_target, fd_flock_unlock, fd_init, fd_open, fd_pipe,
    flock_try_lock,
};

use super::{PARENT, setup};

const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;

struct MockCharDevice;

impl kernel_fs::char::CharDevice for MockCharDevice {}

fn cleanup() {
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn flock_supports_devtmpfs_console_without_cache_id() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let console = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let other = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (key, owner) = fd_flock_target(PARENT, console).unwrap();
    let (second_key, second_owner) = fd_flock_target(PARENT, other).unwrap();
    assert_eq!(key, second_key);
    assert_ne!(owner, second_owner);

    // Two separate opens conflict on the same devtmpfs inode even though the
    // node has no cache_id/filesystem_id.
    assert_eq!(flock_try_lock(key, owner, true), Ok(()));
    assert_eq!(
        flock_try_lock(second_key, second_owner, true),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(
        flock_try_lock(second_key, second_owner, false),
        Err(KernelError::WouldBlock)
    );

    // LOCK_UN releases the owner and lets the peer lock immediately.
    fd_flock_unlock(PARENT, console).unwrap();
    assert_eq!(flock_try_lock(second_key, second_owner, true), Ok(()));

    // Closing the last open description releases its locks without LOCK_UN.
    fd_close(PARENT, other).unwrap();
    let third = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (third_key, third_owner) = fd_flock_target(PARENT, third).unwrap();
    assert_eq!(third_key, key);
    assert_eq!(flock_try_lock(third_key, third_owner, true), Ok(()));
    fd_flock_unlock(PARENT, third).unwrap();

    // A different devtmpfs inode keeps a different key.
    let null = fd_open(PARENT, "/dev/null", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (null_key, null_owner) = fd_flock_target(PARENT, null).unwrap();
    assert_ne!(null_key, key);
    assert_eq!(flock_try_lock(null_key, null_owner, true), Ok(()));
    fd_flock_unlock(PARENT, null).unwrap();

    fd_close(PARENT, console).unwrap();
    fd_close(PARENT, third).unwrap();
    fd_close(PARENT, null).unwrap();
    cleanup();
}

#[test]
fn flock_shares_owner_across_dup_and_supports_unlock() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let duplicate = fd_dup(PARENT, fd, 0).unwrap();
    let (key, owner) = fd_flock_target(PARENT, fd).unwrap();
    let (dup_key, dup_owner) = fd_flock_target(PARENT, duplicate).unwrap();
    assert_eq!((dup_key, dup_owner), (key, owner));
    assert_eq!(flock_try_lock(key, owner, true), Ok(()));
    // Same owner may convert the mode; a new open still conflicts.
    assert_eq!(flock_try_lock(key, owner, false), Ok(()));
    assert_eq!(flock_try_lock(key, owner, true), Ok(()));

    // Closing one duplicate keeps the open description (and its lock) alive.
    fd_close(PARENT, fd).unwrap();
    let peer = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (peer_key, peer_owner) = fd_flock_target(PARENT, peer).unwrap();
    assert_eq!(
        flock_try_lock(peer_key, peer_owner, true),
        Err(KernelError::WouldBlock)
    );
    fd_flock_unlock(PARENT, duplicate).unwrap();
    assert_eq!(flock_try_lock(peer_key, peer_owner, true), Ok(()));
    fd_flock_unlock(PARENT, peer).unwrap();
    fd_close(PARENT, duplicate).unwrap();
    fd_close(PARENT, peer).unwrap();

    // Anonymous pipes are not inode-backed and keep EINVAL.
    let (read_fd, write_fd) = fd_pipe(PARENT, true, false).unwrap();
    assert_eq!(
        fd_flock_target(PARENT, read_fd).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_flock_unlock(PARENT, write_fd).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    cleanup();
}

#[test]
fn flock_supports_char_device_and_fifo_objects() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    // Dynamic devtmpfs character descriptor (FdObject::CharDevice).
    kernel_fs::devfs::register_char_device("test/flockchar", 241, 0, Arc::new(MockCharDevice))
        .unwrap();
    let char_a = fd_open(PARENT, "/dev/test/flockchar", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let char_b = fd_open(PARENT, "/dev/test/flockchar", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (char_key, char_owner) = fd_flock_target(PARENT, char_a).unwrap();
    let (char_key_b, char_owner_b) = fd_flock_target(PARENT, char_b).unwrap();
    assert_eq!(char_key, char_key_b);
    assert_ne!(char_owner, char_owner_b);
    assert_eq!(flock_try_lock(char_key, char_owner, true), Ok(()));
    assert_eq!(
        flock_try_lock(char_key_b, char_owner_b, true),
        Err(KernelError::WouldBlock)
    );
    fd_flock_unlock(PARENT, char_a).unwrap();
    assert_eq!(flock_try_lock(char_key_b, char_owner_b, true), Ok(()));
    fd_flock_unlock(PARENT, char_b).unwrap();
    fd_close(PARENT, char_b).unwrap();
    fd_close(PARENT, char_a).unwrap();
    kernel_fs::devfs::unregister_char_device("test/flockchar").unwrap();

    // Named FIFO descriptors (PipeRead/PipeWrite/PipeDual) use the FIFO inode.
    let path = "/tmp/fifo-flock-test";
    let _ = crate::vfs::unlink(path);
    crate::vfs::mknod(path, Mode::new(S_IFIFO | 0o600), 0).unwrap();
    let fifo_a = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let fifo_b = fd_open(
        PARENT,
        path,
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let (fifo_key, fifo_owner) = fd_flock_target(PARENT, fifo_a).unwrap();
    let (fifo_key_b, fifo_owner_b) = fd_flock_target(PARENT, fifo_b).unwrap();
    assert_eq!(fifo_key, fifo_key_b);
    assert_ne!(fifo_owner, fifo_owner_b);
    assert_eq!(flock_try_lock(fifo_key, fifo_owner, true), Ok(()));
    assert_eq!(
        flock_try_lock(fifo_key_b, fifo_owner_b, true),
        Err(KernelError::WouldBlock)
    );
    fd_flock_unlock(PARENT, fifo_a).unwrap();
    assert_eq!(flock_try_lock(fifo_key_b, fifo_owner_b, true), Ok(()));
    fd_close(PARENT, fifo_a).unwrap();
    // Closing fifo_b releases its lock, then a new open can take it.
    fd_close(PARENT, fifo_b).unwrap();
    let fifo_c = fd_open(
        PARENT,
        path,
        OpenFlags::WRONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let (fifo_key_c, fifo_owner_c) = fd_flock_target(PARENT, fifo_c).unwrap();
    assert_eq!(fifo_key_c, fifo_key);
    assert_eq!(flock_try_lock(fifo_key_c, fifo_owner_c, true), Ok(()));
    fd_flock_unlock(PARENT, fifo_c).unwrap();
    fd_close(PARENT, fifo_c).unwrap();
    crate::vfs::unlink(path).unwrap();

    cleanup();
}

#[test]
fn flock_syscall_reports_eagain_with_lock_nb_and_unlocks() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let first = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let second = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let call = |fd: u64, op: u64| crate::syscall::dispatch(nr::FLOCK, fd, op, 0, 0, 0, 0);

    assert_eq!(call(first, LOCK_EX | LOCK_NB), 0);
    assert_eq!(call(second, LOCK_EX | LOCK_NB), Errno::EAGAIN.as_i64());
    assert_eq!(call(first, LOCK_UN), 0);
    assert_eq!(call(second, LOCK_EX | LOCK_NB), 0);
    assert_eq!(call(second, LOCK_UN), 0);
    assert_eq!(call(first, LOCK_UN), 0);

    fd_close(PARENT, first).unwrap();
    fd_close(PARENT, second).unwrap();
    cleanup();
}

#[test]
fn closing_ofd_owner_releases_record_locks() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    // An open-file-description record lock shares the descriptor owner token;
    // closing the last reference must drop it instead of blocking later opens.
    let first = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (key, owner) = fd_flock_target(PARENT, first).unwrap();
    assert_eq!(
        crate::fd::record_try_lock(key, owner, -1, true, 0, u64::MAX),
        Ok(())
    );
    fd_close(PARENT, first).unwrap();

    let second = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (second_key, second_owner) = fd_flock_target(PARENT, second).unwrap();
    assert_eq!(second_key, key);
    assert_ne!(second_owner, owner);
    assert_eq!(
        crate::fd::record_try_lock(second_key, second_owner, -1, true, 0, u64::MAX),
        Ok(())
    );
    fd_close(PARENT, second).unwrap();
    cleanup();
}
