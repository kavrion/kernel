//! Host tests for cross-slot descriptor cloning (`fd_dup_from`).

use kernel_abi::Errno;
use kernel_abi::types::seek;
use kernel_core::KernelError;

use crate::process::MAX_PROCESSES;

use super::{CHILD, HELLO, PARENT, open_hello};
use crate::fd::{
    fd_close, fd_close_all, fd_dup_from, fd_get_cloexec, fd_init, fd_lseek, fd_read, fd_set_cloexec,
};

#[test]
fn dup_from_shares_the_open_file_description_across_slots() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    fd_close_all(PARENT);
    fd_close_all(CHILD);
    fd_init(PARENT).unwrap();
    fd_init(CHILD).unwrap();

    let source = open_hello(PARENT);
    let mut prefix = [0u8; 2];
    assert_eq!(fd_read(PARENT, source, &mut prefix).unwrap(), 2);
    assert_eq!(&prefix, b"he");

    let cloned = fd_dup_from(PARENT, source, CHILD, true).unwrap();
    assert_eq!(cloned, 3);
    assert!(fd_get_cloexec(CHILD, cloned).unwrap());
    assert!(!fd_get_cloexec(PARENT, source).unwrap());
    // CLOEXEC belongs to each slot, not to the shared open description.
    fd_set_cloexec(CHILD, cloned, false).unwrap();
    fd_set_cloexec(PARENT, source, true).unwrap();
    assert!(fd_get_cloexec(PARENT, source).unwrap());
    assert!(!fd_get_cloexec(CHILD, cloned).unwrap());

    // Both descriptors share the cursor stored in the file object.
    let mut rest = [0u8; 32];
    let read = fd_read(CHILD, cloned, &mut rest).unwrap();
    assert_eq!(&rest[..read], &HELLO[2..]);
    assert_eq!(
        fd_lseek(PARENT, source, 0, seek::CUR).unwrap(),
        HELLO.len() as u64
    );
    assert_eq!(
        fd_lseek(CHILD, cloned, 0, seek::CUR).unwrap(),
        HELLO.len() as u64
    );

    // Closing the source keeps the shared object alive in the destination.
    fd_close(PARENT, source).unwrap();
    assert_eq!(fd_lseek(CHILD, cloned, 0, seek::SET).unwrap(), 0);

    // Invalid slots and closed sources report the descriptor errors.
    let closed = fd_dup_from(PARENT, 99, CHILD, false).unwrap_err();
    assert_eq!(closed, KernelError::Abi(Errno::EBADF));
    assert_eq!(
        fd_dup_from(MAX_PROCESSES, 0, CHILD, false).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_dup_from(PARENT, 0, MAX_PROCESSES, false).unwrap_err(),
        KernelError::InvalidArgument
    );

    // A full destination table reports EMFILE without touching the source.
    let source = open_hello(PARENT);
    while fd_dup_from(PARENT, source, CHILD, false).is_ok() {}
    assert_eq!(
        fd_dup_from(PARENT, source, CHILD, false).unwrap_err(),
        KernelError::Abi(Errno::EMFILE)
    );
    assert_eq!(fd_lseek(PARENT, source, 0, seek::SET).unwrap(), 0);

    fd_close_all(PARENT);
    fd_close_all(CHILD);
    fd_init(PARENT).unwrap();
}
