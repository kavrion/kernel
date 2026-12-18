//! pidfd descriptors: process handles used by `pidfd_open`,
//! `pidfd_send_signal` and `waitid(P_PIDFD)`.
//!
//! A pidfd has no read or write side and no offset. It is represented by a
//! [`CharDevice`] object carrying the target PID, installed as
//! [`FdObject::CharDevice`] with [`PIDFD_INO_BASE`] marking the inode. This
//! keeps the fixed descriptor table unchanged while reusing the generic
//! `dup`, `close`, close-on-exec and `poll` paths. The marker is private to
//! this module; [`fd_pidfd_pid`] is the only way to turn a descriptor back into
//! its PID and rejects every other descriptor with `EBADF`.
//!
//! Semantics:
//!
//! - `pidfd_open` accepts zero or `O_CLOEXEC`; any other flag is `EINVAL`.
//!   A non-positive PID is `EINVAL` and an unknown PID is `ESRCH`.
//! - `poll` reports `POLLIN` once the target is a zombie or no longer exists
//!   and zero while it is alive. The probe never blocks: pending completion
//!   may call it with the process table already held.
//! - `pidfd_send_signal` only accepts `flags == 0` and a null `siginfo`
//!   pointer; the signal is queued through the regular `kill` path, so the
//!   usual signal validation and `ESRCH` semantics apply.
//! - Reading or writing the descriptor is `EBADF`. `dup` and `fork` share the
//!   same pidfd object, like any other open file.
//!
//! [`FdObject::CharDevice`]: super::table::FdObject::CharDevice

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::{CHAR_POLLIN, CharDevice};
use kernel_fs::vfs::S_IFREG;

use super::table::{CharObject, FdObject, active_slot, fd_insert, fd_object};

/// Inode range reserved for pidfd objects.
///
/// `ino = PIDFD_INO_BASE | pid` keeps the PID out of the normal devtmpfs inode
/// range and gives [`fd_pidfd_pid`] an unambiguous marker.
const PIDFD_INO_BASE: u64 = 1 << 63;
/// Synthetic mode reported by `fstat`, matching the anonymous-inode style.
const PIDFD_MODE: u32 = S_IFREG | 0o600;

/// Accepted `pidfd_open` flags.
const PIDFD_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Per-open pidfd state.
struct PidfdDevice {
    pid: u64,
}

impl CharDevice for PidfdDevice {
    /// `POLLIN` only after the target exited; a live process reports nothing.
    fn poll(&self, events: i16) -> i16 {
        if crate::process::pidfd_exited(self.pid) == Some(true) {
            events & CHAR_POLLIN
        } else {
            0
        }
    }
}

/// `pidfd_open(pid, flags)`: install a handle for `pid`.
///
/// The PID must name a live or zombie process. The descriptor is close-on-exec
/// only when `O_CLOEXEC` is present; a full table reports `EMFILE`.
pub fn fd_pidfd_open(pid: i64, flags: u64) -> KernelResult<u64> {
    if flags & !PIDFD_CLOEXEC != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if pid <= 0 {
        return Err(KernelError::InvalidArgument);
    }
    let pid = u64::try_from(pid).map_err(|_| KernelError::InvalidArgument)?;
    if crate::process::process_info(pid).is_none() {
        return Err(KernelError::Abi(Errno::ESRCH));
    }
    let device: Arc<dyn CharDevice> = Arc::new(PidfdDevice { pid });
    let object = FdObject::CharDevice(CharObject {
        device,
        rdev: 0,
        ino: PIDFD_INO_BASE | pid,
        mode: PIDFD_MODE,
        read: false,
        write: false,
        nonblock: false,
        flock_key: None,
        flock_owner: None,
    });
    fd_insert(active_slot(), object, flags & PIDFD_CLOEXEC != 0)
}

/// Resolve the PID behind a pidfd descriptor.
///
/// Returns `EBADF` for a closed descriptor and for any open descriptor that is
/// not a pidfd.
pub fn fd_pidfd_pid(fd: u64) -> KernelResult<u64> {
    fd_pidfd_pid_at(active_slot(), fd)
}

/// Slot-explicit variant used by tests and by `waitid`.
pub(crate) fn fd_pidfd_pid_at(slot: usize, fd: u64) -> KernelResult<u64> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::CharDevice(object) if object.ino & PIDFD_INO_BASE != 0 => {
            Ok(object.ino & !PIDFD_INO_BASE)
        }
        _ => Err(KernelError::Abi(Errno::EBADF)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{POLLIN, fd_close, fd_close_all, fd_dup, fd_get_cloexec, fd_init, fd_poll};
    use crate::process::test_support::{TABLE_TEST_LOCK, clear, install, set_current};
    use kernel_core::task::TaskState;

    const SLOT: usize = 0;
    const PID: u64 = 41;

    fn setup() {
        clear();
        install(SLOT, PID, TaskState::Running);
        set_current(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
        clear();
    }

    #[test]
    fn open_validates_flags_and_pid() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        assert_eq!(
            fd_pidfd_open(0, 0).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            fd_pidfd_open(-7, 0).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            fd_pidfd_open(PID as i64 + 1, 0).unwrap_err(),
            KernelError::Abi(Errno::ESRCH)
        );
        for flags in [1u64, OpenFlags::NONBLOCK.bits() as u64] {
            assert_eq!(
                fd_pidfd_open(PID as i64, flags).unwrap_err(),
                KernelError::InvalidArgument
            );
        }

        cleanup();
    }

    #[test]
    fn dup_shares_the_handle_and_close_removes_it() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        let fd = fd_pidfd_open(PID as i64, 0).unwrap();
        assert_eq!(fd_pidfd_pid(fd).unwrap(), PID);
        assert!(!fd_get_cloexec(SLOT, fd).unwrap());
        assert_eq!(fd_pidfd_pid(0).unwrap_err(), KernelError::Abi(Errno::EBADF));

        let duplicate = fd_dup(SLOT, fd, 0).unwrap();
        assert_eq!(fd_pidfd_pid(duplicate).unwrap(), PID);
        fd_close(SLOT, fd).unwrap();
        assert_eq!(fd_pidfd_pid(duplicate).unwrap(), PID);
        fd_close(SLOT, duplicate).unwrap();
        assert_eq!(
            fd_pidfd_pid(duplicate).unwrap_err(),
            KernelError::Abi(Errno::EBADF)
        );

        let cloexec = fd_pidfd_open(PID as i64, PIDFD_CLOEXEC).unwrap();
        assert!(fd_get_cloexec(SLOT, cloexec).unwrap());

        cleanup();
    }

    #[test]
    fn poll_reports_zombie_and_missing_targets() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = TABLE_TEST_LOCK.lock();
        setup();

        let fd = fd_pidfd_open(PID as i64, 0).unwrap();
        assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);

        install(SLOT, PID, TaskState::Zombie);
        assert_eq!(fd_poll(SLOT, fd, POLLIN), POLLIN);

        clear();
        assert_eq!(fd_poll(SLOT, fd, POLLIN), POLLIN);

        cleanup();
    }
}
