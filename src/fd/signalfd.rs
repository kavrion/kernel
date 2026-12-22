//! Signalfd objects: pending signals as a readable file descriptor.
//!
//! A signalfd is one open file description shared by every duplicate of its
//! descriptor, so `dup`, `dup2`, `dup3` and `fork` see the same signal mask
//! and `O_NONBLOCK` state. A read returns one 128-byte
//! [`SignalfdSiginfo`](kernel_abi::structs::SignalfdSiginfo) record for the
//! lowest pending signal selected by the mask and dequeues it from the
//! process pending set.
//!
//! The descriptor is readable whenever `pending & mask` is non-empty, which is
//! what `poll`/`epoll` and `systemd`'s `sd-event` watch. Signal delivery still
//! follows the regular action table; therefore userspace must block the
//! signals it manages through the signalfd mask, exactly like Linux.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_abi::signal::{SI_USER, SIGRTMAX};
use kernel_abi::structs::SignalfdSiginfo;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::table::{FD_TABLES, FdObject, fd_insert, fd_object};

/// `struct signalfd_siginfo` size on x86_64.
pub const SIGNALFD_SIGINFO_SIZE: usize = size_of::<SignalfdSiginfo>();

/// Queued `siginfo` payload delivered with `rt_sigqueueinfo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QueuedSiginfo {
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
}

/// Last queued payload per `(process slot, signal)`. The process pending set is
/// a bitmask, so queued sends record the sender and value here until a
/// `signalfd` read consumes that signal.
static QUEUED_SIGINFO: SpinLock<BTreeMap<(usize, u64), QueuedSiginfo>> =
    SpinLock::new(BTreeMap::new());

pub(crate) fn store_queued_siginfo(slot: usize, signal: u64, info: QueuedSiginfo) {
    QUEUED_SIGINFO.lock().insert((slot, signal), info);
}

pub(crate) fn take_queued_siginfo(slot: usize, signal: u64) -> Option<QueuedSiginfo> {
    QUEUED_SIGINFO.lock().remove(&(slot, signal))
}

/// Drop queued payloads for a slot whose descriptor table is being reset.
pub(crate) fn clear_queued_siginfo(slot: usize) {
    QUEUED_SIGINFO
        .lock()
        .retain(|(entry_slot, _), _| *entry_slot != slot);
}

/// Install the descriptor close-on-exec.
pub const SFD_CLOEXEC: u64 = kernel_abi::signal::sfd::CLOEXEC as u64;
/// Return `EAGAIN` instead of blocking on an empty pending set.
pub const SFD_NONBLOCK: u64 = kernel_abi::signal::sfd::NONBLOCK as u64;

/// Shared signalfd state.
pub struct Signalfd {
    mask: SpinLock<u64>,
    nonblock: AtomicBool,
    /// Cached `pending & mask != 0` so readiness can be answered while the
    /// process table lock is already held (epoll completion).
    ready: AtomicBool,
}

impl Signalfd {
    /// Create a signalfd for `mask`.
    pub(crate) fn new(mask: u64, nonblock: bool) -> Self {
        Self {
            mask: SpinLock::new(mask),
            nonblock: AtomicBool::new(nonblock),
            ready: AtomicBool::new(false),
        }
    }

    /// Whether an empty pending set makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Current signal selection mask.
    pub fn mask(&self) -> u64 {
        *self.mask.lock()
    }

    /// Replace the signal selection mask, as `signalfd4` does for an existing
    /// descriptor.
    pub(crate) fn set_mask(&self, mask: u64) {
        *self.mask.lock() = mask;
    }

    /// Store the cached readiness observed by a signal queue or a read.
    pub(crate) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Recompute the cached readiness from the process pending set.
    pub(crate) fn refresh(&self, slot: usize) {
        self.set_ready(crate::process::pending_signal_for_slot(slot, self.mask()).is_some());
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    ///
    /// A normal readiness check refreshes the cache. When `PROCESSES` is
    /// already held (pending completion), the non-blocking attempt fails and
    /// the last known value is reported instead of deadlocking.
    pub(crate) fn poll(&self, slot: usize) -> (bool, bool) {
        let mask = self.mask();
        if let Some(pending) = crate::process::try_pending_signal_for_slot(slot, mask) {
            let ready = pending.is_some();
            self.ready.store(ready, Ordering::Relaxed);
        }
        (self.ready.load(Ordering::Relaxed), false)
    }

    /// Try to dequeue one signal record without sleeping.
    ///
    /// Returns [`KernelError::WouldBlock`] when no masked signal is pending and
    /// `EINVAL` when the buffer cannot hold a full `signalfd_siginfo`.
    pub(crate) fn read_without_wake(&self, slot: usize, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let mask = self.mask();
        let Some(signal) = crate::process::take_pending_signal_for_slot(slot, mask) else {
            self.set_ready(false);
            return Err(KernelError::WouldBlock);
        };
        let queued = take_queued_siginfo(slot, signal);
        store_siginfo_with(&mut buffer[..SIGNALFD_SIGINFO_SIZE], signal, queued);
        self.set_ready(crate::process::pending_signal_for_slot(slot, mask).is_some());
        Ok(SIGNALFD_SIGINFO_SIZE)
    }

    /// Read and record the wake-up for any readiness waiter.
    pub(crate) fn read(self: &Arc<Self>, slot: usize, buffer: &mut [u8]) -> KernelResult<usize> {
        self.read_without_wake(slot, buffer)
    }
}

impl core::fmt::Debug for Signalfd {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Signalfd")
            .field("mask", &self.mask())
            .field("nonblock", &self.nonblock())
            .finish()
    }
}

/// Serialize one queued signal as a `struct signalfd_siginfo`.
pub(crate) fn store_siginfo(buffer: &mut [u8], signal: u64) {
    store_siginfo_with(buffer, signal, None);
}

fn store_siginfo_with(buffer: &mut [u8], signal: u64, queued: Option<QueuedSiginfo>) {
    buffer.fill(0);
    put_u32(buffer, 0, signal.min(SIGRTMAX as u64) as u32);
    put_i32(buffer, 4, 0);
    match queued {
        Some(info) => {
            put_i32(buffer, 8, info.code);
            put_u32(buffer, 12, info.pid);
            put_u32(buffer, 16, info.uid);
            put_i32(buffer, 20, -1);
            put_i32(buffer, 44, info.value as i32);
            put_u64(buffer, 48, info.value);
        }
        None => {
            put_i32(buffer, 8, SI_USER);
            put_i32(buffer, 20, -1);
        }
    }
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_i32(buffer: &mut [u8], offset: usize, value: i32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Install a new signalfd descriptor in `slot`.
///
/// `flags` may contain [`SFD_CLOEXEC`] and [`SFD_NONBLOCK`]; the syscall layer
/// rejects unknown bits before this point.
pub fn fd_signalfd(slot: usize, mask: u64, flags: u64) -> KernelResult<u64> {
    let object = Signalfd::new(mask, flags & SFD_NONBLOCK != 0);
    object.refresh(slot);
    fd_insert(
        slot,
        FdObject::Signalfd(Arc::new(object)),
        flags & SFD_CLOEXEC != 0,
    )
}

/// Mark every signalfd in `slot` whose mask selects `pending` as readable.
///
/// `PROCESSES` must not be held here; pending completion polls signalfds with
/// `PROCESSES` already locked and therefore relies on this cached readiness.
/// Only a matching bit sets the cache: another signalfd may still have its own
/// pending signal, and `read_without_wake` recomputes the cache after a read.
pub(crate) fn signalfd_notify_slot(slot: usize, pending: u64) {
    let tables = FD_TABLES.lock();
    let Some(table) = tables.get(slot).and_then(Option::as_deref) else {
        return;
    };
    for entry in table.slots.iter().flatten() {
        let object = entry.object.lock();
        if let FdObject::Signalfd(signalfd) = &*object
            && pending & signalfd.mask() != 0
        {
            signalfd.set_ready(true);
        }
    }
}

/// Update signalfd readiness after `signal` is queued for process `slot`.
pub(crate) fn notify_signalfd_signal(slot: usize, signal: u64) {
    if crate::signals::valid_signal(signal) {
        signalfd_notify_slot(slot, crate::signals::signal_bit(signal));
    }
}

/// Clone the signalfd behind `fd`, if it is a signalfd descriptor.
pub fn fd_signalfd_object(slot: usize, fd: u64) -> Option<Arc<Signalfd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Signalfd(signalfd) => Some(Arc::clone(signalfd)),
        _ => None,
    }
}

/// Replace the mask of an existing signalfd descriptor.
///
/// A closed descriptor is `EBADF` from [`fd_object`]; an open descriptor of a
/// different type is `EINVAL`, matching `signalfd4` for an update.
pub fn fd_signalfd_update(slot: usize, fd: u64, mask: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let signalfd = {
        let entry = object.lock();
        match &*entry {
            FdObject::Signalfd(signalfd) => Arc::clone(signalfd),
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    signalfd.set_mask(mask);
    signalfd.refresh(slot);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        EPOLL_CTL_ADD, POLLIN, POLLOUT, epoll_collect, fd_close, fd_close_all, fd_epoll_create,
        fd_epoll_ctl, fd_epoll_state, fd_init, fd_poll, fd_read, fd_status_flags,
    };
    use crate::signals::{SIGTERM, SIGUSR1, signal_bit};
    use kernel_core::task::TaskState;

    const SLOT: usize = 1;
    const PID: u64 = 80;

    fn install() {
        crate::process::test_support::clear();
        crate::process::test_support::install(SLOT, PID, TaskState::Blocked);
        crate::process::test_support::set_current(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        crate::process::test_support::clear();
    }

    #[test]
    fn synthetic_pending_signals_are_read_one_at_a_time() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let mask = signal_bit(SIGUSR1) | signal_bit(SIGTERM);
        let fd = fd_signalfd(SLOT, mask, SFD_NONBLOCK | SFD_CLOEXEC).unwrap();
        assert!(fd_signalfd_object(SLOT, fd).unwrap().nonblock());
        assert_eq!(
            fd_status_flags(SLOT, fd).unwrap(),
            kernel_abi::flags::OpenFlags::NONBLOCK.bits()
        );
        assert!(crate::fd::fd_get_cloexec(SLOT, fd).unwrap());

        assert_eq!(fd_poll(SLOT, fd, POLLIN | POLLOUT), 0);
        crate::process::test_support::set_sig_pending(SLOT, mask);
        assert_eq!(fd_poll(SLOT, fd, POLLIN | POLLOUT), POLLIN);

        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, fd, POLLIN as u32, 0x51).unwrap();
        let ready = epoll_collect(SLOT, &state, 4);
        assert_eq!(ready, [(POLLIN as u32, 0x51)]);

        let mut record = [0u8; SIGNALFD_SIGINFO_SIZE];
        assert_eq!(
            fd_read(SLOT, fd, &mut record).unwrap(),
            SIGNALFD_SIGINFO_SIZE
        );
        assert_eq!(u32::from_le_bytes(record[0..4].try_into().unwrap()), 10);
        assert_eq!(i32::from_le_bytes(record[8..12].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(record[20..24].try_into().unwrap()), -1);

        let mut second = [0u8; SIGNALFD_SIGINFO_SIZE];
        assert_eq!(
            fd_read(SLOT, fd, &mut second).unwrap(),
            SIGNALFD_SIGINFO_SIZE
        );
        assert_eq!(
            u32::from_le_bytes(second[0..4].try_into().unwrap()),
            SIGTERM as u32
        );
        assert_eq!(
            fd_read(SLOT, fd, &mut second).unwrap_err(),
            KernelError::WouldBlock
        );
        assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn mask_update_filters_and_duplicates_share_state() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let fd = fd_signalfd(SLOT, signal_bit(SIGUSR1), 0).unwrap();
        let duplicate = crate::fd::fd_dup(SLOT, fd, 0).unwrap();
        fd_signalfd_update(SLOT, fd, signal_bit(SIGTERM)).unwrap();

        crate::process::test_support::set_sig_pending(
            SLOT,
            signal_bit(SIGUSR1) | signal_bit(SIGTERM),
        );
        let mut record = [0u8; SIGNALFD_SIGINFO_SIZE];
        assert_eq!(
            fd_read(SLOT, duplicate, &mut record).unwrap(),
            SIGNALFD_SIGINFO_SIZE
        );
        assert_eq!(
            u32::from_le_bytes(record[0..4].try_into().unwrap()),
            SIGTERM as u32
        );
        assert!(fd_signalfd_object(SLOT, duplicate).unwrap().mask() != 0);

        assert_eq!(
            fd_signalfd_update(SLOT, 63, 0).unwrap_err(),
            KernelError::Abi(Errno::EBADF)
        );
        assert_eq!(
            fd_signalfd_update(SLOT, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn short_buffers_and_nonblocking_reads() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let fd = fd_signalfd(SLOT, signal_bit(SIGUSR1), SFD_NONBLOCK).unwrap();
        let mut short = [0u8; SIGNALFD_SIGINFO_SIZE - 1];
        assert_eq!(
            fd_read(SLOT, fd, &mut short).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        crate::process::test_support::set_sig_pending(SLOT, signal_bit(SIGUSR1));
        let mut record = [0u8; SIGNALFD_SIGINFO_SIZE + 4];
        assert_eq!(
            fd_read(SLOT, fd, &mut record).unwrap(),
            SIGNALFD_SIGINFO_SIZE
        );

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }
}
