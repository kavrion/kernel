//! Hidden descriptor duplicates and `SCM_RIGHTS` delivery helpers.
//!
//! An outgoing runtime `SCM_RIGHTS` payload keeps its references alive by
//! duplicating each user descriptor into a hidden high-numbered slot of the
//! sender table. The payload is an opaque `Arc<dyn Any + Send + Sync>` carried
//! by `kernel-net` with the message; its `Drop` closes every hidden duplicate
//! that was not handed to a receiver, so queued, truncated or discarded
//! messages cannot leak references.
//!
//! Receiving installs the hidden descriptor's shared `FdObject` reference into
//! the receiver table with [`fd_dup_from`], including cross-slot delivery. The
//! receiver therefore gets the same open file description as the sender:
//! socket options, `accept`/`listen`, address queries, `SO_PEERCRED`,
//! `shutdown`, pipe ends and regular-file cursor/flags all work without a
//! forwarding wrapper.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;

use crate::fd::{FD_MAX, fd_close, fd_dup, fd_dup_from, fd_is_open};

/// One hidden duplicate kept in the sender's descriptor table.
pub(crate) struct HiddenFd {
    slot: usize,
    fd: u64,
}

impl HiddenFd {
    fn new(slot: usize, fd: u64) -> Self {
        Self { slot, fd }
    }

    pub(crate) fn slot(&self) -> usize {
        self.slot
    }

    pub(crate) fn fd(&self) -> u64 {
        self.fd
    }
}

impl Drop for HiddenFd {
    fn drop(&mut self) {
        let _ = fd_close(self.slot, self.fd);
    }
}

/// Opaque payload attached to one `AF_UNIX` message carrying hidden fds.
pub(crate) struct RightsPayload {
    hidden: SpinLock<Vec<HiddenFd>>,
}

impl RightsPayload {
    fn new(hidden: Vec<HiddenFd>) -> Self {
        Self {
            hidden: SpinLock::new(hidden),
        }
    }

    /// Remove every hidden descriptor, transferring cleanup ownership.
    fn take_hidden(&self) -> Vec<HiddenFd> {
        let mut guard = self.hidden.lock();
        let mut taken = Vec::new();
        core::mem::swap(&mut *guard, &mut taken);
        taken
    }
}

/// Find the highest free descriptor slot and duplicate `fd` there.
///
/// High slots keep the hidden descriptor out of the normal low-numbered
/// allocation path; if the high range is full the whole table is scanned as a
/// fallback.
fn duplicate_hidden(slot: usize, fd: u64) -> Result<u64, Errno> {
    for candidate in (3..FD_MAX).rev() {
        let candidate = candidate as u64;
        if !fd_is_open(slot, candidate) {
            return fd_dup(slot, fd, candidate).map_err(KernelError::as_errno);
        }
    }
    for candidate in 0..3u64 {
        if !fd_is_open(slot, candidate) {
            return fd_dup(slot, fd, candidate).map_err(KernelError::as_errno);
        }
    }
    Err(Errno::EMFILE)
}

/// Validate and duplicate every user descriptor from `SCM_RIGHTS`.
///
/// `fds` are native `int` values parsed from the control buffer. A negative or
/// closed descriptor returns `EBADF` and any hidden duplicates created earlier
/// in the loop are closed by `HiddenFd::drop`.
pub(crate) fn intake_rights(
    slot: usize,
    fds: &[i32],
) -> Result<Vec<Arc<dyn Any + Send + Sync>>, Errno> {
    if fds.is_empty() {
        return Ok(Vec::new());
    }
    let mut hidden = Vec::with_capacity(fds.len());
    for raw in fds {
        if *raw < 0 {
            return Err(Errno::EBADF);
        }
        let dup = duplicate_hidden(slot, *raw as u64)?;
        hidden.push(HiddenFd::new(slot, dup));
    }
    let payload: Arc<dyn Any + Send + Sync> = Arc::new(RightsPayload::new(hidden));
    Ok(alloc::vec![payload])
}

/// Receive up to `max_fds` descriptors into `receiver_slot`.
///
/// Returns the installed descriptor numbers and whether at least one received
/// descriptor could not be delivered (control truncation or table pressure).
/// Every undelivered hidden duplicate is closed before returning, and the
/// payloads are emptied so their later drop is a no-op.
pub(crate) fn deliver_rights(
    receiver_slot: usize,
    handles: &[Arc<dyn Any + Send + Sync>],
    max_fds: usize,
    cloexec: bool,
) -> (Vec<i32>, bool) {
    let mut hidden = Vec::new();
    for handle in handles {
        if let Ok(payload) = Arc::clone(handle).downcast::<RightsPayload>() {
            hidden.extend(payload.take_hidden());
        }
    }
    let total = hidden.len();
    if total == 0 {
        return (Vec::new(), false);
    }
    let mut installed = Vec::new();
    let mut failed = false;
    for (index, hidden_fd) in hidden.into_iter().enumerate() {
        if index >= max_fds || failed {
            drop(hidden_fd);
            continue;
        }
        let source_slot = hidden_fd.slot();
        let source_fd = hidden_fd.fd();
        let cloned = fd_dup_from(source_slot, source_fd, receiver_slot, cloexec);
        // The hidden duplicate is only needed while the message is queued.
        // Once the receiver holds the shared object reference (or delivery
        // failed), close it through `HiddenFd::drop`.
        drop(hidden_fd);
        match cloned {
            Ok(fd) => match i32::try_from(fd) {
                Ok(fd) => installed.push(fd),
                Err(_) => {
                    let _ = fd_close(receiver_slot, fd);
                    failed = true;
                }
            },
            Err(_) => failed = true,
        }
    }
    let truncated = installed.len() < total;
    (installed, truncated)
}
