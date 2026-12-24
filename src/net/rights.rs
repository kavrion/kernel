//! `SCM_RIGHTS` descriptor-passing helpers.
//!
//! An outgoing runtime `SCM_RIGHTS` payload keeps its references alive by
//! cloning the shared `FdObject` handles from the sender table into an opaque
//! payload carried by `kernel-net` with the message. No hidden sender
//! descriptors are allocated, so passing fds does not consume sender table
//! slots or depend on the sender's `RLIMIT_NOFILE` (matching Linux, which
//! attaches `struct file` references).
//!
//! Receiving installs the shared object references directly into the receiver
//! table with [`fd_install_shared`], respecting the receiver's soft
//! `RLIMIT_NOFILE`. The receiver gets the same open file description as the
//! sender: socket options, `accept`/`listen`, address queries, `SO_PEERCRED`,
//! `shutdown`, pipe ends and regular-file cursor/flags all work without a
//! forwarding wrapper. Dropping a queued or truncated payload releases the
//! references automatically.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;

use crate::fd::{FdObject, fd_install_shared, fd_object};

/// Opaque payload attached to one `AF_UNIX` message carrying shared fds.
pub(crate) struct RightsPayload {
    objects: SpinLock<Vec<Arc<SpinLock<FdObject>>>>,
}

impl RightsPayload {
    fn new(objects: Vec<Arc<SpinLock<FdObject>>>) -> Self {
        Self {
            objects: SpinLock::new(objects),
        }
    }

    /// Remove every shared object reference, transferring ownership.
    fn take_objects(&self) -> Vec<Arc<SpinLock<FdObject>>> {
        let mut guard = self.objects.lock();
        let mut taken = Vec::new();
        core::mem::swap(&mut *guard, &mut taken);
        taken
    }
}

/// Validate and clone every user descriptor from `SCM_RIGHTS`.
///
/// `fds` are native `int` values parsed from the control buffer. A negative or
/// closed descriptor returns `EBADF`; previously cloned references are dropped
/// automatically.
pub(crate) fn intake_rights(
    slot: usize,
    fds: &[i32],
) -> Result<Vec<Arc<dyn Any + Send + Sync>>, Errno> {
    if fds.is_empty() {
        return Ok(Vec::new());
    }
    let mut objects = Vec::with_capacity(fds.len());
    for raw in fds {
        if *raw < 0 {
            return Err(Errno::EBADF);
        }
        let object = fd_object(slot, *raw as u64).map_err(|error| error.as_errno())?;
        objects.push(object);
    }
    let payload: Arc<dyn Any + Send + Sync> = Arc::new(RightsPayload::new(objects));
    Ok(alloc::vec![payload])
}

/// Receive up to `max_fds` descriptors into `receiver_slot`.
///
/// Returns the installed descriptor numbers and whether at least one received
/// descriptor could not be delivered (control truncation, receiver fd-table
/// pressure or the receiver's soft `RLIMIT_NOFILE`). Undelivered references
/// are dropped before returning, and the payloads are emptied so their later
/// drop is a no-op.
pub(crate) fn deliver_rights(
    receiver_slot: usize,
    handles: &[Arc<dyn Any + Send + Sync>],
    max_fds: usize,
    cloexec: bool,
) -> (Vec<i32>, bool) {
    let mut objects = Vec::new();
    for handle in handles {
        if let Ok(payload) = Arc::clone(handle).downcast::<RightsPayload>() {
            objects.extend(payload.take_objects());
        }
    }
    let total = objects.len();
    if total == 0 {
        return (Vec::new(), false);
    }
    let mut installed = Vec::new();
    let mut failed = false;
    for (index, object) in objects.into_iter().enumerate() {
        if index >= max_fds || failed {
            drop(object);
            continue;
        }
        match fd_install_shared(receiver_slot, object, cloexec) {
            Ok(fd) => match i32::try_from(fd) {
                Ok(fd) => installed.push(fd),
                Err(_) => failed = true,
            },
            Err(_) => failed = true,
        }
    }
    let truncated = installed.len() < total;
    (installed, truncated)
}
