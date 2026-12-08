//! Robust futex list storage.
//!
//! `set_robust_list` only records the user `struct robust_list_head` pointer and
//! its ABI length; `get_robust_list` returns them. The list is not walked when
//! the process exits yet, so robust mutexes are not released on death.

use core::sync::atomic::Ordering;

use kernel_core::{KernelError, KernelResult};

use super::table::{INIT_OK, PROCESSES, current_process, current_process_mut};

/// Size of the user `struct robust_list_head` on x86_64 (three `u64` fields).
pub const ROBUST_LIST_HEAD_SIZE: usize = 24;

/// User robust-futex list head stored by `set_robust_list`.
///
/// The kernel only remembers the pointer and length; it does not walk the list
/// when the process exits yet, so robust mutexes are not released on death.
/// `len` is always [`ROBUST_LIST_HEAD_SIZE`] once accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RobustList {
    head: u64,
    len: u64,
}

impl RobustList {
    /// Empty list: null head and zero length, the value of a fresh process.
    pub const EMPTY: Self = Self { head: 0, len: 0 };

    /// Validate and build a stored robust list.
    ///
    /// Only the ABI length is checked here; the syscall layer validates that
    /// `head` (when non-null) is inside the user window.
    pub fn new(head: u64, len: u64) -> KernelResult<Self> {
        if len != ROBUST_LIST_HEAD_SIZE as u64 {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self { head, len })
    }

    /// Stored user pointer (`0` when unset).
    pub const fn head(&self) -> u64 {
        self.head
    }

    /// Stored ABI length (`0` when unset, otherwise 24).
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether no list head has been stored.
    pub const fn is_empty(&self) -> bool {
        self.head == 0
    }
}

/// Robust futex list of the running process as `(head, len)`, or `EAGAIN`
/// before the process table exists.
pub fn current_robust_list() -> KernelResult<(u64, u64)> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let table = PROCESSES.lock();
    let process = current_process(&table).ok_or(KernelError::WouldBlock)?;
    Ok((process.robust_list.head(), process.robust_list.len()))
}

/// Replace the robust futex list of the running process.
///
/// `len` must be [`ROBUST_LIST_HEAD_SIZE`]; a non-null `head` is validated by
/// the syscall layer against the user window. The list is stored but not walked
/// on exit yet. Returns `EAGAIN` before the process table exists.
pub fn set_current_robust_list(head: u64, len: u64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let robust_list = RobustList::new(head, len)?;
    let mut table = PROCESSES.lock();
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.robust_list = robust_list;
    Ok(())
}
