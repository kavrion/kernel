//! Private futex keys, blocking and wake-up.
//!
//! A waiter is identified by `(tgid, uaddr)`: every thread of a process shares
//! the address space, so a `FUTEX_WAKE` issued by one thread wakes waiters in
//! its own thread group. `fork` gives the child a new tgid and a private copy of
//! the pages, so parent and child never share a key. Shared futexes across
//! unrelated address spaces are not supported. The syscall layer in
//! `crate::syscall::futex` performs the value comparison and user-memory
//! validation; this module only manipulates process state.

use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use super::pending::{PENDING, Pending, set_pending};
use super::table::PROCESSES;

/// Identity of a private futex word: the owning thread group and the user
/// address of the futex word.
///
/// All threads of a process have the same tgid and share the address space, so
/// they also share the key. `fork` gives the child a new tgid and a private
/// copy of the pages, so parent and child never share a key; real shared
/// futexes (one physical page mapped in two address spaces) are not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexKey {
    /// Thread-group ID that owns the address space.
    pub owner: u64,
    /// User address of the 32-bit futex word.
    pub uaddr: u64,
}

impl FutexKey {
    /// Build the private key for `uaddr` in the address space of `owner`.
    pub const fn new(owner: u64, uaddr: u64) -> Self {
        Self { owner, uaddr }
    }
}

/// Block the current process on a private futex word at `uaddr`.
///
/// The caller already read the word and verified that it still holds the
/// expected value. `deadline_ns` is an absolute monotonic nanosecond deadline
/// or `None` for an infinite wait. The key pairs the current tgid with
/// `uaddr`, so every thread of the process shares the wait queue. A later
/// `FUTEX_WAKE` marks the waiting slot `Runnable` and sets `woken`; completion
/// then returns zero instead of `ETIMEDOUT`.
pub(crate) fn block_on_futex(uaddr: u64, deadline_ns: Option<u64>) -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let key = FutexKey::new(process.tgid, uaddr);
    if !set_pending(
        slot,
        Pending::Futex {
            key,
            deadline_ns,
            woken: false,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    process.state = TaskState::Blocked;
    Ok(())
}

/// Wake up to `count` blocked private futex waiters of the current address space
/// on `uaddr` and return how many were actually woken.
///
/// Waiters are addressed by `(current tgid, uaddr)`; a caller in another
/// thread group is a different address space and does not match. `count == 0`
/// wakes nobody, as
/// in Linux. Only `Blocked` slots count and change state: an entry already
/// marked `Runnable` by an earlier wake stays pending for completion but is not
/// counted twice.
pub(crate) fn wake_futex(uaddr: u64, count: u32) -> u32 {
    if count == 0 {
        return 0;
    }
    let table = PROCESSES.lock();
    let Some(process) = table
        .slots
        .get(table.current)
        .and_then(|slot| slot.as_ref())
    else {
        return 0;
    };
    let tgid = process.tgid;
    drop(table);
    wake_futex_in_tgid(tgid, uaddr, count)
}

/// Wake up to `count` futex waiters of thread group `tgid` at `uaddr`.
///
/// `exit` uses this after freeing the calling thread slot, when the current
/// slot no longer identifies the group. Returning the wake count matches
/// [`wake_futex`].
pub(crate) fn wake_futex_in_tgid(tgid: u64, uaddr: u64, count: u32) -> u32 {
    if count == 0 {
        return 0;
    }
    let mut table = PROCESSES.lock();
    let key = FutexKey::new(tgid, uaddr);
    let mut woken = 0;
    let mut pending = PENDING.lock();
    for (index, entry) in pending.iter_mut().enumerate() {
        let Some(Pending::Futex {
            key: candidate,
            woken: entry_woken,
            ..
        }) = entry
        else {
            continue;
        };
        if *candidate != key {
            continue;
        }
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            continue;
        };
        if process.state != TaskState::Blocked {
            continue;
        }
        *entry_woken = true;
        process.state = TaskState::Runnable;
        woken += 1;
        if woken == count {
            break;
        }
    }
    woken
}
