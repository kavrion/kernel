//! Private futex keys, blocking and wake-up.
//!
//! A waiter is identified by `(process slot, uaddr)`: the slot names the
//! address space while the process is alive, and `fork` gives the child a new
//! slot with a private copy of the pages. Shared futexes are not supported.
//! The syscall layer in `crate::syscall::futex` performs the value comparison
//! and user-memory validation; this module only manipulates process state.

use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use super::pending::{PENDING, Pending, set_pending};
use super::table::PROCESSES;

/// Identity of a private futex word: the owning process slot and the user
/// address of the futex word.
///
/// The slot identifies the address space while the process is alive. `fork`
/// gives the child a new slot and a private copy of the pages, so parent and
/// child never share a key; real shared futexes (one physical page mapped in
/// two address spaces) are not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexKey {
    /// Process slot that owns the address space.
    pub slot: usize,
    /// User address of the 32-bit futex word.
    pub uaddr: u64,
}

impl FutexKey {
    /// Build the private key for `uaddr` in the address space of `slot`.
    pub const fn new(slot: usize, uaddr: u64) -> Self {
        Self { slot, uaddr }
    }
}

/// Block the current process on a private futex word at `uaddr`.
///
/// The caller already read the word and verified that it still holds the
/// expected value. The key pairs the current slot with `uaddr`, so the wake-up
/// stays inside this address space. A later `FUTEX_WAKE` marks the slot
/// `Runnable`; completion then returns zero from the syscall.
pub(crate) fn block_on_futex(uaddr: u64) -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let slot = table.current;
    if table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .is_none()
    {
        return Err(KernelError::WouldBlock);
    }
    if !set_pending(
        slot,
        Pending::Futex {
            key: FutexKey::new(slot, uaddr),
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
/// Waiters are addressed by `(current slot, uaddr)`; a caller in another slot is
/// a different address space and does not match. `count == 0` wakes nobody, as
/// in Linux. Only `Blocked` slots count and change state: an entry already
/// marked `Runnable` by an earlier wake stays pending for completion but is not
/// counted twice.
pub(crate) fn wake_futex(uaddr: u64, count: u32) -> u32 {
    if count == 0 {
        return 0;
    }
    let mut table = PROCESSES.lock();
    let slot = table.current;
    if table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .is_none()
    {
        return 0;
    }
    let key = FutexKey::new(slot, uaddr);
    let mut woken = 0;
    let mut pending = PENDING.lock();
    for (index, entry) in pending.iter_mut().enumerate() {
        let matches = matches!(entry, Some(Pending::Futex { key: candidate }) if *candidate == key);
        if !matches {
            continue;
        }
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            continue;
        };
        if process.state != TaskState::Blocked {
            continue;
        }
        process.state = TaskState::Runnable;
        woken += 1;
        if woken == count {
            break;
        }
    }
    woken
}
