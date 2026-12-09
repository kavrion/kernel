//! Controlling terminal of each session.
//!
//! Linux stores the controlling terminal on the session, not on every process.
//! Dynamic sessions save memory here by keying a small side table by the
//! session-leader slot: every process with the same `sid` resolves the same
//! entry, while `fork` copies nothing. Lock order is `PROCESSES -> CTTY`;
//! the `Arc<PtyPair>` is replaced or cleared only after both locks are
//! released.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::pty::PtyPair;

use super::MAX_PROCESSES;
use super::table::{INIT_OK, PROCESSES, ProcessTable, current_process};

static CTTY: SpinLock<[Option<Arc<PtyPair>>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

fn session_leader_slot(table: &ProcessTable, sid: u64) -> Option<usize> {
    table.slots.iter().position(|slot| {
        slot.as_ref()
            .is_some_and(|process| process.pid == sid && !process.is_thread)
    })
}

/// Controlling terminal of the current session, if any.
pub(crate) fn current_tty() -> Option<Arc<PtyPair>> {
    if !INIT_OK.load(Ordering::Acquire) {
        return None;
    }
    let table = PROCESSES.lock();
    let sid = current_process(&table)?.sid;
    let slot = session_leader_slot(&table, sid)?;
    CTTY.lock().get(slot).and_then(Option::as_ref).cloned()
}

/// Install `pair` as the controlling terminal of the current session.
pub(crate) fn set_current_tty(pair: Arc<PtyPair>) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut replaced = None;
    {
        let table = PROCESSES.lock();
        let Some(leader_slot) =
            current_process(&table).and_then(|process| session_leader_slot(&table, process.sid))
        else {
            return Err(KernelError::WouldBlock);
        };
        if let Some(entry) = CTTY.lock().get_mut(leader_slot) {
            replaced = entry.replace(pair);
        }
    }
    drop(replaced);
    Ok(())
}

/// Detach the controlling terminal of the current session.
pub(crate) fn clear_current_tty() {
    if !INIT_OK.load(Ordering::Acquire) {
        return;
    }
    let mut removed = None;
    {
        let table = PROCESSES.lock();
        let Some(leader_slot) =
            current_process(&table).and_then(|process| session_leader_slot(&table, process.sid))
        else {
            return;
        };
        if let Some(entry) = CTTY.lock().get_mut(leader_slot) {
            removed = entry.take();
        }
    }
    drop(removed);
}

/// Forget the controlling terminal owned by `slot`.
pub(crate) fn clear_slot(slot: usize) {
    let removed = CTTY.lock().get_mut(slot).and_then(Option::take);
    drop(removed);
}

/// Whether `pgid` names a process group inside session `sid`.
pub(crate) fn pgrp_in_session(pgid: u64, sid: u64) -> bool {
    if !INIT_OK.load(Ordering::Acquire) {
        return false;
    }
    let table = PROCESSES.lock();
    table.slots.iter().flatten().any(|process| {
        !process.is_thread
            && process.pgid == pgid
            && process.sid == sid
            && process.state != kernel_core::task::TaskState::Dead
    })
}

/// Whether the caller is the leader of its own session.
pub(crate) fn current_is_session_leader() -> bool {
    if !INIT_OK.load(Ordering::Acquire) {
        return false;
    }
    let table = PROCESSES.lock();
    current_process(&table).is_some_and(|process| !process.is_thread && process.pid == process.sid)
}
