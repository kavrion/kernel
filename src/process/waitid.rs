//! `waitid(2)`: siginfo-style child reporting without changing `wait4`.

use kernel_abi::Errno;
use kernel_abi::syscall::waitid as waitid_abi;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;
use kernel_core::mem::Frame;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{SIGCHLD, SIGCONT};

use super::MAX_PROCESSES;
use super::pending::{Pending, PendingOutcome, clear_pending, set_pending};
use super::table::{PROCESSES, Process, ProcessTable};
use super::wait::{
    cancel_wait_for_signal, defer_reaped, release_reaped, set_slot_state, wait_pid_matches,
};

/// Size of the x86_64 `siginfo_t` written by `waitid`.
pub const SIGINFO_SIZE: usize = 128;

/// One decoded `waitid` result before serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WaitIdEvent {
    pub pid: u64,
    pub code: i32,
    pub status: i32,
}

/// Result of one `waitid` attempt against the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitIdOutcome {
    /// A matching child changed state; the siginfo record describes it.
    Event(WaitIdEvent),
    /// Live matching children exist and `WNOHANG` was requested.
    Running,
    /// The process is now `Blocked` with a [`Pending::WaitId`] entry.
    Blocked,
}

/// Normalize a `waitid` selector into the `wait4` PID filter.
///
/// `P_PIDFD` is resolved by [`resolve_waitid_selector`] before this point, so
/// it is rejected here like any other unknown selector.
pub(crate) fn waitid_pid(idtype: i32, id: i64) -> KernelResult<i64> {
    match idtype {
        waitid_abi::P_ALL => Ok(-1),
        waitid_abi::P_PID => {
            if id > 0 {
                Ok(id)
            } else {
                Err(KernelError::Abi(Errno::EINVAL))
            }
        }
        waitid_abi::P_PGID => {
            if id < 0 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            Ok(if id == 0 { 0 } else { -id })
        }
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Resolve `P_PIDFD` to the numeric PID used by the shared scan.
///
/// The descriptor lookup happens before `PROCESSES` is taken, so the
/// `FD_TABLES -> PROCESSES` order of the generic descriptor paths is never
/// inverted. The normalized selector is what a blocked `waitid` stores in
/// [`Pending::WaitId`], so completion never resolves the descriptor again.
fn resolve_waitid_selector(idtype: i32, id: i64) -> KernelResult<(i32, i64)> {
    if idtype != waitid_abi::P_PIDFD {
        return Ok((idtype, id));
    }
    let fd = u64::try_from(id).map_err(|_| KernelError::Abi(Errno::EBADF))?;
    let pid = crate::fd::fd_pidfd_pid(fd)?;
    let pid = i64::try_from(pid).map_err(|_| KernelError::Abi(Errno::ESRCH))?;
    Ok((waitid_abi::P_PID, pid))
}

/// Non-blocking pidfd readiness probe.
///
/// `Some(true)` means the PID is a zombie or no longer exists, `Some(false)`
/// means it is alive and `None` means the process table is already held by the
/// current CPU (pending completion); the caller then keeps the previous
/// readiness instead of spinning on `PROCESSES`.
pub(crate) fn pidfd_exited(pid: u64) -> Option<bool> {
    let table = PROCESSES.try_lock()?;
    Some(
        match table
            .slots
            .iter()
            .flatten()
            .find(|process| process.pid == pid)
        {
            Some(process) => process.state == TaskState::Zombie,
            None => true,
        },
    )
}

/// Decode a raw `wait4` status into `(si_code, si_status)`.
fn decode_wait_status(raw: i32) -> (i32, i32) {
    if raw & 0x7f == 0 {
        (waitid_abi::CLD_EXITED, (raw >> 8) & 0xff)
    } else {
        let signal = raw & 0x7f;
        let dumped = raw & 0x80 != 0;
        let code = if dumped {
            waitid_abi::CLD_DUMPED
        } else {
            waitid_abi::CLD_KILLED
        };
        (code, signal)
    }
}

/// Serialize a `waitid` result as a 128-byte x86_64 `siginfo_t`.
///
/// A missing event (the `WNOHANG` case) produces a zeroed record whose only
/// fields are `si_signo = SIGCHLD` and `si_pid = si_code = si_status = 0`.
pub(crate) fn waitid_siginfo(event: Option<WaitIdEvent>) -> [u8; SIGINFO_SIZE] {
    let mut bytes = [0u8; SIGINFO_SIZE];
    put_i32(&mut bytes, 0, SIGCHLD as i32);
    put_i32(&mut bytes, 4, 0);
    if let Some(event) = event {
        put_i32(&mut bytes, 8, event.code);
        put_i32(&mut bytes, 16, event.pid as i32);
        put_i32(&mut bytes, 20, 0);
        put_i32(&mut bytes, 24, event.status);
    }
    bytes
}

fn put_i32(bytes: &mut [u8], offset: usize, value: i32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Reap (or only report) a matching zombie, returning `(event, has_child)`.
fn waitid_exited(
    slots: &mut [Option<Process>; MAX_PROCESSES],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: i32,
    reaped_root: &mut Option<Frame>,
) -> (Option<WaitIdEvent>, bool) {
    let mut live = false;
    for index in 0..slots.len() {
        let Some(process) = slots[index].as_ref() else {
            continue;
        };
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        live = true;
        if process.state != TaskState::Zombie {
            continue;
        }
        let tgid = process.tgid;
        let group_alive = slots.iter().enumerate().any(|(other, slot)| {
            other != index
                && slot.as_ref().is_some_and(|process| {
                    process.tgid == tgid && process.state != TaskState::Zombie
                })
        });
        if group_alive || options & waitid_abi::WEXITED == 0 {
            continue;
        }
        let (code, status) = decode_wait_status(process.exit_status);
        let event = WaitIdEvent {
            pid: process.pid,
            code,
            status,
        };
        if options & waitid_abi::WNOWAIT == 0 {
            let session_leader = process.pid == process.sid;
            if process.root.start().get() != 0 {
                *reaped_root = Some(process.root);
            }
            slots[index] = None;
            super::table::release_kernel_stack(index);
            crate::vfs::namespace_forget(index);
            super::uts::forget(index);
            crate::process::seccomp_reset(index);
            if session_leader {
                super::tty::clear_slot(index);
            }
            clear_pending(index);
            super::vma::reset_slot(index);
        }
        return (Some(event), true);
    }
    (None, live)
}

/// Report a pending stop or continue event without reaping.
fn waitid_child_event(
    slots: &mut [Option<Process>; MAX_PROCESSES],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: i32,
) -> Option<WaitIdEvent> {
    let nowait = options & waitid_abi::WNOWAIT != 0;
    for process in slots.iter_mut().flatten() {
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if options & waitid_abi::WSTOPPED != 0
            && process.state == TaskState::Stopped
            && !process.stop_reported
        {
            if !nowait {
                process.stop_reported = true;
            }
            return Some(WaitIdEvent {
                pid: process.pid,
                code: waitid_abi::CLD_STOPPED,
                status: process.stop_signal as i32,
            });
        }
        if options & waitid_abi::WCONTINUED != 0 && process.continue_pending {
            if !nowait {
                process.continue_pending = false;
            }
            return Some(WaitIdEvent {
                pid: process.pid,
                code: waitid_abi::CLD_CONTINUED,
                status: SIGCONT as i32,
            });
        }
    }
    None
}

/// One `waitid` attempt for `slot`.
fn waitid_scan_in(
    table: &mut ProcessTable,
    slot: usize,
    infop: u64,
    idtype: i32,
    id: i64,
    options: i32,
    reaped: &mut Option<Frame>,
) -> KernelResult<WaitIdOutcome> {
    let pid = waitid_pid(idtype, id)?;
    let (parent, parent_pgid) = match table.slots.get(slot).and_then(|slot| slot.as_ref()) {
        Some(process) => (process.tgid, process.pgid),
        None => (0, 0),
    };
    let (event, has_child) =
        waitid_exited(&mut table.slots, parent, parent_pgid, pid, options, reaped);
    if let Some(event) = event {
        return Ok(WaitIdOutcome::Event(event));
    }
    if let Some(event) = waitid_child_event(&mut table.slots, parent, parent_pgid, pid, options) {
        return Ok(WaitIdOutcome::Event(event));
    }
    if !has_child {
        return Err(KernelError::Abi(Errno::ECHILD));
    }
    if options & waitid_abi::WNOHANG != 0 {
        return Ok(WaitIdOutcome::Running);
    }
    if !set_pending(
        slot,
        Pending::WaitId {
            infop,
            idtype,
            id,
            options,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    process.state = TaskState::Blocked;
    Ok(WaitIdOutcome::Blocked)
}

/// `waitid(idtype, id, infop, options)`: reports siginfo instead of a status.
///
/// `P_ALL`, `P_PID`, `P_PGID` and `P_PIDFD` are accepted. A pidfd selector is
/// resolved to its target PID before the process table is locked and then
/// reuses the `P_PID` child scan. The user record is validated and written only
/// after a matching child was found (or `WNOHANG` returned no event). A
/// blocking call stores [`Pending::WaitId`] and returns 0; the scheduler
/// completion writes the record with the parent address space active.
pub fn waitid(idtype: i32, id: i64, infop: u64, options: i32) -> KernelResult<i64> {
    if infop == 0 {
        return Err(KernelError::Abi(Errno::EFAULT));
    }
    let (idtype, id) = resolve_waitid_selector(idtype, id)?;
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let mut reaped = None;
    let outcome = waitid_scan_in(&mut table, slot, infop, idtype, id, options, &mut reaped);
    drop(table);
    release_reaped(reaped);
    match outcome? {
        WaitIdOutcome::Event(event) => {
            write_siginfo(infop, &waitid_siginfo(Some(event)))?;
            Ok(0)
        }
        WaitIdOutcome::Running => {
            write_siginfo(infop, &waitid_siginfo(None))?;
            Ok(0)
        }
        WaitIdOutcome::Blocked => Ok(0),
    }
}

/// Finish a [`Pending::WaitId`] against the live user frame.
pub(super) fn complete_waitid(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    infop: u64,
    idtype: i32,
    id: i64,
    options: i32,
) -> PendingOutcome {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return PendingOutcome::Ready;
    };
    let root = process.root;
    if infop == 0 || crate::syscall::user_slice_mut_for(root, infop, SIGINFO_SIZE).is_none() {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let mut reaped = None;
    let outcome = waitid_scan_in(table, slot, infop, idtype, id, options, &mut reaped);
    defer_reaped(reaped);
    match outcome {
        Ok(WaitIdOutcome::Event(event)) => {
            if write_siginfo_for(root, infop, &waitid_siginfo(Some(event))) {
                set_frame_result(frame, 0);
            } else {
                set_frame_result(frame, Errno::EFAULT.as_i64());
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(WaitIdOutcome::Running) => {
            if write_siginfo_for(root, infop, &waitid_siginfo(None)) {
                set_frame_result(frame, 0);
            } else {
                set_frame_result(frame, Errno::EFAULT.as_i64());
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(WaitIdOutcome::Blocked) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

fn write_siginfo(infop: u64, bytes: &[u8; SIGINFO_SIZE]) -> KernelResult<()> {
    let Some(buffer) = crate::syscall::user_slice_mut(infop, SIGINFO_SIZE) else {
        return Err(KernelError::Abi(Errno::EFAULT));
    };
    buffer.copy_from_slice(bytes);
    Ok(())
}

fn write_siginfo_for(root: Frame, infop: u64, bytes: &[u8; SIGINFO_SIZE]) -> bool {
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, infop, SIGINFO_SIZE) else {
        return false;
    };
    buffer.copy_from_slice(bytes);
    true
}

/// Run one `waitid` scan against the live test process table.
#[cfg(test)]
pub(crate) fn waitid_test(
    idtype: i32,
    id: i64,
    infop: u64,
    options: i32,
) -> KernelResult<WaitIdOutcome> {
    let (idtype, id) = resolve_waitid_selector(idtype, id)?;
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let mut reaped = None;
    let outcome = waitid_scan_in(&mut table, slot, infop, idtype, id, options, &mut reaped);
    drop(table);
    // Host tests use synthetic frame numbers; destroying them would touch
    // unmapped page tables. Production `waitid` releases the root itself.
    let _ = reaped;
    outcome
}
