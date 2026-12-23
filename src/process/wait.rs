//! Process exit, blocking wait/reaping, pending-wait completion and SIGCHLD
//! notification.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{SIG_IGN, SIGCHLD, SIGCHLD_BIT, SigAction};

use super::MAX_PROCESSES;
use super::pending::{Pending, PendingOutcome, clear_pending, pending, set_pending};
use super::signal::{action_for_slot, pending_deliverable};
use super::table::{PROCESSES, Process, ProcessTable, current_process};
use super::waitid::waitid_pid;

/// `WNOHANG`: report immediately instead of blocking when children are alive.
pub const WNOHANG: i32 = 1;
/// `WUNTRACED`: report stopped children without reaping them.
pub const WUNTRACED: i32 = 2;
/// `WCONTINUED`: report a continued child with status `0xffff`.
pub const WCONTINUED: i32 = 8;

/// Roots reaped by the scheduling completion path.
///
/// The completion path runs with `PROCESSES` held; the root is inactive but
/// destroying it there would put page-table work inside the scheduler. The
/// next syscall/timer hook drains this small queue outside the process lock.
static DEFERRED_REAP: SpinLock<[Option<Frame>; MAX_PROCESSES]> =
    SpinLock::new([None; MAX_PROCESSES]);

/// Set whenever [`DEFERRED_REAP`] has at least one queued root, so the
/// scheduling hooks can skip the queue copy on the common empty path.
static DEFERRED_REAP_PENDING: AtomicBool = AtomicBool::new(false);

/// Result of one `wait4` attempt against the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitOutcome {
    /// A matching zombie was reaped; `status` is the raw POSIX wait status.
    Reaped { pid: u64, status: i32 },
    /// A stop/continue event was reported; the child is not reaped.
    Reported { pid: u64, status: i32 },
    /// Live matching children exist and `WNOHANG` was requested.
    Running,
    /// The process is now `Blocked` with a [`Pending::Wait`] entry.
    Blocked,
}

/// Wake `process` for a pending `SIGCHLD` when it can be delivered.
///
/// Only a `Blocked` process with a real handler and an unblocked `SIGCHLD`
/// becomes `Runnable`; every other combination keeps its state and only leaves
/// the pending bit set. This preserves the ash `sigsuspend` wake-up contract.
pub(super) fn wake_for_sigchld(process: &mut Process, action: SigAction) -> bool {
    if process.state == TaskState::Blocked
        && action.handler > SIG_IGN
        && process.sig_blocked & SIGCHLD_BIT == 0
    {
        process.state = TaskState::Runnable;
        true
    } else {
        false
    }
}

/// Whether the parent `ppid` asked the kernel not to leave child zombies.
///
/// Linux auto-reaps children when the parent explicitly sets `SIGCHLD` to
/// `SIG_IGN` or includes `SA_NOCLDWAIT` in its action. The default `SIGCHLD`
/// disposition also ignores delivery, but unlike an explicit `SIG_IGN` it
/// keeps zombies for `wait4`.
pub(super) fn parent_auto_reaps(table: &ProcessTable, ppid: u64) -> bool {
    if ppid == 0 {
        return false;
    }
    let Some(index) = table.slots.iter().position(|slot| {
        slot.as_ref()
            .is_some_and(|process| process.tgid == ppid && process.state != TaskState::Zombie)
    }) else {
        return false;
    };
    let action = action_for_slot(index, SIGCHLD);
    action.handler == SIG_IGN
        || action.flags & u64::from(kernel_abi::signal::action::SA_NOCLDWAIT) != 0
}

/// Mark `SIGCHLD` pending on the parent thread group and wake its waiters.
///
/// The signal is queued on one live thread (the leader when possible) so the
/// handler runs once; a thread group leader that is already a zombie does not
/// swallow it. Besides the signal, any thread blocked in `wait4` is woken when
/// its [`Pending::Wait`] matches the exited child (exact PID, `-1`, or process
/// group). The zombie is never reaped here; `wait4`/completion do that.
pub(super) fn note_child_exit(
    table: &mut ProcessTable,
    ppid: u64,
    child_pid: u64,
    child_pgid: u64,
) {
    super::pending::wake_vfork_waiters_locked(table, child_pid);
    notify_parent(table, ppid, child_pid, child_pgid);
    super::pending::wake_poll_waiters_locked(table);
}

/// Notify the parent that a child stopped (default stop action or job control).
pub(super) fn note_child_stop(
    table: &mut ProcessTable,
    ppid: u64,
    child_pid: u64,
    child_pgid: u64,
) {
    notify_parent(table, ppid, child_pid, child_pgid);
}

/// Notify the parent that a stopped child continued.
pub(super) fn note_child_continue(
    table: &mut ProcessTable,
    ppid: u64,
    child_pid: u64,
    child_pgid: u64,
) {
    notify_parent(table, ppid, child_pid, child_pgid);
}

/// Queue `SIGCHLD` on the parent and wake matching `wait4` callers.
fn notify_parent(table: &mut ProcessTable, ppid: u64, child_pid: u64, child_pgid: u64) {
    let mut signal_slot = None;
    for (index, slot) in table.slots.iter().enumerate() {
        let Some(process) = slot.as_ref() else {
            continue;
        };
        if process.tgid != ppid || process.state == TaskState::Zombie {
            continue;
        }
        if !process.is_thread {
            signal_slot = Some(index);
            break;
        }
        if signal_slot.is_none() {
            signal_slot = Some(index);
        }
    }
    if let Some(index) = signal_slot {
        if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
            process.sig_pending |= SIGCHLD_BIT;
            let action = action_for_slot(index, SIGCHLD);
            let woke = wake_for_sigchld(process, action);
            if !woke
                && process.state == TaskState::Blocked
                && super::pending::signal_wait_matches(index, SIGCHLD_BIT)
            {
                // `rt_sigtimedwait`/`sigwaitinfo` callers block SIGCHLD and
                // sleep in `Pending::SignalWait`; the normal handler wake path
                // does not apply to them.
                process.state = TaskState::Runnable;
            }
        }
        // A parent waiting through a signalfd (systemd's signal dispatcher, for
        // example) only sees the readiness cache updated by this notification.
        // Pending completion runs with `PROCESSES` held, where the signalfd
        // poll cannot lock the process table again and falls back to that
        // cache; without this update the SIGCHLD wake-up is lost and the
        // zombie stays unreaped.
        let signalfd_slot = super::table::resource_slot_for(table, index);
        crate::fd::notify_signalfd_signal(signalfd_slot, SIGCHLD);
        super::pending::wake_signalfd_waiters(table);
    }

    for index in 0..MAX_PROCESSES {
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            continue;
        };
        if process.tgid != ppid {
            continue;
        }
        if process.state == TaskState::Blocked
            && pending_wait_matches(index, process.pgid, child_pid, child_pgid)
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// True when the pending `wait4` of `slot` accepts this exited child.
fn pending_wait_matches(slot: usize, parent_pgid: u64, child_pid: u64, child_pgid: u64) -> bool {
    match pending(slot) {
        Some(Pending::Wait { pid, .. }) => {
            wait_pid_matches(pid, parent_pgid, child_pid, child_pgid)
        }
        Some(Pending::WaitId { idtype, id, .. }) => waitid_pid(idtype, id)
            .is_ok_and(|pid| wait_pid_matches(pid, parent_pgid, child_pid, child_pgid)),
        _ => false,
    }
}

/// Whether a `wait4` PID filter accepts a child.
///
/// `pid > 0` matches that PID, `-1` any child, `0` the caller's process group
/// and `pid < -1` the group `-pid`. The pgrp cases follow Linux; an unknown
/// group simply matches nothing and ends as `ECHILD`.
pub(super) fn wait_pid_matches(
    pid: i64,
    parent_pgid: u64,
    child_pid: u64,
    child_pgid: u64,
) -> bool {
    match pid {
        -1 => true,
        0 => child_pgid == parent_pgid,
        value if value > 0 => child_pid == value as u64,
        value => child_pgid == value.unsigned_abs(),
    }
}

/// `wait4(pid, status, options, rusage)`: reaps or blocks. `rusage` is ignored.
///
/// `status_ptr` is validated against the user window before any child is
/// reaped. A matching zombie returns its PID and the raw wait status is copied
/// little-endian. With live children, `WNOHANG` returns 0 and without it the
/// current process becomes `Blocked` with a [`Pending::Wait`] entry and 0 is
/// returned; the scheduler hook switches away and finishes the syscall later.
/// No matching children is `ECHILD`.
pub fn wait4(pid: i64, status_ptr: u64, options: i32) -> KernelResult<i64> {
    if !wait_status_writable(status_ptr) {
        return Err(KernelError::Abi(Errno::EFAULT));
    }
    let mut table = PROCESSES.lock();
    let mut reaped = None;
    let outcome = wait_in(&mut table, pid, status_ptr, options, &mut reaped);
    drop(table);
    let result = match outcome {
        Ok(WaitOutcome::Reaped { pid, status } | WaitOutcome::Reported { pid, status }) => {
            // The process lock is released, so the generic helper can resolve
            // the current root and validate the status buffer again.
            if write_wait_status(status_ptr, status) {
                Ok(pid as i64)
            } else {
                Err(KernelError::Abi(Errno::EFAULT))
            }
        }
        Ok(WaitOutcome::Running | WaitOutcome::Blocked) => Ok(0),
        Err(error) => Err(error),
    };
    release_reaped(reaped);
    result
}

/// Release the address space and VMA table of a reaped zombie.
///
/// The zombie root is never installed in CR3 while its parent is running, so
/// it can be destroyed as soon as the slot is freed. The process lock must be
/// released first; this keeps the lock order for the frame allocator honest.
pub(super) fn release_reaped(reaped: Option<Frame>) {
    if let Some(root) = reaped {
        super::mm::destroy_address_space_cow(root);
    }
}

/// Queue a root reaped under the process lock for destruction by the next
/// scheduling hook.
pub(super) fn defer_reaped(reaped: Option<Frame>) {
    let Some(root) = reaped else {
        return;
    };
    let mut queue = DEFERRED_REAP.lock();
    if let Some(slot) = queue.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(root);
        DEFERRED_REAP_PENDING.store(true, Ordering::Release);
    } else {
        // The queue is bounded by the process count and drained on the next
        // hook; an overflow would leak, never corrupt.
        drop(queue);
        release_reaped(Some(root));
    }
}

/// Destroy roots queued by [`defer_reaped`]. Must be called without
/// `PROCESSES`; the scheduling hooks do this at entry.
pub(super) fn drain_deferred_reap() {
    if !DEFERRED_REAP_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    loop {
        let root = {
            let mut queue = DEFERRED_REAP.lock();
            let mut found = None;
            for slot in queue.iter_mut() {
                if let Some(root) = slot.take() {
                    found = Some(root);
                    break;
                }
            }
            found
        };
        let Some(root) = root else {
            break;
        };
        release_reaped(Some(root));
    }
}

/// One table-level `wait4` attempt.
pub(super) fn wait_in(
    table: &mut ProcessTable,
    pid: i64,
    status_ptr: u64,
    options: i32,
    reaped: &mut Option<Frame>,
) -> KernelResult<WaitOutcome> {
    let slot = table.current;
    let parent = current_process(table).map_or(0, |process| process.tgid);
    let parent_pgid = current_process(table).map_or(parent, |process| process.pgid);

    if let Some((child, status)) = wait_child_root(&mut table.slots, parent, pid, reaped)? {
        return Ok(WaitOutcome::Reaped { pid: child, status });
    }
    if let Some((child, status)) =
        wait_child_event(&mut table.slots, parent, parent_pgid, pid, options)
    {
        return Ok(WaitOutcome::Reported { pid: child, status });
    }
    if options & WNOHANG != 0 {
        return Ok(WaitOutcome::Running);
    }

    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    if !set_pending(
        slot,
        Pending::Wait {
            status_ptr,
            pid,
            options,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    process.state = TaskState::Blocked;
    Ok(WaitOutcome::Blocked)
}

/// Finish a [`Pending::Wait`] for `slot` against the live user frame.
///
/// The caller activated the slot address space. A matching zombie is reaped,
/// its raw status copied to `status_ptr` (null means no copy) and `frame.rax`
/// is set to the child PID. A deliverable signal cancels the wait with
/// `-EINTR`; an unmatched live child means the wake-up was spurious and the
/// caller must keep the process blocked and pick another task. `ECHILD`
/// completes the syscall with that error instead of blocking forever.
pub(super) fn complete_wait(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    status_ptr: u64,
    pid: i64,
    options: i32,
) -> PendingOutcome {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return PendingOutcome::Ready;
    };
    let parent = process.tgid;
    let parent_pgid = process.pgid;
    let root = process.root;
    if !status_writable_for(root, status_ptr) {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }

    if let Some((child, status)) =
        wait_child_event(&mut table.slots, parent, parent_pgid, pid, options)
    {
        if write_wait_status_for(root, status_ptr, status) {
            set_frame_result(frame, child as i64);
        } else {
            set_frame_result(frame, Errno::EFAULT.as_i64());
        }
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }

    let mut reaped = None;
    match wait_child_root(&mut table.slots, parent, pid, &mut reaped) {
        Ok(Some((child, status))) => {
            if write_wait_status_for(root, status_ptr, status) {
                set_frame_result(frame, child as i64);
            } else {
                set_frame_result(frame, Errno::EFAULT.as_i64());
            }
            set_slot_state(table, slot, TaskState::Running);
            defer_reaped(reaped);
            PendingOutcome::Ready
        }
        Ok(None) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(_) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            set_frame_result(frame, Errno::ECHILD.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Turn a deliverable signal into `-EINTR` for the blocked syscall.
///
/// `SIGKILL` always qualifies, and a signal whose action is `SIG_IGN` does not
/// interrupt the wait. No `SA_RESTART` support yet: the handler returns to user
/// mode with `rax = -EINTR`.
pub(super) fn cancel_wait_for_signal(
    table: &ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
) -> bool {
    if !pending_deliverable(table, slot) {
        return false;
    }
    set_frame_result(frame, Errno::EINTR.as_i64());
    true
}

pub(super) fn set_slot_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}

/// Validate the four-byte user status buffer.
///
/// A null pointer is accepted (the caller does not want the status). Only the
/// user-window range is checked here; the kernel does not probe the PTE.
fn wait_status_writable(status_ptr: u64) -> bool {
    status_ptr == 0 || crate::syscall::user_slice_mut(status_ptr, 4).is_some()
}

/// Validate the status buffer against an explicit address-space root.
///
/// Used by the completion path, which already holds `PROCESSES` and therefore
/// must not ask the generic wrappers to resolve the current root again.
fn status_writable_for(root: Frame, status_ptr: u64) -> bool {
    status_ptr == 0
        || (crate::process::fault_in_user_range_try(root, status_ptr, 4, true)
            && kernel_core::user_space::validate_user_range(
                &kernel_core::paging::IdentityPageMemory,
                root,
                status_ptr,
                4,
                kernel_core::user_space::UserAccess::Write,
            )
            .is_ok())
}

/// Copy the raw wait status using an explicit address-space root.
fn write_wait_status_for(root: Frame, status_ptr: u64, status: i32) -> bool {
    if status_ptr == 0 {
        return true;
    }
    kernel_core::user_space::write_user_bytes(
        &kernel_core::paging::IdentityPageMemory,
        root,
        status_ptr,
        &status.to_le_bytes(),
    )
    .is_ok()
}

/// Copy the raw wait status into the user buffer, if any.
fn write_wait_status(status_ptr: u64, status: i32) -> bool {
    if status_ptr == 0 {
        return true;
    }
    let Some(buffer) = crate::syscall::user_slice_mut(status_ptr, 4) else {
        return false;
    };
    buffer.copy_from_slice(&status.to_le_bytes());
    true
}

/// Report a pending stop or continue event without reaping the child.
///
/// A stop event is reported once per stop (`stop_reported`); a continue event
/// once per resume (`continue_pending`). `WUNTRACED` gates stop events and
/// `WCONTINUED` gates continue events.
pub(super) fn wait_child_event(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: i32,
) -> Option<(u64, i32)> {
    for process in slots.iter_mut().flatten() {
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if options & WUNTRACED != 0 && process.state == TaskState::Stopped && !process.stop_reported
        {
            process.stop_reported = true;
            return Some((
                process.pid,
                crate::signals::stop_exit_status(process.stop_signal),
            ));
        }
        if options & WCONTINUED != 0 && process.continue_pending {
            process.continue_pending = false;
            return Some((process.pid, crate::signals::continued_status()));
        }
    }
    None
}

/// Reap a child of the current process.
///
/// `pid == -1` matches any child, a positive `pid` matches that child, `0`
/// matches the caller's process group and negative values below `-1` match the
/// process group `-pid`. A zombie is reaped and returned; live children return
/// `Ok(None)`; no matching children return `ECHILD`.
#[cfg(test)]
pub(super) fn wait_child(
    slots: &mut [Option<Process>],
    parent: u64,
    pid: i64,
) -> KernelResult<Option<(u64, i32)>> {
    wait_child_root(slots, parent, pid, &mut None)
}

/// Reap a child and report the freed slot and its address-space root.
///
/// The pure table helper derives the parent pgrp from its slot so the pgrp
/// filters work without a second table walk by the caller. The root is left
/// untouched; the caller decides when it is safe to destroy it.
pub(super) fn wait_child_root(
    slots: &mut [Option<Process>],
    parent: u64,
    pid: i64,
    reaped_root: &mut Option<Frame>,
) -> KernelResult<Option<(u64, i32)>> {
    let parent_pgid = slots
        .iter()
        .flatten()
        .find(|process| process.pid == parent)
        .map_or(parent, |process| process.pgid);
    wait_child_with_pgid(slots, parent, parent_pgid, pid, reaped_root)
}

pub(super) fn wait_child_with_pgid(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    reaped_root: &mut Option<Frame>,
) -> KernelResult<Option<(u64, i32)>> {
    let mut live = false;
    for index in 0..slots.len() {
        let Some(process) = slots[index].as_ref() else {
            continue;
        };
        // Threads are not children and must never be reaped by `wait4`.
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if process.state == TaskState::Zombie {
            // The leader can be a zombie while its threads still run. Reaping
            // it at that point would free the shared root under them.
            let tgid = process.tgid;
            let group_alive = slots.iter().enumerate().any(|(other, slot)| {
                other != index
                    && slot.as_ref().is_some_and(|process| {
                        process.tgid == tgid && process.state != TaskState::Zombie
                    })
            });
            if group_alive {
                live = true;
                continue;
            }
            let reaped = (process.pid, process.exit_status);
            let session_leader = process.pid == process.sid;
            // `exit_group` detaches and queues the root for destruction after
            // the scheduler switches away; a zero root means it is already
            // owned by that queue.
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
            // A reaped slot starts with no pending operation or high-region
            // VMAs; a zombie cannot have one, but the slot may be reused as
            // soon as the caller returns.
            clear_pending(index);
            super::vma::reset_slot(index);
            return Ok(Some(reaped));
        }
        live = true;
    }

    if live {
        Ok(None)
    } else {
        Err(KernelError::Abi(Errno::ECHILD))
    }
}

#[cfg(test)]
mod tests;
