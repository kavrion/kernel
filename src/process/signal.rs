//! Signal state, actions and delivery for process slots.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_abi::caps::CAP_KILL;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{
    self, Disposition, SIG_IGN, SIGCONT, SIGKILL, SIGNAL_COUNT, SIGSTOP, SigAction,
};

use super::MAX_PROCESSES;
use super::exit::terminate_slot;
use super::pending::{Pending, set_pending};
use super::table::{
    AltStack, INIT_OK, PROCESSES, Process, ProcessTable, SIG_ACTIONS, current_index, current_pid,
    current_process, current_process_mut,
};
use super::wait::{note_child_continue, note_child_stop};

/// Slot that owns the signal actions of each physical slot.
///
/// Threads share the action table of their group leader, so every action
/// lookup or update is redirected through this small map. The map lets
/// `action_for_slot` stay callable while `PROCESSES` is already held (the
/// scheduler and signal completion do that); it is updated whenever a slot is
/// created or freed. Lock order is `PROCESSES -> ACTION_LEADERS -> SIG_ACTIONS`.
static ACTION_LEADERS: SpinLock<[usize; MAX_PROCESSES]> = SpinLock::new(identity_leaders());

const fn identity_leaders() -> [usize; MAX_PROCESSES] {
    let mut leaders = [0usize; MAX_PROCESSES];
    let mut index = 0;
    while index < MAX_PROCESSES {
        leaders[index] = index;
        index += 1;
    }
    leaders
}

fn action_leader(slot: usize) -> usize {
    ACTION_LEADERS.lock().get(slot).copied().unwrap_or(slot)
}

/// Point `slot` at the leader whose signal actions it shares.
pub(super) fn set_action_leader(slot: usize, leader: usize) {
    if slot >= MAX_PROCESSES {
        return;
    }
    let leader = if leader < MAX_PROCESSES { leader } else { slot };
    if let Some(entry) = ACTION_LEADERS.lock().get_mut(slot) {
        *entry = leader;
    }
}

/// Return `slot` to its own identity mapping.
pub(super) fn reset_action_leader(slot: usize) {
    set_action_leader(slot, slot);
}

/// Restore the identity mapping; used when the test table is reset.
#[cfg(test)]
pub(super) fn reset_action_leaders() {
    *ACTION_LEADERS.lock() = identity_leaders();
}

/// Mask of blocked signals for the running process, or 0 before init.
pub fn current_sig_blocked() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 0;
    }
    let table = PROCESSES.lock();
    process_sig_blocked(&table)
}

/// Pending and deliverable signals (`pending & !blocked`), or 0 before init.
pub fn current_sig_pending() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 0;
    }
    let table = PROCESSES.lock();
    current_process(&table).map_or(0, |process| process.sig_pending & !process.sig_blocked)
}

/// Lowest pending signal of `slot` selected by `mask`, without removing it.
///
/// Signalfd readiness uses the raw pending set: Linux lets the signalfd mask
/// select signals even while the process blocks them (which is the normal
/// `sd-event` setup), so the blocked mask is deliberately not applied here.
pub fn pending_signal_for_slot(slot: usize, mask: u64) -> Option<u64> {
    let table = PROCESSES.lock();
    pending_signal_in(&table, slot, mask)
}

/// [`pending_signal_for_slot`] that never blocks on `PROCESSES`.
///
/// Returns `None` when the lock is already held (readiness checks run inside
/// pending completion) and `Some(_)` with the selected signal otherwise.
pub fn try_pending_signal_for_slot(slot: usize, mask: u64) -> Option<Option<u64>> {
    let table = PROCESSES.try_lock()?;
    Some(pending_signal_in(&table, slot, mask))
}

pub(super) fn pending_signal_in(table: &ProcessTable, slot: usize, mask: u64) -> Option<u64> {
    let process = table.slots.get(slot).and_then(|slot| slot.as_ref())?;
    signals::lowest_signal(process.sig_pending & mask)
}

/// Remove and return the lowest pending signal of `slot` selected by `mask`.
///
/// Returns `None` when the slot does not exist or no masked signal is pending.
pub fn take_pending_signal_for_slot(slot: usize, mask: u64) -> Option<u64> {
    let mut table = PROCESSES.lock();
    take_pending_signal_in(&mut table, slot, mask)
}

pub(super) fn take_pending_signal_in(
    table: &mut ProcessTable,
    slot: usize,
    mask: u64,
) -> Option<u64> {
    let process = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())?;
    let signal = signals::lowest_signal(process.sig_pending & mask)?;
    process.sig_pending &= !signals::signal_bit(signal);
    Some(signal)
}

/// Alternate signal stack configured for the running process.
///
/// Returns `EAGAIN` before the process table exists or when the current slot
/// is empty. A slot that never called `sigaltstack` reports `SS_DISABLE`.
pub fn current_altstack() -> KernelResult<AltStack> {
    let table = PROCESSES.lock();
    current_process(&table)
        .map(|process| process.altstack)
        .ok_or(KernelError::WouldBlock)
}

/// Replace the alternate signal stack of the running process.
pub fn set_current_altstack(stack: AltStack) -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.altstack = stack;
    Ok(())
}

/// Replace the blocked signal mask of the running process.
///
/// `SIGKILL` can never stay blocked, so its bit is cleared before storing.
/// Returns `EAGAIN` before the process table exists.
pub fn set_current_sig_blocked(mask: u64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_sig_blocked(&mut table, signals::sanitize_blocked(mask))
}

/// Temporarily replace the blocked mask for `ppoll`/`pselect`/`epoll_pwait`.
///
/// Saves the caller's mask in the same bookkeeping used by `rt_sigsuspend` so
/// signal delivery restores it after running the handler. Returns whether a
/// deliverable signal is already pending under the temporary mask; caller
/// returns `EINTR` and leaves the mask installed for the syscall-exit signal
/// delivery path.
pub fn begin_wait_sigmask(mask: u64) -> KernelResult<bool> {
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.sigsuspend_old_mask = process.sig_blocked;
    process.sig_blocked = signals::sanitize_blocked(mask);
    process.in_sigsuspend = true;
    Ok(pending_deliverable(&table, slot))
}

/// Restore the mask saved by [`begin_wait_sigmask`] on a normal return.
pub fn end_wait_sigmask() -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let slot = table.current;
    restore_wait_sigmask_locked(&mut table, slot);
    Ok(())
}

/// Restore a temporary wait mask when completion returns without a signal.
pub(super) fn restore_wait_sigmask_locked(table: &mut ProcessTable, slot: usize) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
        && process.in_sigsuspend
    {
        process.sig_blocked = signals::sanitize_blocked(process.sigsuspend_old_mask);
        process.in_sigsuspend = false;
        process.sigsuspend_old_mask = 0;
    }
}

/// Signal masks exposed by `/proc/<pid>/status` (`SigBlk`/`SigPnd`/`SigIgn`/`SigCgt`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalStatus {
    pub blocked: u64,
    pub pending: u64,
    pub ignored: u64,
    pub caught: u64,
}

/// Build the Linux signal masks for `pid` from the live process and action tables.
///
/// `SigIgn` records explicit `SIG_IGN` dispositions and `SigCgt` records user
/// handlers > `SIG_IGN`; systemd's `Type=notify-reload` units check `SigCgt`
/// for `SIGHUP` before accepting READY=1.
pub fn signal_status_for_pid(pid: u64) -> Option<SignalStatus> {
    if !INIT_OK.load(Ordering::Acquire) {
        return None;
    }
    let table = PROCESSES.lock();
    let index = table
        .slots
        .iter()
        .position(|slot| slot.as_ref().is_some_and(|process| process.pid == pid))?;
    let process = table.slots.get(index).and_then(|slot| slot.as_ref())?;
    let mut status = SignalStatus {
        blocked: process.sig_blocked,
        pending: process.sig_pending,
        ignored: 0,
        caught: 0,
    };
    let leader = action_leader(index);
    let actions = SIG_ACTIONS.lock();
    if let Some(actions) = actions.get(leader) {
        for signal in 1..=SIGNAL_COUNT as u64 {
            let action = actions[(signal - 1) as usize];
            let bit = signals::signal_bit(signal);
            if action.handler == SIG_IGN {
                status.ignored |= bit;
            } else if action.handler > SIG_IGN {
                status.caught |= bit;
            }
        }
    }
    Some(status)
}

/// Action of `signal` for the running process, or the default before init.
pub fn signal_action(signal: u64) -> SigAction {
    if !INIT_OK.load(Ordering::Acquire) {
        return SigAction::default();
    }
    let slot = {
        let table = PROCESSES.lock();
        if current_process(&table).is_none() {
            return SigAction::default();
        }
        table.current
    };
    action_for_slot(slot, signal)
}

/// Replace the action of `signal` for the running process.
///
/// Signals outside `1..=64` and a handler for `SIGKILL`/`SIGSTOP` are
/// `EINVAL`. Returns `EAGAIN` before the process table exists.
pub fn set_signal_action(signal: u64, action: SigAction) -> KernelResult<()> {
    if !signals::valid_signal(signal) {
        return Err(KernelError::InvalidArgument);
    }
    if matches!(signal, SIGKILL | SIGSTOP) && action.handler > SIG_IGN {
        return Err(KernelError::InvalidArgument);
    }
    let slot = current_index().ok_or(KernelError::WouldBlock)?;
    set_action_for_slot(slot, signal, action);
    Ok(())
}

/// Enter `rt_sigsuspend` with `mask`.
///
/// Saves the previous mask, installs `mask` and records that the process is
/// inside `sigsuspend`. Pending signals that the action table would ignore are
/// dropped. Returns `true` when a deliverable signal is already pending: the
/// caller must not block and the syscall exit hook will deliver it. Returns
/// `false` after marking the process [`TaskState::Blocked`], which makes the
/// exit hook save the frame and switch tasks. Without a process table the call
/// is a no-op that reports `true`.
pub fn begin_sigsuspend(mask: u64) -> KernelResult<bool> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Ok(true);
    }
    let mut table = PROCESSES.lock();
    let index = table.current;
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.sigsuspend_old_mask = process.sig_blocked;
    process.sig_blocked = signals::sanitize_blocked(mask);
    process.in_sigsuspend = true;
    clear_ignored_pending(index, process);
    let ready = process.sig_pending & !process.sig_blocked != 0;
    if !ready {
        process.state = TaskState::Blocked;
    }
    Ok(ready)
}

/// Result of entering `rt_sigtimedwait`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigTimedWaitOutcome {
    /// A selected signal was pending and has been consumed for `slot`.
    Signal { slot: usize, signal: u64 },
    /// A deliverable signal outside the set interrupted the call.
    Interrupted,
    /// The timeout expired before a selected signal arrived.
    TimedOut,
    /// No signal was ready: the process is blocked in [`Pending::SignalWait`].
    Blocked,
}

/// Enter `rt_sigtimedwait` for `mask` on the running process.
///
/// Consumes the lowest pending signal selected by `mask` without running its
/// handler (even when the signal is blocked), returns `EINTR` when another
/// unblocked deliverable signal is already pending, returns `EAGAIN` when the
/// absolute monotonic `deadline_ns` has already expired, or blocks with
/// [`Pending::SignalWait`]. Without a process table the errno is `EAGAIN`.
pub fn begin_sigtimedwait(
    mask: u64,
    info_ptr: u64,
    deadline_ns: Option<u64>,
) -> KernelResult<SigTimedWaitOutcome> {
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
    if let Some(signal) = take_pending_signal_in(&mut table, slot, mask) {
        return Ok(SigTimedWaitOutcome::Signal { slot, signal });
    }
    if pending_deliverable(&table, slot) {
        return Ok(SigTimedWaitOutcome::Interrupted);
    }
    if deadline_ns.is_some_and(|deadline| monotonic_nanos() >= deadline) {
        return Ok(SigTimedWaitOutcome::TimedOut);
    }
    if !set_pending(
        slot,
        Pending::SignalWait {
            mask,
            info_ptr,
            deadline_ns,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    process.state = TaskState::Blocked;
    Ok(SigTimedWaitOutcome::Blocked)
}

/// Apply one `rt_sigprocmask` operation to a mask.
///
/// `how`: 0 blocks, 1 unblocks and 2 replaces the mask. Any other value is
/// `EINVAL`. The result is not truncated: every 64-bit signal bit is kept.
pub fn signal_mask_after(current: u64, set: u64, how: u32) -> KernelResult<u64> {
    match how {
        0 => Ok(current | set),
        1 => Ok(current & !set),
        2 => Ok(set),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Reset the signal state after a successful `execve`.
///
/// Captured handlers become `SIG_DFL` and `SIG_IGN` is preserved, as Linux
/// does. The pending mask and the `sigsuspend` bookkeeping return to zero; the
/// blocked mask is also cleared, matching the previous kernel contract.
pub fn reset_signals_for_exec() -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    let index = table.current;
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.sig_blocked = 0;
    process.sig_pending = 0;
    process.in_sigsuspend = false;
    process.sigsuspend_old_mask = 0;
    reset_actions_for_exec(index);
    Ok(())
}

/// `kill` destination: one PID or every process in a process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignalTarget {
    Pid(u64),
    Pgrp(u64),
}

impl SignalTarget {
    fn matches(self, process: &Process) -> bool {
        match self {
            Self::Pid(pid) => process.pid == pid,
            // A process-group signal belongs to the group, not to every
            // thread: queue it on the leader and let its threads share it.
            Self::Pgrp(pgid) => process.pgid == pgid && !process.is_thread,
        }
    }
}

/// Resolve a `kill`/`tkill` PID argument to a destination.
///
/// `pid > 0` names a process, `pid == 0` the caller's process group and
/// `pid < 0` the group `-pid` (Linux semantics without the `kill(-1)` special
/// case).
fn signal_target(table: &ProcessTable, pid: i64) -> Option<SignalTarget> {
    if pid > 0 {
        Some(SignalTarget::Pid(pid as u64))
    } else if pid == 0 {
        current_process(table).map(|process| SignalTarget::Pgrp(process.pgid))
    } else {
        Some(SignalTarget::Pgrp(pid.unsigned_abs()))
    }
}

pub(super) fn target_exists(table: &ProcessTable, pid: i64) -> bool {
    signal_target(table, pid).is_some_and(|target| {
        table
            .slots
            .iter()
            .flatten()
            .any(|process| target.matches(process))
    })
}

/// True when `pid` names an existing process or process group.
///
/// `pid == 0` checks the caller's process group and `pid < 0` checks the group
/// `-pid`. Used by `kill(pid, 0)`.
pub fn pid_exists(pid: i64) -> bool {
    if !INIT_OK.load(Ordering::Acquire) {
        return pid == 0 || pid == 1 || pid == -1;
    }
    let table = PROCESSES.lock();
    target_exists(&table, pid)
}

/// Queue `signal` for a PID or process group.
///
/// `signal == 0` only checks existence. A woken `Blocked` destination becomes
/// `Runnable` when it does not block the signal; `SIGKILL` can never stay
/// blocked. Returns `ESRCH` when no process matches and `EAGAIN` before the
/// process table exists.
pub fn send_signal(pid: i64, signal: u64) -> KernelResult<()> {
    if signal != 0 && !signals::valid_signal(signal) {
        return Err(KernelError::InvalidArgument);
    }
    if !INIT_OK.load(Ordering::Acquire) {
        let exists = pid == 0 || pid == 1 || pid == -1;
        return if !exists {
            Err(KernelError::Abi(Errno::ESRCH))
        } else if signal == 0 {
            Ok(())
        } else {
            Err(KernelError::WouldBlock)
        };
    }
    let mut table = PROCESSES.lock();
    send_signal_in(&mut table, pid, signal)
}

/// Sender identity captured before iterating mutable process slots.
#[derive(Clone, Copy)]
struct SignalSender {
    cred: super::cred::Credentials,
    tgid: u64,
    sid: u64,
}

fn signal_sender(table: &ProcessTable) -> Option<SignalSender> {
    current_process(table).map(|process| SignalSender {
        cred: process.cred,
        tgid: process.tgid,
        sid: process.sid,
    })
}

/// Linux `kill_ok_by_cred` plus the same-session `SIGCONT` exception.
fn can_signal(sender: Option<SignalSender>, target: &Process, signal: u64) -> bool {
    let Some(sender) = sender else {
        return false;
    };
    if sender.tgid == target.tgid {
        return true;
    }
    let target_cred = target.cred;
    if sender.cred.euid == target_cred.suid
        || sender.cred.euid == target_cred.uid
        || sender.cred.uid == target_cred.suid
        || sender.cred.uid == target_cred.uid
        || sender.cred.has_cap_effective(CAP_KILL)
    {
        return true;
    }
    signal == SIGCONT && sender.sid == target.sid
}

pub(super) fn send_signal_in(table: &mut ProcessTable, pid: i64, signal: u64) -> KernelResult<()> {
    let target = signal_target(table, pid).ok_or(KernelError::Abi(Errno::ESRCH))?;
    let sender = signal_sender(table);
    let bit = if signal == 0 {
        0
    } else {
        signals::signal_bit(signal)
    };
    let mut matched = 0usize;
    let mut authorized = alloc::vec::Vec::new();
    for (index, slot) in table.slots.iter().enumerate() {
        let Some(process) = slot.as_ref() else {
            continue;
        };
        if !target.matches(process) {
            continue;
        }
        matched += 1;
        if can_signal(sender, process, signal) {
            authorized.push(index);
        }
    }
    if matched == 0 {
        return Err(KernelError::Abi(Errno::ESRCH));
    }
    if authorized.is_empty() {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if signal == 0 {
        return Ok(());
    }
    for &index in &authorized {
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            continue;
        };
        process.sig_pending |= bit;
        if process.state == TaskState::Blocked
            && (process.sig_blocked & bit == 0 || super::pending::signal_wait_matches(index, bit))
        {
            process.state = TaskState::Runnable;
        }
    }
    let stop_signal = matches!(
        signal,
        SIGSTOP | signals::SIGTSTP | signals::SIGTTIN | signals::SIGTTOU
    );
    for index in authorized {
        if stop_signal {
            let action = action_for_slot(index, signal);
            if signals::disposition(action, signal) == Disposition::Stop {
                stop_group(table, index, signal, false);
            }
        } else if signal == SIGCONT {
            resume_group(table, index);
        } else if signal == SIGKILL {
            wake_stopped_group(table, index);
        }
    }
    Ok(())
}

/// Leader slot of the thread group containing `index`.
fn group_leader(table: &ProcessTable, index: usize) -> usize {
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return index;
    };
    let leader = process.group_leader;
    if table
        .slots
        .get(leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|candidate| candidate.tgid == process.tgid)
    {
        leader
    } else {
        index
    }
}

const fn stop_mask() -> u64 {
    signals::signal_bit(SIGSTOP)
        | signals::signal_bit(signals::SIGTSTP)
        | signals::signal_bit(signals::SIGTTIN)
        | signals::signal_bit(signals::SIGTTOU)
}

/// Park every live thread of the group containing `index`.
///
/// A currently `Running` thread cannot be parked from the sender because its
/// live frame belongs to the CPU; its pending stop signal parks it in the next
/// delivery hook. All other threads move to `Stopped` immediately. The parent
/// is notified once, without reaping anything.
fn stop_group(table: &mut ProcessTable, index: usize, signal: u64, delivery: bool) {
    let leader_index = group_leader(table, index);
    let Some(tgid) = table
        .slots
        .get(leader_index)
        .and_then(|slot| slot.as_ref())
        .map(|process| process.tgid)
    else {
        return;
    };
    let mut parent = None;
    if let Some(leader) = table
        .slots
        .get_mut(leader_index)
        .and_then(|slot| slot.as_mut())
    {
        leader.stop_signal = signal;
        leader.stop_reported = false;
        if leader.ppid != 0 {
            parent = Some((leader.ppid, leader.pid, leader.pgid));
        }
    }
    let mut stopped = false;
    for slot in table.slots.iter_mut().flatten() {
        if slot.tgid != tgid || matches!(slot.state, TaskState::Zombie | TaskState::Dead) {
            continue;
        }
        match slot.state {
            TaskState::Running if delivery => {
                slot.sig_pending &= !stop_mask();
                slot.state = TaskState::Stopped;
                stopped = true;
            }
            TaskState::Running => {
                // Keep the queued stop signal for the next delivery hook; the
                // running frame belongs to the CPU until then.
            }
            TaskState::Runnable | TaskState::Blocked | TaskState::Sleeping => {
                slot.sig_pending &= !stop_mask();
                slot.state = TaskState::Stopped;
                stopped = true;
            }
            TaskState::Stopped => {
                slot.sig_pending &= !stop_mask();
            }
            _ => {}
        }
    }
    if stopped && let Some((ppid, child_pid, child_pgid)) = parent {
        note_child_stop(table, ppid, child_pid, child_pgid);
    }
}

/// Resume every stopped thread of the group containing `index`.
fn resume_group(table: &mut ProcessTable, index: usize) {
    let leader_index = group_leader(table, index);
    let Some(tgid) = table
        .slots
        .get(leader_index)
        .and_then(|slot| slot.as_ref())
        .map(|process| process.tgid)
    else {
        return;
    };
    let mut parent = None;
    let mut resumed = false;
    for slot in table.slots.iter_mut().flatten() {
        if slot.tgid != tgid {
            continue;
        }
        slot.sig_pending &= !stop_mask();
        if slot.state == TaskState::Stopped {
            slot.state = TaskState::Runnable;
            resumed = true;
        }
    }
    if !resumed {
        return;
    }
    if let Some(leader) = table
        .slots
        .get_mut(leader_index)
        .and_then(|slot| slot.as_mut())
    {
        leader.stop_signal = 0;
        leader.continue_pending = true;
        leader.stop_reported = false;
        if leader.ppid != 0 {
            parent = Some((leader.ppid, leader.pid, leader.pgid));
        }
    }
    if let Some((ppid, child_pid, child_pgid)) = parent {
        note_child_continue(table, ppid, child_pid, child_pgid);
    }
}

/// Make a stopped group schedulable so a pending `SIGKILL` can terminate it.
fn wake_stopped_group(table: &mut ProcessTable, index: usize) {
    let leader_index = group_leader(table, index);
    let Some(tgid) = table
        .slots
        .get(leader_index)
        .and_then(|slot| slot.as_ref())
        .map(|process| process.tgid)
    else {
        return;
    };
    for slot in table.slots.iter_mut().flatten() {
        if slot.tgid == tgid && slot.state == TaskState::Stopped {
            slot.state = TaskState::Runnable;
        }
    }
}

/// `tgkill(tgid, tid, signal)`: queue a signal on one thread.
///
/// The target is the slot whose `pid` is `tid` inside the group `tgid`, which
/// is what glibc uses for `pthread_kill`. Signal 0 only checks existence.
/// Without a process table the old single-thread fallback is kept for the
/// pre-init tests and early boot.
pub fn tgkill(tgid: i64, tid: i64, signal: u64) -> KernelResult<()> {
    if signal != 0 && !signals::valid_signal(signal) {
        return Err(KernelError::InvalidArgument);
    }
    if tgid <= 0 || tid <= 0 {
        return Err(KernelError::Abi(Errno::ESRCH));
    }
    if !INIT_OK.load(Ordering::Acquire) {
        if tgid != tid {
            return Err(KernelError::Abi(Errno::ESRCH));
        }
        return send_signal(tgid, signal);
    }
    let mut table = PROCESSES.lock();
    let Some(index) = table.slots.iter().position(|slot| {
        slot.as_ref()
            .is_some_and(|process| process.pid == tid as u64 && process.tgid == tgid as u64)
    }) else {
        return Err(KernelError::Abi(Errno::ESRCH));
    };
    let sender = signal_sender(&table);
    let allowed = table
        .slots
        .get(index)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|target| can_signal(sender, target, signal));
    if !allowed {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if signal == 0 {
        return Ok(());
    }
    let bit = signals::signal_bit(signal);
    let pending = {
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            return Err(KernelError::Abi(Errno::ESRCH));
        };
        process.sig_pending |= bit;
        if process.state == TaskState::Blocked
            && (process.sig_blocked & bit == 0 || super::pending::signal_wait_matches(index, bit))
        {
            process.state = TaskState::Runnable;
        }
        process.sig_pending
    };
    let _ = pending;
    Ok(())
}

/// Queue `signal` for the console foreground process group.
///
/// Falls back to the caller when the console has no positive pgrp or the group
/// no longer exists. Used by the terminal `ISIG` path.
pub fn send_console_signal(signal: u64) -> KernelResult<()> {
    let pgrp = crate::console::console_pgrp();
    if pgrp > 0 {
        match send_signal(-i64::from(pgrp), signal) {
            Err(KernelError::Abi(Errno::ESRCH)) => {}
            result => return result,
        }
    }
    send_signal(current_pid() as i64, signal)
}

pub(super) fn process_sig_blocked(table: &ProcessTable) -> u64 {
    current_process(table).map_or(0, |process| process.sig_blocked)
}

pub(super) fn set_sig_blocked(table: &mut ProcessTable, mask: u64) -> KernelResult<()> {
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.sig_blocked = mask;
    Ok(())
}

fn signal_index(signal: u64) -> Option<usize> {
    signals::valid_signal(signal).then(|| (signal - 1) as usize)
}

pub(super) fn action_for_slot(slot: usize, signal: u64) -> SigAction {
    let Some(index) = signal_index(signal) else {
        return SigAction::default();
    };
    let slot = action_leader(slot);
    let actions = SIG_ACTIONS.lock();
    actions
        .get(slot)
        .and_then(|actions| actions.get(index))
        .copied()
        .unwrap_or_default()
}

pub(super) fn set_action_for_slot(slot: usize, signal: u64, action: SigAction) {
    let Some(index) = signal_index(signal) else {
        return;
    };
    let slot = action_leader(slot);
    let mut actions = SIG_ACTIONS.lock();
    if let Some(entry) = actions
        .get_mut(slot)
        .and_then(|actions| actions.get_mut(index))
    {
        *entry = action;
    }
}

/// Copy every action from the leader of `parent` into the leader of `child`.
pub(super) fn copy_actions_for_slot(parent: usize, child: usize) {
    if parent >= MAX_PROCESSES || child >= MAX_PROCESSES {
        return;
    }
    let parent = action_leader(parent);
    let child = action_leader(child);
    let mut actions = SIG_ACTIONS.lock();
    for signal in 0..SIGNAL_COUNT {
        actions[child][signal] = actions[parent][signal];
    }
}

/// Drop every action of the physical `slot`, returning it to `SIG_DFL`.
///
/// This deliberately does not follow the leader map: freeing a thread must not
/// erase the shared actions of the group.
pub(super) fn clear_actions_for_slot(slot: usize) {
    let mut actions = SIG_ACTIONS.lock();
    if let Some(actions) = actions.get_mut(slot) {
        *actions = [SigAction::default(); SIGNAL_COUNT];
    }
}

/// Reset captured handlers to `SIG_DFL` while preserving `SIG_IGN`.
pub(super) fn reset_actions_for_exec(slot: usize) {
    let slot = action_leader(slot);
    let mut actions = SIG_ACTIONS.lock();
    let Some(actions) = actions.get_mut(slot) else {
        return;
    };
    for action in actions.iter_mut() {
        if action.handler != SIG_IGN {
            *action = SigAction::default();
        }
    }
}

/// Drop pending signals that the action table would ignore.
fn clear_ignored_pending(slot: usize, process: &mut Process) {
    let mut candidates = process.sig_pending & !process.sig_blocked;
    while let Some(signal) = signals::lowest_signal(candidates) {
        let bit = signals::signal_bit(signal);
        candidates &= !bit;
        if signals::disposition(action_for_slot(slot, signal), signal) == Disposition::Ignore {
            process.sig_pending &= !bit;
        }
    }
}

/// Whether the running process blocks or ignores `signal`.
///
/// Job control uses this to decide between queuing a stop signal and failing
/// the operation with `EIO`/allowing the write.
pub fn signal_blocked_or_ignored(signal: u64) -> bool {
    if !INIT_OK.load(Ordering::Acquire) {
        return false;
    }
    let table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return false;
    };
    if process.sig_blocked & signals::signal_bit(signal) != 0 {
        return true;
    }
    signals::disposition(action_for_slot(index, signal), signal) == Disposition::Ignore
}

/// Whether `slot` has a signal that must interrupt a blocked syscall.
///
/// `SIGKILL` always qualifies. Other signals only count when they are pending,
/// unblocked and their action is not `SIG_IGN`, so a default-ignore `SIGCHLD`
/// reported by a child exit does not turn a satisfiable `wait4` into `EINTR`.
pub(super) fn pending_deliverable(table: &ProcessTable, slot: usize) -> bool {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return false;
    };
    if process.sig_pending & signals::signal_bit(SIGKILL) != 0 {
        return true;
    }
    let mut candidates = process.sig_pending & !process.sig_blocked;
    while let Some(signal) = signals::lowest_signal(candidates) {
        let bit = signals::signal_bit(signal);
        candidates &= !bit;
        if signals::disposition(action_for_slot(slot, signal), signal) != Disposition::Ignore {
            return true;
        }
    }
    false
}

/// Outcome of delivering the pending signals of one scheduling target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeliveryOutcome {
    /// The process keeps running (handler installed or nothing left).
    Keep,
    /// A default-terminate action or `SIGKILL` turned it into a zombie.
    Died,
    /// A stop signal parked the thread group; the scheduler must pick another
    /// runnable task without returning this frame.
    Stopped,
}

/// Deliver the pending signals of slot `index` into `frame`.
///
/// The caller must already have activated the target address space. `SIGKILL`
/// is always considered, then the lowest unblocked pending signal:
///
/// - ignored actions clear the bit and the loop continues;
/// - a real handler writes the 200-byte user frame and stays;
/// - a default-terminate action (or `SIGKILL`) marks the process `Zombie` and
///   reports [`DeliveryOutcome::Died`] so the caller picks another task.
///
/// A failed handler delivery leaves the pending bit set so a later scheduling
/// round can retry; the kernel never panics for it.
pub(super) fn deliver_pending(
    table: &mut ProcessTable,
    index: usize,
    frame: *mut InterruptFrame,
) -> DeliveryOutcome {
    loop {
        let Some((pending, blocked, in_sigsuspend, old_mask, altstack)) = table
            .slots
            .get(index)
            .and_then(|slot| slot.as_ref())
            .map(|process| {
                (
                    process.sig_pending,
                    process.sig_blocked,
                    process.in_sigsuspend,
                    process.sigsuspend_old_mask,
                    process.altstack,
                )
            })
        else {
            return DeliveryOutcome::Keep;
        };

        let force_kill = pending & signals::signal_bit(SIGKILL) != 0;
        let deliverable = pending & !blocked;
        let signal = if force_kill {
            SIGKILL
        } else {
            let Some(signal) = signals::lowest_signal(deliverable) else {
                return DeliveryOutcome::Keep;
            };
            signal
        };
        let action = action_for_slot(index, signal);
        let bit = signals::signal_bit(signal);

        match signals::disposition(action, signal) {
            Disposition::Ignore => {
                if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
                    process.sig_pending &= !bit;
                }
            }
            Disposition::Handler => {
                let restore_mask = if in_sigsuspend { old_mask } else { blocked };
                let root = table
                    .slots
                    .get(index)
                    .and_then(|slot| slot.as_ref())
                    .map_or(Frame::default(), |process| process.root);
                let alt = (!altstack.is_disabled()).then_some((altstack.sp, altstack.size));
                let delivered =
                    signals::deliver(frame, root, signal, action, blocked, restore_mask, alt);
                if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut())
                    && delivered
                {
                    process.sig_pending &= !bit;
                    process.in_sigsuspend = false;
                    process.sig_blocked = signals::sanitize_blocked(restore_mask);
                }
                return DeliveryOutcome::Keep;
            }
            Disposition::Terminate { core } => {
                terminate_slot(table, index, signal, core);
                return DeliveryOutcome::Died;
            }
            Disposition::Stop => {
                stop_group(table, index, signal, true);
                return DeliveryOutcome::Stopped;
            }
        }
    }
}
