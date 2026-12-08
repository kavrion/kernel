//! Signal state, actions and delivery for process slots.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::mem::Frame;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{self, Disposition, SIG_IGN, SIGKILL, SIGNAL_COUNT, SIGSTOP, SigAction};

use super::MAX_PROCESSES;
use super::pending::clear_pending;
use super::table::{
    INIT_OK, PROCESSES, Process, ProcessTable, SIG_ACTIONS, current_index, current_pid,
    current_process, current_process_mut,
};
use super::wait::note_child_exit;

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
            Self::Pgrp(pgid) => process.pgid == pgid,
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

pub(super) fn send_signal_in(table: &mut ProcessTable, pid: i64, signal: u64) -> KernelResult<()> {
    let target = signal_target(table, pid).ok_or(KernelError::Abi(Errno::ESRCH))?;
    let bit = if signal == 0 {
        0
    } else {
        signals::signal_bit(signal)
    };
    let mut matched = 0;
    for process in table.slots.iter_mut().flatten() {
        if !target.matches(process) {
            continue;
        }
        matched += 1;
        if signal == 0 {
            continue;
        }
        process.sig_pending |= bit;
        if process.state == TaskState::Blocked && process.sig_blocked & bit == 0 {
            process.state = TaskState::Runnable;
        }
    }
    if matched == 0 {
        Err(KernelError::Abi(Errno::ESRCH))
    } else {
        Ok(())
    }
}

/// `tgkill(tgid, tid, signal)`: one thread group, no real threads.
///
/// This kernel has one thread per process, so `tgid` and `tid` must name the
/// same existing PID. Anything else is `ESRCH`; signal 0 only checks existence.
pub fn tgkill(tgid: i64, tid: i64, signal: u64) -> KernelResult<()> {
    if signal != 0 && !signals::valid_signal(signal) {
        return Err(KernelError::InvalidArgument);
    }
    if tgid <= 0 || tid <= 0 || tgid != tid {
        return Err(KernelError::Abi(Errno::ESRCH));
    }
    send_signal(tgid, signal)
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
    let mut actions = SIG_ACTIONS.lock();
    if let Some(entry) = actions
        .get_mut(slot)
        .and_then(|actions| actions.get_mut(index))
    {
        *entry = action;
    }
}

/// Copy every action from `parent` into `child`.
pub(super) fn copy_actions_for_slot(parent: usize, child: usize) {
    if parent >= MAX_PROCESSES || child >= MAX_PROCESSES {
        return;
    }
    let mut actions = SIG_ACTIONS.lock();
    for signal in 0..SIGNAL_COUNT {
        actions[child][signal] = actions[parent][signal];
    }
}

/// Drop every action of `slot`, returning it to `SIG_DFL`.
pub(super) fn clear_actions_for_slot(slot: usize) {
    let mut actions = SIG_ACTIONS.lock();
    if let Some(actions) = actions.get_mut(slot) {
        *actions = [SigAction::default(); SIGNAL_COUNT];
    }
}

/// Reset captured handlers to `SIG_DFL` while preserving `SIG_IGN`.
pub(super) fn reset_actions_for_exec(slot: usize) {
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
}

/// Mark `index` as a signal zombie and notify its parent.
///
/// The wait status is the POSIX raw value (`signal`, plus `0x80` when the
/// default action dumps core). Actions and pending bits are cleared; the caller
/// closes the descriptor table after dropping the process lock.
fn terminate_slot(table: &mut ProcessTable, index: usize, signal: u64, core: bool) {
    let mut parent = None;
    let mut child = None;
    if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut())
        && process.state != TaskState::Zombie
    {
        process.state = TaskState::Zombie;
        process.exit_status = signals::signal_exit_status(signal, core);
        process.sig_pending = 0;
        process.sig_blocked = 0;
        process.in_sigsuspend = false;
        if process.ppid != 0 {
            parent = Some(process.ppid);
            child = Some((process.pid, process.pgid));
        }
    }
    clear_actions_for_slot(index);
    clear_pending(index);
    if let Some(parent) = parent
        && let Some((child_pid, child_pgid)) = child
    {
        note_child_exit(table, parent, child_pid, child_pgid);
    }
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
        let Some((pending, blocked, in_sigsuspend, old_mask)) = table
            .slots
            .get(index)
            .and_then(|slot| slot.as_ref())
            .map(|process| {
                (
                    process.sig_pending,
                    process.sig_blocked,
                    process.in_sigsuspend,
                    process.sigsuspend_old_mask,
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
                let delivered =
                    signals::deliver(frame, root, signal, action, blocked, restore_mask);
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
        }
    }
}
