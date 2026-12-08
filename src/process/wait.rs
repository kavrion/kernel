//! Process exit, blocking wait/reaping, pending-wait completion and SIGCHLD
//! notification.

use kernel_abi::Errno;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;
use kernel_core::console::Console;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{self, SIG_IGN, SIGCHLD, SIGCHLD_BIT, SigAction};

use super::MAX_PROCESSES;
use super::pending::{Pending, PendingOutcome, clear_pending, pending, set_pending};
use super::signal::{action_for_slot, clear_actions_for_slot, pending_deliverable};
use super::table::{PROCESSES, Process, ProcessTable, current_process};

/// `WNOHANG`: report immediately instead of blocking when children are alive.
pub const WNOHANG: i32 = 1;

/// Roots reaped by the scheduling completion path.
///
/// The completion path runs with `PROCESSES` held; the root is inactive but
/// destroying it there would put page-table work inside the scheduler. The
/// next syscall/timer hook drains this small queue outside the process lock.
static DEFERRED_REAP: SpinLock<[Option<Frame>; MAX_PROCESSES]> =
    SpinLock::new([None; MAX_PROCESSES]);

/// Result of one `wait4` attempt against the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitOutcome {
    /// A matching zombie was reaped; `status` is the raw POSIX wait status.
    Reaped { pid: u64, status: i32 },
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

/// Mark `SIGCHLD` pending on the parent `ppid` and wake it if possible.
///
/// Besides the signal, a parent blocked in `wait4` is woken when its
/// [`Pending::Wait`] matches the exited child (exact PID, `-1`, or process
/// group). The zombie is never reaped here; `wait4`/completion do that.
pub(super) fn note_child_exit(
    table: &mut ProcessTable,
    ppid: u64,
    child_pid: u64,
    child_pgid: u64,
) {
    for (index, slot) in table.slots.iter_mut().enumerate() {
        let Some(process) = slot.as_mut() else {
            continue;
        };
        if process.pid != ppid {
            continue;
        }
        process.sig_pending |= SIGCHLD_BIT;
        let action = action_for_slot(index, SIGCHLD);
        let signalled = wake_for_sigchld(process, action);
        if !signalled
            && process.state == TaskState::Blocked
            && pending_wait_matches(index, process.pgid, child_pid, child_pgid)
        {
            process.state = TaskState::Runnable;
        }
        return;
    }
}

/// True when the pending `wait4` of `slot` accepts this exited child.
fn pending_wait_matches(slot: usize, parent_pgid: u64, child_pid: u64, child_pgid: u64) -> bool {
    match pending(slot) {
        Some(Pending::Wait { pid, .. }) => {
            wait_pid_matches(pid, parent_pgid, child_pid, child_pgid)
        }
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

/// Mark the current process as a zombie and record its raw wait status.
///
/// The stored status is the POSIX encoding `(status & 0xff) << 8`, so `wait4`
/// can return it verbatim. PID 1 reports its user status on the console
/// exactly once. The parent (by PPID) gets `SIGCHLD` pending and, when its
/// pending `wait4` matches, is woken; the zombie is not reaped here, `wait4`
/// does that. The syscall exit hook performs the actual switch.
pub fn exit(status: i32) -> i32 {
    let mut table = PROCESSES.lock();
    let index = table.current;
    let mut report = false;
    let mut child = None;

    if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut())
        && process.state != TaskState::Zombie
    {
        report = process.pid == 1;
        process.state = TaskState::Zombie;
        process.exit_status = signals::exit_status_from_code(status);
        process.sig_pending = 0;
        process.sig_blocked = 0;
        process.in_sigsuspend = false;
        if process.ppid != 0 {
            child = Some((process.ppid, process.pid, process.pgid));
        }
    }
    if let Some((parent, child_pid, child_pgid)) = child {
        note_child_exit(&mut table, parent, child_pid, child_pgid);
    }
    clear_pending(index);
    clear_actions_for_slot(index);
    drop(table);

    // A zombie owns no descriptors. This drops console and file references
    // after the process lock is released; a reaped slot starts empty.
    crate::vfs::fd_close_all(index);
    if report {
        write_exit_status(status);
    }
    0
}

fn write_exit_status(status: i32) {
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: userland exit status=");
    let status = status as i64;
    if status < 0 {
        console.write_str("-");
        crate::console::write_u64(status.unsigned_abs());
    } else {
        crate::console::write_u64(status as u64);
    }
    console.write_str("\n");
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
        Ok(WaitOutcome::Reaped { pid, status }) => {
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
fn release_reaped(reaped: Option<Frame>) {
    if let Some(root) = reaped {
        crate::init::destroy_address_space(root);
    }
}

/// Queue a root reaped under the process lock for destruction by the next
/// scheduling hook.
fn defer_reaped(reaped: Option<Frame>) {
    let Some(root) = reaped else {
        return;
    };
    let mut queue = DEFERRED_REAP.lock();
    if let Some(slot) = queue.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(root);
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
    let mut pending = [None; MAX_PROCESSES];
    {
        let mut queue = DEFERRED_REAP.lock();
        core::mem::swap(&mut *queue, &mut pending);
    }
    for root in pending.into_iter().flatten() {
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
    let parent = current_process(table).map_or(0, |process| process.pid);

    if let Some((child, status)) = wait_child_root(&mut table.slots, parent, pid, reaped)? {
        return Ok(WaitOutcome::Reaped { pid: child, status });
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
    _options: i32,
) -> PendingOutcome {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return PendingOutcome::Ready;
    };
    let parent = process.pid;
    let root = process.root;
    if !status_writable_for(root, status_ptr) {
        set_frame_result(frame, Errno::EFAULT.as_i64());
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
fn cancel_wait_for_signal(table: &ProcessTable, slot: usize, frame: *mut InterruptFrame) -> bool {
    if !pending_deliverable(table, slot) {
        return false;
    }
    set_frame_result(frame, Errno::EINTR.as_i64());
    true
}

fn set_slot_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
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
        || kernel_core::user_space::validate_user_range(
            &kernel_core::paging::IdentityPageMemory,
            root,
            status_ptr,
            4,
            kernel_core::user_space::UserAccess::Write,
        )
        .is_ok()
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

/// Reap a child of the current process.
///
/// `pid == -1` matches any child, a positive `pid` matches that child, `0`
/// matches the caller's process group and negative values below `-1` match the
/// process group `-pid`. A zombie is reaped and returned; live children return
/// `Ok(None)`; no matching children return `ECHILD`.
#[cfg(test)]
pub(super) fn wait_child(
    slots: &mut [Option<Process>; MAX_PROCESSES],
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
    slots: &mut [Option<Process>; MAX_PROCESSES],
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
    slots: &mut [Option<Process>; MAX_PROCESSES],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    reaped_root: &mut Option<Frame>,
) -> KernelResult<Option<(u64, i32)>> {
    let mut live = false;
    for (index, slot) in slots.iter_mut().enumerate() {
        let Some(process) = slot.as_mut() else {
            continue;
        };
        if process.ppid != parent || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if process.state == TaskState::Zombie {
            let reaped = (process.pid, process.exit_status);
            *reaped_root = Some(process.root);
            *slot = None;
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
mod tests {
    use super::*;
    use crate::process::DEFAULT_UMASK;
    use crate::process::RobustList;
    use crate::process::pending::{PENDING_TEST_LOCK, has_pending, take_pending};
    use crate::process::table::{Cwd, INIT, Process, ProcessTable, process_ids};
    use crate::sched::NICE_0_LOAD;
    use crate::signals::{SIGKILL, SIGTERM, signal_bit};
    use crate::user::USER_STACK_BOTTOM;
    use kernel_core::fpu;
    use kernel_core::mem::Frame;
    use kernel_core::task::TaskState;

    fn fake_process(pid: u64, ppid: u64, state: TaskState, exit_status: i32) -> Process {
        Process {
            pid,
            ppid,
            pgid: pid,
            sid: pid,
            state,
            root: Frame::from_number(0x100 + pid),
            kstack_top: 0x8000,
            user: InterruptFrame::zeroed(),
            fs_base: 0x1000 * pid,
            fpu: fpu::default_state(),
            vruntime: 0,
            weight: NICE_0_LOAD,
            brk: 0x0060_0000,
            mmap_base: USER_STACK_BOTTOM,
            cwd: Cwd::root(),
            sig_blocked: 0,
            sig_pending: 0,
            in_sigsuspend: false,
            sigsuspend_old_mask: 0,
            umask: DEFAULT_UMASK,
            robust_list: RobustList::EMPTY,
            exit_status,
        }
    }

    fn block_parent(table: &mut ProcessTable, pid: i64, status_ptr: u64) {
        table.current = 0;
        if let Some(parent) = table.slots[0].as_mut() {
            parent.state = TaskState::Blocked;
        }
        assert!(set_pending(
            0,
            Pending::Wait {
                status_ptr,
                pid,
                options: 0,
            }
        ));
    }

    fn clean_pending() {
        for slot in 0..MAX_PROCESSES {
            clear_pending(slot);
        }
    }

    #[test]
    fn wait_in_reaps_and_reports_the_raw_status() {
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 7 << 8));
        table.current = 0;

        assert_eq!(
            wait_in(&mut table, -1, 0, 0, &mut None),
            Ok(WaitOutcome::Reaped {
                pid: 2,
                status: 7 << 8
            })
        );
        assert!(table.slots[1].is_none());
    }

    #[test]
    fn wait_in_wnohang_reports_live_children() {
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
        table.current = 0;

        assert_eq!(
            wait_in(&mut table, -1, 0, WNOHANG, &mut None),
            Ok(WaitOutcome::Running)
        );
        assert_eq!(
            wait_in(&mut table, 2, 0, WNOHANG, &mut None),
            Ok(WaitOutcome::Running)
        );
        assert_eq!(
            wait_in(&mut table, 3, 0, WNOHANG, &mut None),
            Err(KernelError::Abi(Errno::ECHILD))
        );
        assert!(table.slots[1].is_some());
    }

    #[test]
    fn wait_in_without_children_is_echild() {
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
        table.current = 0;

        assert_eq!(
            wait_in(&mut table, -1, 0, 0, &mut None),
            Err(KernelError::Abi(Errno::ECHILD))
        );
    }

    #[test]
    fn wait_in_blocks_and_stores_pending() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
        table.current = 0;

        assert_eq!(
            wait_in(&mut table, 2, 0, 0, &mut None),
            Ok(WaitOutcome::Blocked)
        );
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Blocked)
        );
        assert_eq!(
            take_pending(0),
            Some(Pending::Wait {
                status_ptr: 0,
                pid: 2,
                options: 0
            })
        );
        clean_pending();
    }

    #[test]
    fn wait_in_matches_process_groups() {
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 1 << 8));
        table.slots[2] = Some(fake_process(3, 1, TaskState::Zombie, 2 << 8));
        table.current = 0;
        if let Some(parent) = table.slots[0].as_mut() {
            parent.pgid = 1;
        }
        if let Some(child) = table.slots[1].as_mut() {
            child.pgid = 1;
        }
        if let Some(child) = table.slots[2].as_mut() {
            child.pgid = 2;
        }

        // pid == 0 uses the caller pgrp (1) and reaps only PID 2.
        assert_eq!(
            wait_in(&mut table, 0, 0, 0, &mut None),
            Ok(WaitOutcome::Reaped {
                pid: 2,
                status: 1 << 8
            })
        );
        // pid < -1 uses group -pid (2) and reaps PID 3.
        assert_eq!(
            wait_in(&mut table, -2, 0, 0, &mut None),
            Ok(WaitOutcome::Reaped {
                pid: 3,
                status: 2 << 8
            })
        );
    }

    #[test]
    fn child_exit_wakes_a_waiting_parent_only_on_match() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 3));
        block_parent(&mut table, 3, 0);

        // PID 2 exits but the parent waits for PID 3: no wake-up.
        note_child_exit(&mut table, 1, 2, 2);
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Blocked)
        );
        assert!(has_pending(0));

        // PID 3 exits: the pending wait matches and the parent is runnable.
        table.slots[2] = Some(fake_process(3, 1, TaskState::Zombie, 4));
        note_child_exit(&mut table, 1, 3, 3);
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Runnable)
        );
        assert!(has_pending(0));
        clean_pending();
    }

    #[test]
    fn complete_wait_reaps_and_sets_the_frame_result() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 5 << 8));
        table.current = 0;
        block_parent(&mut table, -1, 0);
        let mut frame = InterruptFrame::zeroed();

        assert_eq!(
            super::super::pending::complete_pending(&mut table, 0, &mut frame),
            PendingOutcome::Ready
        );
        assert_eq!(frame.rax, 2);
        assert!(table.slots[1].is_none());
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Running)
        );
        assert!(!has_pending(0));
    }

    #[test]
    fn complete_wait_spurious_wakeup_blocks_again() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Runnable, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
        table.current = 0;
        block_parent(&mut table, 2, 0);
        let mut frame = InterruptFrame::zeroed();

        assert_eq!(
            super::super::pending::complete_pending(&mut table, 0, &mut frame),
            PendingOutcome::Blocked
        );
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Blocked)
        );
        assert_eq!(
            take_pending(0),
            Some(Pending::Wait {
                status_ptr: 0,
                pid: 2,
                options: 0
            })
        );
        assert_eq!(frame.rax, 0);
        clean_pending();
    }

    #[test]
    fn invalid_status_pointer_fails_without_reaping() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 9 << 8));
        table.current = 0;
        block_parent(&mut table, -1, 1);
        let mut frame = InterruptFrame::zeroed();

        assert_eq!(
            super::super::pending::complete_pending(&mut table, 0, &mut frame),
            PendingOutcome::Ready
        );
        assert_eq!(frame.rax as i64, Errno::EFAULT.as_i64());
        assert!(table.slots[1].is_some());
        assert!(!has_pending(0));
        clean_pending();
    }

    #[test]
    fn a_deliverable_signal_cancels_the_wait_with_eintr() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
        table.current = 0;
        block_parent(&mut table, -1, 0);
        if let Some(parent) = table.slots[0].as_mut() {
            parent.sig_pending = signal_bit(SIGTERM);
        }
        let mut frame = InterruptFrame::zeroed();

        assert_eq!(
            super::super::pending::complete_pending(&mut table, 0, &mut frame),
            PendingOutcome::Ready
        );
        assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
        assert!(!has_pending(0));
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Running)
        );
        clean_pending();
    }

    #[test]
    fn sigkill_cancels_the_wait_and_termination_clears_pending() {
        let _guard = PENDING_TEST_LOCK.lock();
        clean_pending();
        let mut table = ProcessTable::new();
        table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
        table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
        table.current = 0;
        block_parent(&mut table, -1, 0);
        if let Some(parent) = table.slots[0].as_mut() {
            parent.sig_pending = signal_bit(SIGKILL);
        }
        let mut frame = InterruptFrame::zeroed();

        assert_eq!(
            super::super::pending::complete_pending(&mut table, 0, &mut frame),
            PendingOutcome::Ready
        );
        assert_eq!(frame.rax as i64, Errno::EINTR.as_i64());
        assert_eq!(
            super::super::signal::deliver_pending(&mut table, 0, &mut frame),
            super::super::signal::DeliveryOutcome::Died
        );
        assert_eq!(
            table.slots[0].as_ref().map(|process| process.state),
            Some(TaskState::Zombie)
        );
        assert!(!has_pending(0));
        clean_pending();
    }

    #[test]
    fn status_pointer_helpers_accept_null_and_reject_outside_the_window() {
        assert!(wait_status_writable(0));
        assert!(wait_status_writable(USER_STACK_BOTTOM - 4));
        assert!(!wait_status_writable(1));
        assert!(!wait_status_writable(u64::MAX - 3));
        assert!(write_wait_status(0, 7));
        assert!(!write_wait_status(1, 7));
    }

    #[test]
    fn wait4_without_a_table_reports_echild_but_bad_status_first() {
        assert!(!INIT.is_completed());
        assert_eq!(wait4(-1, 0, 0), Err(KernelError::Abi(Errno::ECHILD)));
        assert_eq!(wait4(-1, 1, 0), Err(KernelError::Abi(Errno::EFAULT)));
        assert_eq!(process_ids(&ProcessTable::new()), (1, 0));
    }
}
