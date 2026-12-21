//! Process and thread-group exit paths.
//!
//! `exit` terminates one scheduling slot: a thread frees only its slot, while
//! a process leader becomes a zombie for `wait4`. `exit_group` terminates every
//! slot of the group, leaves the leader as a zombie and releases the shared
//! root only after the scheduler switched away from it.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::console::Console;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;

use crate::signals;

use super::MAX_PROCESSES;
use super::pending::clear_pending;
use super::signal::{clear_actions_for_slot, reset_action_leader, set_action_leader};
use super::table::{PROCESSES, ProcessTable};
use super::wait::{note_child_exit, parent_auto_reaps};

/// Reparent surviving children of `from_tgid` to PID 1.
///
/// Linux reparents orphans to init when their parent exits so PID 1 can reap
/// them. Already-dead children are reported to PID 1 through the regular
/// `SIGCHLD` path so its wait loop (or signalfd) sees the zombie.
fn reparent_children(table: &mut ProcessTable, from_tgid: u64) {
    if from_tgid == 0 || from_tgid == 1 {
        return;
    }
    let init_alive = table
        .slots
        .first()
        .and_then(|slot| slot.as_ref())
        .is_some_and(|process| process.pid == 1 && process.state != TaskState::Zombie);
    if !init_alive {
        return;
    }
    // Walk the parent chain to the nearest living subreaper, falling back to
    // PID 1. Self-reparenting loops are bounded by the chain depth check.
    let mut new_parent = 1u64;
    let mut ancestor = table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == from_tgid)
        .map_or(1, |process| process.ppid);
    for _ in 0..64 {
        if ancestor == 0 || ancestor == 1 {
            break;
        }
        let Some(process) = table
            .slots
            .iter()
            .flatten()
            .find(|process| process.pid == ancestor)
        else {
            break;
        };
        if process.state != TaskState::Zombie && crate::syscall::is_subreaper_pid(ancestor) {
            new_parent = ancestor;
            break;
        }
        let next = process.ppid;
        if next == ancestor {
            break;
        }
        ancestor = next;
    }
    for index in 0..MAX_PROCESSES {
        let (is_zombie, child_pid, child_pgid, pdeathsig) = {
            let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
                continue;
            };
            if process.ppid != from_tgid {
                continue;
            }
            let pdeathsig = crate::syscall::pdeathsig_for_pid(process.pid);
            process.ppid = new_parent;
            (
                process.state == TaskState::Zombie,
                process.pid,
                process.pgid,
                pdeathsig,
            )
        };
        if pdeathsig != 0
            && !is_zombie
            && let Ok(target) = i64::try_from(child_pid)
        {
            let _ = super::signal::send_signal_in(table, target, pdeathsig);
        }
        if is_zombie {
            note_child_exit(table, new_parent, child_pid, child_pgid);
        }
    }
}

/// Drop a dead group leader's slot when its parent ignores `SIGCHLD`.
///
/// The caller has already captured the root page-table frame and any user
/// cleanup pointers; queuing the root for destruction is left to the caller
/// because the exiting task may still be running on that address space.
fn discard_slot(table: &mut ProcessTable, index: usize, release_stack: bool) {
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return;
    };
    let session_leader = process.pid == process.sid;
    table.slots[index] = None;
    if release_stack {
        super::table::release_kernel_stack(index);
    }
    crate::vfs::namespace_forget(index);
    super::uts::forget(index);
    crate::process::seccomp_reset(index);
    if session_leader {
        super::tty::clear_slot(index);
    }
    clear_pending(index);
    clear_actions_for_slot(index);
    super::signal::reset_action_leader(index);
    super::vma::reset_slot(index);
}

/// Roots queued by `exit_group` while the caller is still using them.
///
/// The exiting thread runs on its old CR3 until the syscall exit hook selects
/// another task. Destroying the root under `PROCESSES` would free the active
/// page tables, so the root is queued and released after `activate_target`
/// switched away. Overflow leaks instead of freeing an active root.
static DEFERRED_ACTIVE_REAP: SpinLock<[Option<Frame>; MAX_PROCESSES]> =
    SpinLock::new([None; MAX_PROCESSES]);

/// Descriptor tables of auto-reaped slots queued for closing after the lock.
///
/// `terminate_slot` runs with `PROCESSES` held; dropping descriptors there
/// could re-enter `PROCESSES` when a pipe's last reference wakes waiters. The
/// scheduler hook drains this set once the process lock is released.
static DEFERRED_FD_CLOSE: SpinLock<[bool; MAX_PROCESSES]> = SpinLock::new([false; MAX_PROCESSES]);

/// Set whenever [`DEFERRED_FD_CLOSE`] has a queued slot, so the scheduling
/// hooks skip the queue copy when nothing was terminated.
static DEFERRED_FD_CLOSE_PENDING: AtomicBool = AtomicBool::new(false);

fn defer_fd_close(slot: usize) {
    if slot < MAX_PROCESSES {
        DEFERRED_FD_CLOSE.lock()[slot] = true;
        DEFERRED_FD_CLOSE_PENDING.store(true, Ordering::Release);
    }
}

/// Close descriptor tables queued by auto-reaped signal terminations.
///
/// Must run without holding `PROCESSES`; the scheduling hooks do this at entry.
pub(super) fn drain_deferred_fd_close() {
    if !DEFERRED_FD_CLOSE_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    loop {
        let slot = {
            let mut queue = DEFERRED_FD_CLOSE.lock();
            let mut found = None;
            for (slot, queued) in queue.iter_mut().enumerate() {
                if *queued {
                    *queued = false;
                    found = Some(slot);
                    break;
                }
            }
            found
        };
        let Some(slot) = slot else {
            break;
        };
        crate::vfs::fd_close_all(slot);
    }
}

/// Notification produced when the last thread of a group finalises the leader.
struct GroupExit {
    parent: Option<(u64, u64, u64)>,
    report: bool,
}

/// Mark the calling slot as a zombie or free it as a thread.
///
/// A thread (`is_thread`) releases only its own slot: shared descriptors,
/// address space and signal actions stay with the group leader, and no
/// `SIGCHLD` is sent. When the last thread of a group exits, the leader is
/// marked zombie and its parent is notified, so `wait4` can reap the process.
/// A group leader that exits while other threads are still alive stays as a
/// zombie (the Linux slot-leader model) and finalisation happens when the last
/// thread exits.
///
/// The stored status is the POSIX encoding `(status & 0xff) << 8`, so `wait4`
/// can return it verbatim. PID 1 reports its user status on the console
/// exactly once. The syscall exit hook performs the actual switch.
pub fn exit(status: i32) -> i32 {
    let mut table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return 0;
    };
    if process.state == TaskState::Zombie {
        return 0;
    }
    let tgid = process.tgid;
    let pid = process.pid;
    let ppid = process.ppid;
    let pgid = process.pgid;
    let is_thread = process.is_thread;
    let session_leader = pid == process.sid;
    let clear_tid = process.clear_child_tid;
    let root = process.root;
    let leader_index = if table
        .slots
        .get(process.group_leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|leader| leader.tgid == tgid)
    {
        process.group_leader
    } else {
        index
    };
    let live_others = table.slots.iter().enumerate().any(|(other, slot)| {
        other != index
            && slot
                .as_ref()
                .is_some_and(|process| process.tgid == tgid && process.state != TaskState::Zombie)
    });

    let mut report = false;
    let mut child = None;
    let mut close_slot = None;
    let mut defer_root = false;

    if is_thread || live_others {
        if is_thread {
            // Free the calling slot; the leader still owns every shared
            // resource. Clearing its action slot cannot erase the group's
            // actions because clear_actions_for_slot is deliberately physical.
            table.slots[index] = None;
            crate::vfs::namespace_forget(index);
            super::uts::forget(index);
            crate::process::seccomp_reset(index);
            clear_pending(index);
            clear_actions_for_slot(index);
            super::signal::reset_action_leader(index);
            super::vma::reset_slot(index);
        } else {
            // The leader exits while threads remain. Keep the slot (and its
            // root, descriptors and actions) so the group can finish later.
            if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
                process.state = TaskState::Zombie;
                process.exit_status = signals::exit_status_from_code(status);
                process.sig_pending = 0;
                process.sig_blocked = 0;
                process.in_sigsuspend = false;
            }
            clear_pending(index);
        }
        if is_thread && !live_others {
            if let Some(group) = finalize_group(&mut table, leader_index, status) {
                child = group.parent;
                report = group.report;
                if let Some((parent_ppid, _, _)) = child
                    && parent_auto_reaps(&table, parent_ppid)
                {
                    discard_slot(&mut table, leader_index, leader_index != index);
                    defer_root = true;
                }
            }
            close_slot = Some(leader_index);
        }
    } else {
        // Last (or only) slot of the group: the ordinary process exit path.
        let auto_reap = ppid != 0 && parent_auto_reaps(&table, ppid);
        if auto_reap {
            child = Some((ppid, pid, pgid));
            discard_slot(&mut table, index, false);
            defer_root = true;
        } else {
            if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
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
            clear_pending(index);
            clear_actions_for_slot(index);
            super::signal::reset_action_leader(index);
        }
        close_slot = Some(index);
    }

    if session_leader {
        super::tty::clear_slot(index);
    }
    if let Some((parent, child_pid, child_pgid)) = child {
        note_child_exit(&mut table, parent, child_pid, child_pgid);
    }
    if !live_others {
        reparent_children(&mut table, tgid);
    }
    drop(table);

    // Threads never own descriptors; the last slot of a group closes them once.
    if let Some(slot) = close_slot {
        crate::vfs::fd_close_all(slot);
    }
    clear_child_tid(root, tgid, clear_tid);
    if defer_root && root.start().get() != 0 {
        defer_active_reaped(root);
    }
    if report {
        write_exit_status(status);
    }
    0
}

/// Terminate every slot of the calling thread group.
///
/// The leader is left as a zombie for `wait4`; every other slot is freed after
/// clearing its pending operation and private signal storage. Descriptors are
/// closed once and each stored `clear_child_tid` is zeroed and woken. The root
/// page table is detached from the zombie leader and released exactly once by
/// the scheduler after it switches to another address space; freeing it while
/// the caller still executes on it would corrupt the kernel.
pub fn exit_group(status: i32) -> i32 {
    let mut table = PROCESSES.lock();
    let index = table.current;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return 0;
    };
    if process.state == TaskState::Zombie {
        return 0;
    }
    let tgid = process.tgid;
    let session_leader = process.pid == process.sid;
    let leader_index = if table
        .slots
        .get(process.group_leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|leader| leader.tgid == tgid)
    {
        process.group_leader
    } else {
        index
    };
    let root = table
        .slots
        .get(leader_index)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let mut cleared = alloc::vec::Vec::new();

    for (slot_index, slot) in table.slots.iter_mut().enumerate() {
        let Some(group_member) = slot.as_mut() else {
            continue;
        };
        if group_member.tgid != tgid {
            continue;
        }
        if group_member.clear_child_tid != 0 && cleared.try_reserve(1).is_ok() {
            cleared.push(group_member.clear_child_tid);
        }
        if slot_index == leader_index {
            group_member.is_thread = false;
            group_member.group_leader = leader_index;
            // The root is released after the scheduler leaves this address
            // space; `wait4` sees a zero root and does not free it again.
            group_member.root = Frame::default();
            group_member.state = TaskState::Zombie;
            group_member.exit_status = signals::exit_status_from_code(status);
            group_member.sig_pending = 0;
            group_member.sig_blocked = 0;
            group_member.in_sigsuspend = false;
        } else {
            *slot = None;
            if slot_index != index {
                super::table::release_kernel_stack(slot_index);
            }
            crate::vfs::namespace_forget(slot_index);
            super::uts::forget(slot_index);
            crate::process::seccomp_reset(slot_index);
            clear_pending(slot_index);
            clear_actions_for_slot(slot_index);
            super::signal::reset_action_leader(slot_index);
            super::vma::reset_slot(slot_index);
        }
    }

    let mut report = false;
    let mut child = None;
    if let Some(leader) = table.slots.get(leader_index).and_then(|slot| slot.as_ref()) {
        report = leader.pid == 1;
        if leader.ppid != 0 {
            child = Some((leader.ppid, leader.pid, leader.pgid));
        }
    }
    clear_pending(leader_index);
    clear_actions_for_slot(leader_index);
    set_action_leader(leader_index, leader_index);
    if session_leader {
        super::tty::clear_slot(leader_index);
    }
    let mut auto_reap = false;
    if let Some((parent, child_pid, child_pgid)) = child {
        auto_reap = parent_auto_reaps(&table, parent);
        note_child_exit(&mut table, parent, child_pid, child_pgid);
    }
    if auto_reap {
        discard_slot(&mut table, leader_index, leader_index != index);
    }
    reparent_children(&mut table, tgid);
    drop(table);

    for address in cleared.into_iter().filter(|address| *address != 0) {
        clear_child_tid(root, tgid, address);
    }
    if root.start().get() != 0 {
        defer_active_reaped(root);
    }
    crate::vfs::fd_close_all(leader_index);
    crate::fd::record_release_process(tgid);
    if report {
        write_exit_status(status);
    }
    0
}

/// Mark the group leader zombie and report the parent notification.
///
/// The leader may already have exited while its threads were running; in that
/// case its own exit status is preserved. The parent tuple is
/// `(ppid, pid, pgid)`.
fn finalize_group(table: &mut ProcessTable, leader_index: usize, status: i32) -> Option<GroupExit> {
    let leader = table
        .slots
        .get_mut(leader_index)
        .and_then(|slot| slot.as_mut())?;
    leader.is_thread = false;
    leader.group_leader = leader_index;
    if leader.state != TaskState::Zombie {
        leader.state = TaskState::Zombie;
        leader.exit_status = signals::exit_status_from_code(status);
        leader.sig_pending = 0;
        leader.sig_blocked = 0;
        leader.in_sigsuspend = false;
    }
    let report = leader.pid == 1;
    let parent = (leader.ppid != 0).then_some((leader.ppid, leader.pid, leader.pgid));
    clear_pending(leader_index);
    clear_actions_for_slot(leader_index);
    super::signal::reset_action_leader(leader_index);
    Some(GroupExit { parent, report })
}

/// Zero the user `clear_child_tid` cell and wake its futex.
///
/// The address is per thread and the write happens with the leader root, which
/// is the active address space of every thread in the group. A failed write is
/// ignored: exit must never fail.
fn clear_child_tid(root: Frame, tgid: u64, address: u64) {
    if address == 0 {
        return;
    }
    let zero = 0u32.to_le_bytes();
    if crate::process::fault_in_user_range_try(root, address, 4, true)
        && kernel_core::user_space::write_user_bytes(
            &kernel_core::paging::IdentityPageMemory,
            root,
            address,
            &zero,
        )
        .is_ok()
    {
        super::futex::wake_futex_in_tgid(tgid, address, 1);
    }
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

/// Mark `index` as a signal zombie and notify its parent.
///
/// The wait status is the POSIX raw value (`signal`, plus `0x80` when the
/// default action dumps core). Actions and pending bits are cleared; the caller
/// closes the descriptor table after dropping the process lock.
pub(super) fn terminate_slot(table: &mut ProcessTable, index: usize, signal: u64, core: bool) {
    let mut parent = None;
    let mut child = None;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return;
    };
    if process.state == TaskState::Zombie {
        return;
    }
    let is_thread = process.is_thread;
    let tgid = process.tgid;
    let session_leader = process.pid == process.sid;
    let root = process.root;
    let leader_index = if table
        .slots
        .get(process.group_leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|leader| leader.tgid == tgid)
    {
        process.group_leader
    } else {
        index
    };
    let live_others = table.slots.iter().enumerate().any(|(other, slot)| {
        other != index
            && slot
                .as_ref()
                .is_some_and(|process| process.tgid == tgid && process.state != TaskState::Zombie)
    });

    let mut free_thread = false;
    let mut keep_shared = false;
    let mut zombie_slot = None;
    if is_thread {
        // A thread never owns the shared descriptors or address space: free
        // only its slot and leave the leader untouched.
        table.slots[index] = None;
        crate::vfs::namespace_forget(index);
        super::uts::forget(index);
        crate::process::seccomp_reset(index);
        free_thread = true;
    } else if live_others {
        // The leader died while threads remain. Keep the slot as a zombie so
        // the group can share its root and descriptors until the last thread
        // exits; final notification happens then.
        if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
            process.state = TaskState::Zombie;
            process.exit_status = signals::signal_exit_status(signal, core);
            process.sig_pending = 0;
            process.sig_blocked = 0;
            process.in_sigsuspend = false;
        }
        keep_shared = true;
    } else if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
        process.state = TaskState::Zombie;
        process.exit_status = signals::signal_exit_status(signal, core);
        process.sig_pending = 0;
        process.sig_blocked = 0;
        process.in_sigsuspend = false;
        if process.ppid != 0 {
            parent = Some(process.ppid);
            child = Some((process.pid, process.pgid));
        }
        zombie_slot = Some(index);
    }

    if free_thread && !live_others {
        // Last thread killed by a signal: the group becomes a zombie and its
        // parent must be notified now. Descriptors are closed by the scheduler
        // after this lock is released.
        if let Some(leader) = table
            .slots
            .get_mut(leader_index)
            .and_then(|slot| slot.as_mut())
        {
            leader.is_thread = false;
            leader.group_leader = leader_index;
            if leader.state != TaskState::Zombie {
                leader.state = TaskState::Zombie;
                leader.exit_status = signals::signal_exit_status(signal, core);
                leader.sig_pending = 0;
                leader.sig_blocked = 0;
                leader.in_sigsuspend = false;
            }
            if leader.ppid != 0 {
                parent = Some(leader.ppid);
                child = Some((leader.pid, leader.pgid));
            }
        }
        clear_pending(leader_index);
        clear_actions_for_slot(leader_index);
        reset_action_leader(leader_index);
        zombie_slot = Some(leader_index);
    }

    if free_thread {
        reset_action_leader(index);
        super::vma::reset_slot(index);
    }
    if !keep_shared {
        clear_actions_for_slot(index);
    }
    clear_pending(index);
    if session_leader {
        super::tty::clear_slot(index);
    }
    if let Some(parent) = parent
        && let Some((child_pid, child_pgid)) = child
    {
        note_child_exit(table, parent, child_pid, child_pgid);
    }
    if !live_others {
        reparent_children(table, tgid);
    }
    if let Some(slot) = zombie_slot
        && parent.is_some_and(|ppid| parent_auto_reaps(table, ppid))
    {
        discard_slot(table, slot, slot != index);
        if root.start().get() != 0 {
            defer_active_reaped(root);
        }
        defer_fd_close(slot);
    }
}

/// Queue a root whose page tables are still active until the next switch.
fn defer_active_reaped(root: Frame) {
    let mut queue = DEFERRED_ACTIVE_REAP.lock();
    if let Some(slot) = queue.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(root);
    }
    // A full queue leaks the root instead of freeing the active address space.
}

/// Destroy roots queued by [`defer_active_reaped`].
///
/// Must only run after `activate_target` switched away from the exiting
/// address space; the scheduler calls it just before returning to ring 3.
pub(super) fn drain_deferred_active_reap() {
    loop {
        let root = {
            let mut queue = DEFERRED_ACTIVE_REAP.lock();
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
        super::mm::destroy_address_space_cow(root);
    }
}
