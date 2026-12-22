//! Thread-group cleanup for `execve`.
//!
//! Linux terminates every other thread of the group on a successful `execve`
//! and lets a non-leader caller take over the group leader identity and its
//! shared resources. The kernel's descriptors, VMAs, signal actions and
//! namespaces are keyed by the leader slot, so a non-leader caller is moved
//! into that slot instead of migrating each table.

use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use super::MAX_PROCESSES;
use super::signal::{clear_actions_for_slot, reset_action_leader};
use super::table::{PROCESSES, move_kernel_stack, release_kernel_stack, resource_index};

fn forget_thread_slot(slot: usize) {
    release_kernel_stack(slot);
    crate::vfs::namespace_forget(slot);
    super::uts::forget(slot);
    super::seccomp_reset(slot);
    super::clear_pending(slot);
    clear_actions_for_slot(slot);
    reset_action_leader(slot);
    super::vma::reset_slot(slot);
}

/// Terminate sibling threads and promote a non-leader caller to its leader.
///
/// Called by `execve` after the new image is ready and before the address
/// space is committed, while `MEM_LOCK` serializes address-space changes.
pub(crate) fn prepare_exec_threads() -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let current = table.current;
    let Some(caller) = table.slots.get(current).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    let tgid = caller.tgid;
    let leader = resource_index(&table).ok_or(KernelError::WouldBlock)?;
    let kstack_top = caller.kstack_top;
    let user = caller.user;
    let fs_base = caller.fs_base;
    let caller_root = caller.root;
    let caller_cred = caller.cred;

    // Remove every sibling thread except the leader slot and the caller.
    for slot in 0..MAX_PROCESSES {
        if slot == current || (current != leader && slot == leader) {
            continue;
        }
        let sibling = table
            .slots
            .get(slot)
            .and_then(|entry| entry.as_ref())
            .is_some_and(|process| process.tgid == tgid && process.is_thread);
        if !sibling {
            continue;
        }
        table.slots[slot] = None;
        forget_thread_slot(slot);
    }

    if current != leader {
        let Some(_) = table.slots.get(leader).and_then(|slot| slot.as_ref()) else {
            return Err(KernelError::WouldBlock);
        };
        move_kernel_stack(current, leader);
        let Some(leader_process) = table.slots.get_mut(leader).and_then(|slot| slot.as_mut())
        else {
            return Err(KernelError::WouldBlock);
        };
        leader_process.state = TaskState::Running;
        leader_process.is_thread = false;
        leader_process.group_leader = leader;
        leader_process.root = caller_root;
        leader_process.kstack_top = kstack_top;
        leader_process.user = user;
        leader_process.fs_base = fs_base;
        leader_process.cred = caller_cred;
        leader_process.clear_child_tid = 0;
        leader_process.stop_signal = 0;
        leader_process.stop_reported = false;
        leader_process.continue_pending = false;
        leader_process.sig_pending = 0;
        leader_process.in_sigsuspend = false;
        leader_process.exit_status = 0;

        table.slots[current] = None;
        clear_actions_for_slot(current);
        reset_action_leader(current);
        crate::vfs::namespace_forget(current);
        super::uts::forget(current);
        super::seccomp_reset(current);
        super::clear_pending(current);
        super::vma::reset_slot(current);
        table.current = leader;
    } else if let Some(leader_process) = table.slots.get_mut(leader).and_then(|slot| slot.as_mut())
    {
        leader_process.state = TaskState::Running;
        leader_process.is_thread = false;
        leader_process.group_leader = leader;
        leader_process.clear_child_tid = 0;
    }
    Ok(())
}
