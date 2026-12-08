//! fork: user context, address space, descriptor and signal cloning.

use core::sync::atomic::Ordering;

use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{current_frame, read_frame};
use kernel_core::fpu;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use super::pending::clear_pending;
use super::robust::RobustList;
use super::signal::copy_actions_for_slot;
use super::table::{INIT_OK, PROCESSES, Process, current_process, free_slot, kernel_stack_top};
use super::vma::copy_slot;

/// Copy a parent context for the child, returning zero from the syscall.
pub(super) fn child_context(parent: &InterruptFrame) -> InterruptFrame {
    let mut child = *parent;
    child.set_result(0);
    child
}

/// Scheduling state inherited by a child: the parent's weight and vruntime.
///
/// Starting at the same vruntime keeps the accounting continuous across
/// `fork`. Because ties break by slot index, the parent (lower index) keeps the
/// CPU until it yields or the timer advances it, so the fork itself does not
/// force a useless switch.
pub(super) fn child_scheduling(parent: &Process) -> (u64, u32) {
    (parent.vruntime, parent.weight)
}

/// Clone the current address space into a new runnable child.
///
/// The child resumes right after the `fork` syscall with `rax = 0`; the parent
/// gets the new PID. The context is copied by value into the process table, so
/// no per-child frame stack is needed. Resources are chosen before the slot is
/// filled, so a failed fork never leaves a partial process behind.
pub fn fork() -> KernelResult<u64> {
    let frame = current_frame().ok_or(KernelError::WouldBlock)?;
    let parent_frame = read_frame(frame).ok_or(KernelError::WouldBlock)?;
    let child_user = child_context(&parent_frame);
    // Copy only the small fields needed to build the child. Copying the whole
    // `Process` would put an extra 512-byte FPU image on a 64 KiB kernel stack.
    let (
        parent_pid,
        parent_pgid,
        parent_sid,
        parent_root,
        parent_fs_base,
        parent_brk,
        parent_mmap_base,
        parent_cwd,
        parent_sig_blocked,
        parent_umask,
        child_vruntime,
        child_weight,
        parent_slot,
        slot,
    ) = {
        let table = PROCESSES.lock();
        if !INIT_OK.load(Ordering::Acquire) {
            return Err(KernelError::WouldBlock);
        }
        let parent = current_process(&table).ok_or(KernelError::WouldBlock)?;
        let slot = free_slot(&table.slots).ok_or(KernelError::WouldBlock)?;
        let (child_vruntime, child_weight) = child_scheduling(parent);
        (
            parent.pid,
            parent.pgid,
            parent.sid,
            parent.root,
            parent.fs_base,
            parent.brk,
            parent.mmap_base,
            parent.cwd,
            parent.sig_blocked,
            parent.umask,
            child_vruntime,
            child_weight,
            table.current,
            slot,
        )
    };

    let root = crate::init::clone_address_space(parent_root)?;
    let Some(stack_top) = kernel_stack_top(slot) else {
        crate::init::destroy_address_space(root);
        return Err(KernelError::NoMemory);
    };
    // Children inherit a private copy of the parent's descriptors sharing the
    // same open-file objects. A failure leaves no partial descriptor table.
    if let Err(error) = crate::vfs::fd_copy(parent_slot, slot) {
        crate::vfs::fd_close_all(slot);
        crate::init::destroy_address_space(root);
        return Err(error);
    }
    let mut table = PROCESSES.lock();
    match table.slots.get(slot) {
        Some(None) => {}
        _ => {
            drop(table);
            crate::vfs::fd_close_all(slot);
            crate::init::destroy_address_space(root);
            return Err(KernelError::Busy);
        }
    }
    let pid = table.next_pid;
    table.next_pid = table.next_pid.wrapping_add(1);
    table.slots[slot] = Some(Process {
        pid,
        ppid: parent_pid,
        pgid: parent_pgid,
        sid: parent_sid,
        state: TaskState::Runnable,
        root,
        kstack_top: stack_top,
        user: child_user,
        fs_base: parent_fs_base,
        fpu: fpu::default_state(),
        vruntime: child_vruntime,
        weight: child_weight,
        brk: parent_brk,
        mmap_base: parent_mmap_base,
        cwd: parent_cwd,
        sig_blocked: parent_sig_blocked,
        sig_pending: 0,
        in_sigsuspend: false,
        sigsuspend_old_mask: 0,
        umask: parent_umask,
        // The robust futex list belongs to the dead thread of the parent; the
        // child starts with none, matching Linux's per-task list.
        robust_list: RobustList::EMPTY,
        exit_status: 0,
    });
    // The child owns a copy of the high-region VMA table; its address space
    // was cloned eagerly above, so the table describes the same mappings.
    copy_slot(parent_slot, slot);
    // Signal dispositions are inherited across fork; pending signals are not.
    copy_actions_for_slot(parent_slot, slot);
    // Reused slots start free of pending syscall state.
    clear_pending(slot);
    // The entry stub already saved the parent's live FPU state in the user
    // scratch, so the child starts from it rather than the stale field. Write
    // the 512-byte image directly into the table to avoid a stack temporary.
    if let Some(child) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        fpu::save_scratch_to(&mut child.fpu);
    }
    Ok(pid)
}
