//! fork: user context, address space, descriptor and signal cloning.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT, current_frame, read_frame};
use kernel_core::fpu;
use kernel_core::mem::Frame;
use kernel_core::paging::IdentityPageMemory;
use kernel_core::task::TaskState;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT, UserAccess};
use kernel_core::{KernelError, KernelResult};

use super::cred::Credentials;
use super::pending::clear_pending;
use super::robust::RobustList;
use super::signal::{clear_actions_for_slot, copy_actions_for_slot, set_action_leader};
use super::table::{
    AltStack, INIT_OK, PROCESSES, Process, ProcessTable, current_process, free_slot,
    kernel_stack_top, resource_index,
};
use super::vma::copy_slot;

/// Reserve the lowest free child slot for `fork` or `clone_thread`.
///
/// A full process table reports `NoMemory` (`ENOMEM`); `WouldBlock` is only
/// used for missing syscall/frame state, never for a full slot table.
pub(super) fn reserve_child_slot(table: &ProcessTable) -> KernelResult<usize> {
    free_slot(&table.slots)
}

/// Copy a parent context for the child, returning zero from the syscall.
///
/// `stack` overrides the child user stack pointer, as `clone(2)` does for a
/// non-thread child with an explicit child stack (`clone3` derives the top
/// from `stack`/`stack_size`).
pub(super) fn child_context(parent: &InterruptFrame, stack: Option<u64>) -> InterruptFrame {
    let mut child = *parent;
    child.set_result(0);
    if let Some(stack) = stack {
        child.rsp = stack;
    }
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

/// Credentials inherited by a new process or thread: the caller's snapshot.
///
/// Linux shares one credential struct across the threads of a group; this
/// kernel keeps one copy per slot, so the child starts with a private copy of
/// the caller's IDs, groups and capability sets.
pub(super) fn child_credentials(parent: &Process) -> Credentials {
    parent.cred
}

/// Clone the current address space into a new runnable child.
///
/// The child resumes right after the `fork` syscall with `rax = 0`; the parent
/// gets the new PID. The context is copied by value into the process table, so
/// no per-child frame stack is needed. Resources are chosen before the slot is
/// filled, so a failed fork never leaves a partial process behind. The child
/// inherits the caller's credentials as a private copy (see `cred`).
pub fn fork() -> KernelResult<u64> {
    fork_with_stack(None)
}

/// Fork with an explicit child user stack, as `clone`/`clone3` request.
///
/// `stack` is the initial `rsp` of the child (`None` keeps the parent's
/// stack). An address outside the user windows is rejected with `EINVAL`.
pub fn fork_with_stack(stack: Option<u64>) -> KernelResult<u64> {
    fork_common(stack, false)
}

/// Clone the current address space into a new child, optionally creating a new
/// UTS namespace (`CLONE_NEWUTS`). Creating the namespace requires
/// `CAP_SYS_ADMIN`; the child starts with a private copy of the parent's UTS
/// names and the parent keeps its own namespace.
pub fn fork_with_stack_namespace(stack: Option<u64>, new_uts: bool) -> KernelResult<u64> {
    if new_uts {
        crate::vfs::permissions::require_sys_admin()?;
    }
    fork_common(stack, new_uts)
}

fn fork_common(stack: Option<u64>, new_uts: bool) -> KernelResult<u64> {
    let caller_seccomp_slot = crate::process::current_slot_lenient();
    if let Some(stack) = stack {
        let low = (USER_BASE..=USER_LIMIT).contains(&stack);
        let high = (USER_HIGH_BASE..=USER_HIGH_LIMIT).contains(&stack);
        if !low && !high {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
    }
    let frame = current_frame().ok_or(KernelError::WouldBlock)?;
    let parent_frame = read_frame(frame).ok_or(KernelError::WouldBlock)?;
    let child_user = child_context(&parent_frame, stack);
    let inherited_limits = super::table::external_limits_for_pid(super::current_pid());
    // Copy only the small fields needed to build the child. Copying the whole
    // `Process` would put an extra 512-byte FPU image on a 64 KiB kernel stack.
    let (
        parent_pid,
        parent_pgid,
        parent_sid,
        parent_ppid,
        parent_root,
        parent_fs_base,
        parent_brk,
        parent_mmap_base,
        parent_cwd,
        parent_fs_root,
        parent_sig_blocked,
        parent_umask,
        parent_cred,
        parent_limits,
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
        // A fork from a thread must copy the leader address space and its
        // shared resources, while inheriting the calling thread's TLS and
        // scheduling state.
        let parent_slot = resource_index(&table).ok_or(KernelError::WouldBlock)?;
        let leader = table
            .slots
            .get(parent_slot)
            .and_then(|slot| slot.as_ref())
            .ok_or(KernelError::WouldBlock)?;
        let merged_limits = super::table::merge_limits(&leader.limits, &inherited_limits);
        let nproc = merged_limits[super::table::RLIMIT_NPROC as usize].rlim_cur;
        if nproc != u64::MAX {
            let uid = parent.cred.uid;
            let live = table
                .slots
                .iter()
                .flatten()
                .filter(|process| process.state != TaskState::Zombie && process.cred.uid == uid)
                .count() as u64;
            if live >= nproc {
                return Err(KernelError::Abi(Errno::EAGAIN));
            }
        }
        let slot = reserve_child_slot(&table)?;
        let (child_vruntime, child_weight) = child_scheduling(parent);
        (
            parent.pid,
            leader.pgid,
            leader.sid,
            parent.tgid,
            leader.root,
            parent.fs_base,
            leader.brk,
            leader.mmap_base,
            leader.cwd.clone(),
            leader.fs_root.clone(),
            parent.sig_blocked,
            leader.umask,
            child_credentials(parent),
            merged_limits,
            child_vruntime,
            child_weight,
            parent_slot,
            slot,
        )
    };

    // Cloning the page tables and duplicating the page-cache pins must be
    // atomic with respect to sibling faults, mmap, mprotect and munmap: a
    // concurrent private drop or unmap could free a shared cache frame while
    // the child root still points at it. MEM_LOCK is the same lock used by
    // those paths and by the demand-paging fault handler.
    let root = {
        let _mem = crate::process::MEM_LOCK.lock();
        let root = super::mm::clone_address_space_cow(parent_root)?;
        if let Err(error) = super::mm::pin_forked_file_pages(parent_slot) {
            super::mm::destroy_address_space_cow(root);
            return Err(error);
        }
        root
    };
    // The parent's writable PTEs were downgraded to read-only; reload CR3 so
    // no stale writable translation survives in the TLB.
    #[cfg(not(test))]
    {
        let _ = kernel_core::cpu::switch_address_space(parent_root);
    }
    let Some(stack_top) = kernel_stack_top(slot) else {
        super::mm::destroy_address_space_cow(root);
        super::mm::unpin_forked_file_pages(parent_slot);
        return Err(KernelError::NoMemory);
    };
    // Children inherit a private copy of the parent's descriptors sharing the
    // same open-file objects. A failure leaves no partial descriptor table.
    if let Err(error) = crate::vfs::fd_copy(parent_slot, slot) {
        // A freed slot must not retain descriptors. Clear stale state and retry
        // once; a live descriptor table would have made the slot non-free.
        if matches!(error, KernelError::Busy) {
            crate::vfs::fd_close_all(slot);
            if let Err(retry) = crate::vfs::fd_copy(parent_slot, slot) {
                crate::vfs::fd_close_all(slot);
                super::mm::destroy_address_space_cow(root);
                super::mm::unpin_forked_file_pages(parent_slot);
                return Err(retry);
            }
        } else {
            crate::vfs::fd_close_all(slot);
            super::mm::destroy_address_space_cow(root);
            super::mm::unpin_forked_file_pages(parent_slot);
            return Err(error);
        }
    }
    let mut table = PROCESSES.lock();
    match table.slots.get(slot) {
        Some(None) => {}
        _ => {
            drop(table);
            super::mm::unpin_forked_file_pages(parent_slot);
            crate::vfs::fd_close_all(slot);
            super::mm::destroy_address_space_cow(root);
            return Err(KernelError::Busy);
        }
    }
    let pid = table.next_pid;
    table.next_pid = table.next_pid.wrapping_add(1);
    table.slots[slot] = Some(Process {
        pid,
        ppid: parent_ppid,
        pgid: parent_pgid,
        sid: parent_sid,
        tgid: pid,
        group_leader: slot,
        is_thread: false,
        clear_child_tid: 0,
        state: TaskState::Runnable,
        stop_signal: 0,
        stop_reported: false,
        continue_pending: false,
        root,
        kstack_top: stack_top,
        user: child_user,
        fs_base: parent_fs_base,
        fpu: fpu::default_state(),
        vruntime: child_vruntime,
        utime_ns: 0,
        stime_ns: 0,
        weight: child_weight,
        brk: parent_brk,
        mmap_base: parent_mmap_base,
        cwd: parent_cwd,
        fs_root: parent_fs_root,
        sig_blocked: parent_sig_blocked,
        sig_pending: 0,
        in_sigsuspend: false,
        sigsuspend_old_mask: 0,
        altstack: AltStack::disabled(),
        umask: parent_umask,
        cred: parent_cred,
        limits: parent_limits,
        // The robust futex list belongs to the dead thread of the parent; the
        // child starts with none, matching Linux's per-task list.
        robust_list: RobustList::EMPTY,
        exit_status: 0,
    });
    // The child is a new group leader and owns a copy of the leader VMA table;
    // its address space was cloned copy-on-write above, so the table describes
    // the same mappings.
    set_action_leader(slot, slot);
    super::vma::register_root(slot, root);
    if let Err(error) = copy_slot(parent_slot, slot) {
        // Roll back the published slot if the child VMA table could not grow.
        table.slots[slot] = None;
        clear_actions_for_slot(slot);
        super::signal::reset_action_leader(slot);
        clear_pending(slot);
        drop(table);
        super::table::release_kernel_stack(slot);
        super::mm::unpin_forked_file_pages(parent_slot);
        crate::vfs::fd_close_all(slot);
        super::mm::destroy_address_space_cow(root);
        return Err(error);
    }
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
    crate::vfs::namespace_inherit(parent_slot, slot);
    if new_uts {
        super::uts::inherit_isolated(parent_slot, slot);
    } else {
        super::uts::inherit(parent_slot, slot);
    }
    crate::process::seccomp_inherit(caller_seccomp_slot, slot);
    drop(table);
    crate::proc_backend::inherit_command(parent_pid, pid);
    crate::syscall::inherit_priority(parent_pid, pid);
    Ok(pid)
}

/// Create a `CLONE_THREAD` sibling that shares the leader address space.
///
/// The new slot has its own PID, kernel stack, user stack (`child_stack`) and
/// TLS (`tls` when `CLONE_SETTLS` was passed); root, VMAs, descriptors, signal
/// actions, cwd, umask and the break are owned by the group leader. Credentials
/// are copied per slot from the caller (see `cred`). `ptid`
/// receives the child PID when `CLONE_PARENT_SETTID` was requested, `ctid`
/// receives it when `CLONE_CHILD_SETTID` was requested and is remembered for
/// `CLONE_CHILD_CLEARTID`. User pointers are validated against the leader root
/// before anything is published.
pub fn clone_thread(
    child_stack: u64,
    tls: Option<u64>,
    parent_tid: Option<u64>,
    child_tid: Option<u64>,
    clear_child_tid: Option<u64>,
) -> KernelResult<u64> {
    let caller_seccomp_slot = crate::process::current_slot_lenient();
    let frame = current_frame().ok_or(KernelError::WouldBlock)?;
    let parent_frame = read_frame(frame).ok_or(KernelError::WouldBlock)?;
    let low_stack = (USER_BASE..=USER_LIMIT).contains(&child_stack);
    let high_stack = (USER_HIGH_BASE..=USER_HIGH_LIMIT).contains(&child_stack);
    if !low_stack && !high_stack {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let mut child_user = child_context(&parent_frame, None);
    child_user.rsp = child_stack;
    let inherited_limits = super::table::external_limits_for_pid(super::current_pid());

    let (
        parent_pid,
        leader_index,
        tgid,
        ppid,
        pgid,
        sid,
        root,
        leader_brk,
        leader_mmap_base,
        leader_cwd,
        leader_fs_root,
        leader_sig_blocked,
        leader_umask,
        parent_fs_base,
        parent_cred,
        parent_limits,
        child_vruntime,
        child_weight,
        slot,
    ) = {
        let table = PROCESSES.lock();
        if !INIT_OK.load(Ordering::Acquire) {
            return Err(KernelError::WouldBlock);
        }
        let parent = current_process(&table).ok_or(KernelError::WouldBlock)?;
        let leader_index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
        let leader = table
            .slots
            .get(leader_index)
            .and_then(|slot| slot.as_ref())
            .ok_or(KernelError::WouldBlock)?;
        let merged_limits = super::table::merge_limits(&leader.limits, &inherited_limits);
        let nproc = merged_limits[super::table::RLIMIT_NPROC as usize].rlim_cur;
        if nproc != u64::MAX {
            let uid = parent.cred.uid;
            let live = table
                .slots
                .iter()
                .flatten()
                .filter(|process| process.state != TaskState::Zombie && process.cred.uid == uid)
                .count() as u64;
            if live >= nproc {
                return Err(KernelError::Abi(Errno::EAGAIN));
            }
        }
        let slot = reserve_child_slot(&table)?;
        let (child_vruntime, child_weight) = child_scheduling(parent);
        (
            parent.pid,
            leader_index,
            leader.tgid,
            leader.ppid,
            leader.pgid,
            leader.sid,
            leader.root,
            leader.brk,
            leader.mmap_base,
            leader.cwd.clone(),
            leader.fs_root.clone(),
            parent.sig_blocked,
            leader.umask,
            parent.fs_base,
            child_credentials(parent),
            merged_limits,
            child_vruntime,
            child_weight,
            slot,
        )
    };

    for address in [parent_tid, child_tid, clear_child_tid]
        .into_iter()
        .flatten()
    {
        if !writable_user_cell(root, address) {
            return Err(KernelError::Abi(Errno::EFAULT));
        }
    }

    let Some(stack_top) = kernel_stack_top(slot) else {
        return Err(KernelError::NoMemory);
    };
    let mut table = PROCESSES.lock();
    match table.slots.get(slot) {
        Some(None) => {}
        _ => return Err(KernelError::Busy),
    }
    let pid = table.next_pid;
    if let Some(address) = parent_tid {
        write_tid(root, address, pid)?;
    }
    if let Some(address) = child_tid {
        write_tid(root, address, pid)?;
    }
    table.next_pid = table.next_pid.wrapping_add(1);
    table.slots[slot] = Some(Process {
        pid,
        ppid,
        pgid,
        sid,
        tgid,
        group_leader: leader_index,
        is_thread: true,
        clear_child_tid: clear_child_tid.unwrap_or(0),
        state: TaskState::Runnable,
        stop_signal: 0,
        stop_reported: false,
        continue_pending: false,
        root,
        kstack_top: stack_top,
        user: child_user,
        fs_base: tls.unwrap_or(parent_fs_base),
        fpu: fpu::default_state(),
        vruntime: child_vruntime,
        utime_ns: 0,
        stime_ns: 0,
        weight: child_weight,
        brk: leader_brk,
        mmap_base: leader_mmap_base,
        cwd: leader_cwd,
        fs_root: leader_fs_root,
        sig_blocked: leader_sig_blocked,
        sig_pending: 0,
        in_sigsuspend: false,
        sigsuspend_old_mask: 0,
        altstack: AltStack::disabled(),
        umask: leader_umask,
        cred: parent_cred,
        limits: parent_limits,
        robust_list: RobustList::EMPTY,
        exit_status: 0,
    });
    // Threads do not own actions, VMAs or descriptors: they are resolved
    // through the leader. Clear stale per-slot data from a previous occupant.
    set_action_leader(slot, leader_index);
    clear_actions_for_slot(slot);
    clear_pending(slot);
    super::vma::reset_slot(slot);
    crate::vfs::namespace_inherit(leader_index, slot);
    super::uts::inherit(leader_index, slot);
    crate::process::seccomp_inherit(caller_seccomp_slot, slot);
    drop(table);
    crate::proc_backend::inherit_command(parent_pid, pid);
    crate::syscall::inherit_priority(parent_pid, pid);
    Ok(pid)
}

fn writable_user_cell(root: Frame, address: u64) -> bool {
    address != 0
        && crate::process::fault_in_user_range_try(root, address, 4, true)
        && user_space::validate_user_range(&IdentityPageMemory, root, address, 4, UserAccess::Write)
            .is_ok()
}

fn write_tid(root: Frame, address: u64, pid: u64) -> KernelResult<()> {
    let bytes = (pid as u32).to_le_bytes();
    user_space::write_user_bytes(&IdentityPageMemory, root, address, &bytes)
        .map_err(|_| KernelError::Abi(Errno::EFAULT))
}
