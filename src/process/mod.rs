//! Process table and CFS-like fair scheduler.
//!
//! Two hooks drive scheduling: `on_syscall_exit` runs after every native
//! syscall and `on_timer` runs on every LAPIC tick that interrupted ring 3.
//! Both save the current context and pick the runnable process with the
//! smallest virtual runtime, so a CPU-bound task without syscalls is preempted
//! by the timer. The timer charges one tick to the interrupted process before
//! selecting; syscall exit selects without charging. A process keeps a private
//! user address space, a kernel stack and the canonical [`InterruptFrame`](kernel_core::arch::x86_64::exceptions::InterruptFrame) it
//! must resume from.
//!
//! The frame is stored by value in the process table, not on a per-child
//! frame stack: switching copies the target context into the live interrupt
//! frame, which the syscall stub restores with `iretq`. PID 1 starts with a
//! zeroed context and fills it on its first syscall. Children keep using the
//! writable kernel stack pool in `kernel-core`, cloned from the parent user
//! window, and are reaped by `wait4`.
//!
//! Syscalls that must sleep record their operation in a per-slot [`Pending`]
//! table. The scheduling hooks finish it (or cancel it with `-EINTR`) after the
//! target address space is active and before returning to ring 3. Besides
//! `wait4`, anonymous pipes block readers/writers here: data, free space, EOF
//! and `EPIPE` wake the matching slots. `poll`/`ppoll` and
//! `epoll_wait`/`epoll_pwait` also sleep here; pipe, PTY or socket activity and
//! an expired tick deadline make their slots runnable and completion
//! re-evaluates readiness. Blocking socket reads keep a `Pending::NetRead` and
//! are woken when the timer or a syscall hook drains the NIC with activity.

mod cred;
mod exit;
mod fork;
mod fpu;
mod futex;
mod mm;
mod mm_device;
mod pending;
mod robust;
mod sched;
mod session;
mod signal;
mod table;
#[cfg(test)]
mod tests;
mod tty;
mod vma;
mod wait;
mod waitid;

pub use cred::{
    CapabilitySets, Credentials, MAX_GROUPS, SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED,
    SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED, SECBIT_NO_SETUID_FIXUP,
    SECBIT_NO_SETUID_FIXUP_LOCKED, SECBIT_NOROOT, SECBIT_NOROOT_LOCKED, credentials_of,
    current_credentials, current_egid, current_euid, current_fsgid, current_fsuid, current_gid,
    current_uid, set_credentials_of, set_current_credentials,
};
pub use exit::{exit, exit_group};
pub use fork::{clone_thread, fork, fork_with_stack};
pub use fpu::reset_fpu_for_exec;
pub use futex::FutexKey;
pub(crate) use futex::{block_on_futex, wake_futex};
pub use mm::{brk, mmap, mprotect, munmap};
#[cfg(test)]
pub(crate) use pending::PENDING_TEST_LOCK;
pub use pending::{Pending, clear_pending, has_pending, pending, set_pending, take_pending};
pub(crate) use pending::{
    PipeWaiter, block_on_console_read, block_on_epoll, block_on_eventfd_read, block_on_flock,
    block_on_inotify_read, block_on_net_accept, block_on_net_read, block_on_pipe_read,
    block_on_pipe_write, block_on_poll, block_on_pty_read, block_on_pty_write,
    block_on_signalfd_read, block_on_timerfd_read, block_on_vfork, completion_active,
    wake_eventfd_waiters, wake_flock_waiters, wake_inotify_waiters, wake_net_waiters,
    wake_pipe_waiters, wake_poll_waiters, wake_pty_waiters, wake_vfork_waiters,
};
pub use robust::{ROBUST_LIST_HEAD_SIZE, RobustList, current_robust_list, set_current_robust_list};
pub use sched::{on_page_fault, on_syscall_exit, on_timer, preemptions, yield_current};
pub use session::{current_pgid, current_sid, pgid_of, setpgid, setsid, sid_of};
pub use signal::{
    begin_sigsuspend, current_sig_blocked, current_sig_pending, pending_signal_for_slot,
    pid_exists, reset_signals_for_exec, send_console_signal, send_signal, set_current_sig_blocked,
    set_signal_action, signal_action, signal_blocked_or_ignored, signal_mask_after,
    take_pending_signal_for_slot, tgkill, try_pending_signal_for_slot,
};
pub use table::{
    Cwd, ProcessInfo, current_brk, current_cwd, current_fs_base, current_fs_root, current_index,
    current_mmap_base, current_pid, current_ppid, current_resource_slot, current_root,
    current_tgid, current_umask, init, process_info, process_snapshot, set_current_brk,
    set_current_clear_child_tid, set_current_cwd, set_current_fs_base, set_current_fs_root,
    set_current_mmap_base, set_current_root, set_current_umask,
};
pub(crate) use tty::{
    clear_current_tty, current_is_session_leader, current_tty, pgrp_in_session, set_current_tty,
};
pub use vma::{MAX_VMAS, Vma, VmaKind, VmaTable, copy_slot, reset_slot, with_table};
pub use wait::wait4;
pub(crate) use waitid::pidfd_exited;
pub use waitid::{SIGINFO_SIZE, waitid};
#[cfg(test)]
pub(crate) use waitid::{WaitIdEvent, WaitIdOutcome, waitid_siginfo, waitid_test};

/// Maximum number of processes, including PID 1.
///
/// 32 slots leave headroom for systemd, journald and udevd with its workers.
/// PID 1 occupies slot 0; every slot owns a heap-backed kernel stack. The
/// static pool in `kernel-core` has one stack per child slot, so its
/// `CHILD_STACK_PROCESS_LIMIT` must match this constant.
pub const MAX_PROCESSES: usize = 32;

const _: () =
    assert!(MAX_PROCESSES == kernel_core::arch::x86_64::syscall::CHILD_STACK_PROCESS_LIMIT);

/// Size of each process kernel stack.
///
/// The stack lives on the kernel heap and is leaked for the process lifetime.
/// A dynamically linked `execve` followed by the loader's `mprotect` calls
/// keeps VMA table copies and page-cache frames live at the same time; 64 KiB
/// overflowed into the free heap block below PID 1's stack, poisoning the
/// free list. 128 KiB leaves headroom for those paths; the older 16 KiB static
/// pool overflowed during fork and clobbered the UEFI bootstrap heap and the
/// adjacent GS area.
pub const KERNEL_STACK_SIZE: usize = 128 * 1024;

const _: () = assert!(KERNEL_STACK_SIZE >= 128 * 1024);
const _: () = assert!(KERNEL_STACK_SIZE.is_multiple_of(16));

/// Capacity of the inline per-process working directory.
pub const CWD_MAX: usize = 256;
/// Default file-creation mask, matching a conventional root umask.
pub const DEFAULT_UMASK: u32 = 0o022;

/// Test-only helpers for syscalls that need a live global process table.
///
/// Production code never sees this module; it lets the futex tests install a
/// fake current process, run the real pending/wake/completion paths and restore
/// the table afterwards without a booted address space.
#[cfg(test)]
pub(crate) mod test_support {
    use kernel_core::arch::x86_64::exceptions::InterruptFrame;
    use kernel_core::fpu;
    use kernel_core::mem::Frame;
    use kernel_core::sync::SpinLock;
    use kernel_core::task::TaskState;

    use crate::sched::NICE_0_LOAD;
    use crate::user::USER_STACK_BOTTOM;

    use super::DEFAULT_UMASK;
    use super::MAX_PROCESSES;
    use super::cred::Credentials;
    use super::pending::{PendingOutcome, complete_pending};
    use super::robust::RobustList;
    use super::signal::{
        DeliveryOutcome, deliver_pending, reset_action_leaders, set_action_leader,
    };
    use super::table::{Cwd, PROCESSES, Process, ProcessTable};

    /// Serializes tests that temporarily mutate the global process table.
    pub(crate) static TABLE_TEST_LOCK: SpinLock<()> = SpinLock::new(());

    pub(in crate::process) fn fake_process(pid: u64, state: TaskState) -> Process {
        Process {
            pid,
            ppid: 0,
            pgid: pid,
            sid: pid,
            tgid: pid,
            group_leader: fake_leader(pid),
            is_thread: false,
            clear_child_tid: 0,
            state,
            stop_signal: 0,
            stop_reported: false,
            continue_pending: false,
            root: Frame::from_number(0x100 + pid),
            kstack_top: 0x8000,
            user: InterruptFrame::zeroed(),
            fs_base: 0,
            fpu: fpu::default_state(),
            vruntime: 0,
            weight: NICE_0_LOAD,
            brk: 0x0060_0000,
            mmap_base: USER_STACK_BOTTOM,
            cwd: Cwd::root(),
            fs_root: Cwd::root(),
            sig_blocked: 0,
            sig_pending: 0,
            in_sigsuspend: false,
            sigsuspend_old_mask: 0,
            umask: DEFAULT_UMASK,
            cred: Credentials::root(),
            robust_list: RobustList::EMPTY,
            exit_status: 0,
        }
    }

    fn fake_leader(pid: u64) -> usize {
        let slot = usize::try_from(pid.saturating_sub(1)).unwrap_or(MAX_PROCESSES - 1);
        slot.min(MAX_PROCESSES - 1)
    }

    /// Reset the global table to its pre-init shape.
    pub(crate) fn clear() {
        let mut table = PROCESSES.lock();
        *table = ProcessTable::new();
        drop(table);
        reset_action_leaders();
    }

    /// Install a fake process in `slot`.
    pub(crate) fn install(slot: usize, pid: u64, state: TaskState) {
        let mut process = fake_process(pid, state);
        process.group_leader = slot;
        let mut table = PROCESSES.lock();
        table.slots[slot] = Some(process);
        drop(table);
        set_action_leader(slot, slot);
    }

    /// Install a fake thread `slot` that shares the resources of `leader`.
    pub(crate) fn install_thread(
        slot: usize,
        pid: u64,
        tgid: u64,
        leader: usize,
        state: TaskState,
    ) {
        let mut process = fake_process(pid, state);
        process.tgid = tgid;
        process.group_leader = leader;
        process.is_thread = true;
        let mut table = PROCESSES.lock();
        table.slots[slot] = Some(process);
        drop(table);
        set_action_leader(slot, leader);
    }

    /// Install a fake child of `ppid` in `slot`.
    pub(crate) fn install_child(slot: usize, pid: u64, ppid: u64, state: TaskState) {
        let mut process = fake_process(pid, state);
        process.ppid = ppid;
        process.group_leader = slot;
        let mut table = PROCESSES.lock();
        table.slots[slot] = Some(process);
        drop(table);
        set_action_leader(slot, slot);
    }

    /// Drop the synthetic address-space root of a fake zombie so a reaping
    /// path does not try to destroy fake page tables.
    pub(crate) fn clear_root(slot: usize) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.root = kernel_core::mem::Frame::from_number(0);
        }
    }

    /// Set the raw wait status stored in a fake zombie.
    pub(crate) fn set_exit_status(slot: usize, status: i32) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.exit_status = status;
        }
    }

    /// Park a fake child and record its stop signal.
    pub(crate) fn set_stop_state(slot: usize, signal: u64) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.state = TaskState::Stopped;
            process.stop_signal = signal;
            process.stop_reported = false;
        }
    }

    /// Mark a fake child as resumed since the last `WCONTINUED` report.
    pub(crate) fn set_continue_pending(slot: usize) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.continue_pending = true;
        }
    }

    /// Set the process group of a fake process.
    pub(crate) fn set_pgid(slot: usize, pgid: u64) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.pgid = pgid;
        }
    }

    /// Make `slot` the running slot.
    pub(crate) fn set_current(slot: usize) {
        PROCESSES.lock().current = slot;
    }

    /// Current state of `slot`.
    pub(crate) fn state(slot: usize) -> Option<TaskState> {
        PROCESSES.lock().slots[slot]
            .as_ref()
            .map(|process| process.state)
    }

    /// Replace the pending signal mask of `slot`.
    pub(crate) fn set_sig_pending(slot: usize, mask: u64) {
        if let Some(process) = PROCESSES.lock().slots[slot].as_mut() {
            process.sig_pending = mask;
        }
    }

    /// Run the real completion path for `slot`.
    pub(crate) fn complete(slot: usize, frame: *mut InterruptFrame) -> bool {
        let mut table = PROCESSES.lock();
        complete_pending(&mut table, slot, frame) == PendingOutcome::Ready
    }

    /// Run the real signal delivery path for `slot`; returns whether it died.
    pub(crate) fn deliver(slot: usize, frame: *mut InterruptFrame) -> bool {
        let mut table = PROCESSES.lock();
        deliver_pending(&mut table, slot, frame) == DeliveryOutcome::Died
    }
}
