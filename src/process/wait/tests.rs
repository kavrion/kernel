use super::*;
use crate::process::Credentials;
use crate::process::DEFAULT_UMASK;
use crate::process::RobustList;
use crate::process::pending::{PENDING_TEST_LOCK, has_pending, take_pending};
use crate::process::table::{AltStack, Cwd, INIT, PROCESSES, Process, ProcessTable, process_ids};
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
        tgid: pid,
        group_leader: usize::try_from(pid.saturating_sub(1))
            .unwrap_or(MAX_PROCESSES - 1)
            .min(MAX_PROCESSES - 1),
        is_thread: false,
        clear_child_tid: 0,
        state,
        stop_signal: 0,
        stop_reported: false,
        continue_pending: false,
        root: Frame::from_number(0x100 + pid),
        kstack_top: 0x8000,
        user: InterruptFrame::zeroed(),
        fs_base: 0x1000 * pid,
        fpu: fpu::default_state(),
        vruntime: 0,
        utime_ns: 0,
        stime_ns: 0,
        weight: NICE_0_LOAD,
        brk: 0x0060_0000,
        mmap_base: USER_STACK_BOTTOM,
        cwd: Cwd::root(),
        fs_root: Cwd::root(),
        sig_blocked: 0,
        sig_pending: 0,
        in_sigsuspend: false,
        sigsuspend_old_mask: 0,
        altstack: AltStack::disabled(),
        umask: DEFAULT_UMASK,
        cred: Credentials::root(),
        limits: crate::process::DEFAULT_RLIMITS,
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
fn child_exit_updates_signalfd_readiness_with_process_table_held() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clean_pending();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 1, TaskState::Blocked);
    crate::process::test_support::install_child(1, 2, 1, TaskState::Zombie);
    crate::process::test_support::set_current(0);
    crate::fd::fd_init(0).unwrap();
    let fd = crate::fd::fd_signalfd(0, crate::signals::SIGCHLD_BIT, 0).unwrap();
    let signalfd = crate::fd::fd_signalfd_object(0, fd).unwrap();
    assert_eq!(crate::fd::fd_poll(0, fd, crate::fd::POLLIN), 0);

    {
        let mut table = PROCESSES.lock();
        note_child_exit(&mut table, 1, 2, 2);
        // Pending completion polls the signalfd with PROCESSES already held,
        // so it depends on this cached readiness instead of locking again.
        assert_eq!(signalfd.poll(0), (true, false));
        let parent = table.slots[0].as_ref().expect("parent");
        assert_ne!(parent.sig_pending & SIGCHLD_BIT, 0);
    }

    crate::fd::fd_close_all(0);
    crate::process::test_support::clear();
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

#[test]
fn wait_in_reports_a_stopped_child_once() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Stopped, 0));
    if let Some(child) = table.slots[1].as_mut() {
        child.stop_signal = crate::signals::SIGTSTP;
    }
    table.current = 0;

    assert_eq!(
        wait_in(&mut table, -1, 0, WUNTRACED, &mut None),
        Ok(WaitOutcome::Reported {
            pid: 2,
            status: crate::signals::stop_exit_status(crate::signals::SIGTSTP),
        })
    );
    assert!(table.slots[1].is_some());
    assert!(table.slots[1].as_ref().unwrap().stop_reported);
    assert_eq!(
        wait_in(&mut table, -1, 0, WUNTRACED | WNOHANG, &mut None),
        Ok(WaitOutcome::Running)
    );
    // Without WUNTRACED the event is ignored and the child stays live.
    assert_eq!(
        wait_in(&mut table, -1, 0, WNOHANG, &mut None),
        Ok(WaitOutcome::Running)
    );
}

#[test]
fn wait_in_reports_a_continued_child_once() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    if let Some(child) = table.slots[1].as_mut() {
        child.continue_pending = true;
    }
    table.current = 0;

    assert_eq!(
        wait_in(&mut table, -1, 0, WCONTINUED, &mut None),
        Ok(WaitOutcome::Reported {
            pid: 2,
            status: crate::signals::continued_status(),
        })
    );
    assert_eq!(
        wait_in(&mut table, -1, 0, WCONTINUED | WNOHANG, &mut None),
        Ok(WaitOutcome::Running)
    );
    assert!(!table.slots[1].as_ref().unwrap().continue_pending);
}

#[test]
fn wait_events_respect_the_pid_filter() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Stopped, 0));
    if let Some(child) = table.slots[1].as_mut() {
        child.stop_signal = crate::signals::SIGSTOP;
    }
    table.current = 0;

    assert_eq!(
        wait_in(&mut table, 3, 0, WUNTRACED | WNOHANG, &mut None),
        Err(KernelError::Abi(Errno::ECHILD))
    );
    assert_eq!(
        wait_in(&mut table, 2, 0, WUNTRACED, &mut None),
        Ok(WaitOutcome::Reported {
            pid: 2,
            status: crate::signals::stop_exit_status(crate::signals::SIGSTOP),
        })
    );
}
