//! Host tests for the process domain.

use super::fork::{child_context, child_scheduling, reserve_child_slot};
use super::mm::{brk_limit, brk_shrink_range_for_test, mmap_placement};
use super::robust::RobustList;
use super::sched::{
    TimerDecision, advance_for_yield, next_runnable, note_preemption, timer_select,
};
use super::session::{pgid_from_table, setpgid_in, setsid_in};
use super::signal::{
    DeliveryOutcome, action_for_slot, clear_actions_for_slot, copy_actions_for_slot,
    deliver_pending, process_sig_blocked, reset_actions_for_exec, send_signal_in,
    set_action_for_slot, set_sig_blocked, target_exists,
};
use super::table::{
    INIT, PROCESSES, Process, ProcessTable, free_slot, kernel_stack_top, process_brk, process_cwd,
    process_fs_base, process_fs_root, process_ids, process_mmap_base, process_root, process_tgid,
    process_umask, resource_index, resource_slot_for, set_brk, set_cwd, set_fs_base, set_fs_root,
    set_mmap_base, set_root, update_umask,
};
use super::wait::{note_child_exit, parent_auto_reaps, wait_child, wake_for_sigchld};
use super::*;
use crate::sched::{self, NICE_0_LOAD};
use crate::signals::{
    self, SIG_IGN, SIGCHLD, SIGCHLD_BIT, SIGHUP, SIGINT, SIGKILL, SIGSEGV, SIGSTOP, SIGTERM,
    SIGUSR1, SIGWINCH, SigAction,
};
use crate::user::USER_STACK_BOTTOM;
use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::fpu;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;

/// Serializes tests that touch the global signal action table.
static SIGNAL_TEST_LOCK: SpinLock<()> = SpinLock::new(());

fn thread_process(pid: u64, tgid: u64, leader: usize, state: TaskState) -> Process {
    let mut process = fake_process(pid, tgid, state, 0);
    process.tgid = tgid;
    process.group_leader = leader;
    process.is_thread = true;
    process
}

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
        limits: DEFAULT_RLIMITS,
        robust_list: RobustList::EMPTY,
        exit_status,
    }
}

#[test]
fn child_context_copies_the_parent_and_returns_zero() {
    let mut parent = InterruptFrame::zeroed();
    parent.rax = 57;
    parent.rcx = 0x1111;
    parent.r11 = 0x2222;
    parent.rip = 0x0040_1234;
    parent.rflags = 0x202;
    parent.rsp = 0x007f_0000;
    parent.cs = kernel_core::arch::x86_64::USER_CODE_SELECTOR as u64;
    parent.ss = kernel_core::arch::x86_64::USER_DATA_SELECTOR as u64;

    let child = child_context(&parent, None);
    assert_eq!(child.rax, 0);
    assert_eq!(child.rip, parent.rip);
    assert_eq!(child.rflags, parent.rflags);
    assert_eq!(child.rsp, parent.rsp);
    assert_eq!(child.rcx, parent.rcx);
    assert_eq!(child.r11, parent.r11);
    assert_eq!(child.cs, parent.cs);
    assert_eq!(child.ss, parent.ss);
    assert_eq!(parent.rax, 57);
}

#[test]
fn child_scheduling_inherits_vruntime_and_weight() {
    let mut parent = fake_process(1, 0, TaskState::Running, 0);
    parent.vruntime = 42;
    parent.weight = sched::weight_for_nice(-5);
    assert_eq!(child_scheduling(&parent), (42, parent.weight));
}

#[test]
fn yield_charges_one_quantum_at_the_task_weight() {
    let mut process = fake_process(1, 0, TaskState::Running, 0);
    process.vruntime = 7;
    advance_for_yield(&mut process);
    assert_eq!(process.vruntime, 8);

    // A heavier weight gives a zero delta, floored to one by the formula.
    process.weight = 2 * NICE_0_LOAD;
    advance_for_yield(&mut process);
    assert_eq!(process.vruntime, 9);
}

#[test]
fn yield_before_init_returns_zero() {
    assert!(!INIT.is_completed());
    assert_eq!(yield_current(), 0);
}

#[test]
fn next_runnable_selects_the_smallest_vruntime() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Runnable, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.slots[2] = Some(fake_process(3, 1, TaskState::Runnable, 0));
    if let Some(process) = table.slots[0].as_mut() {
        process.vruntime = 9;
    }
    if let Some(process) = table.slots[1].as_mut() {
        process.vruntime = 3;
    }
    if let Some(process) = table.slots[2].as_mut() {
        process.vruntime = 7;
    }
    assert_eq!(next_runnable(&table), Some(1));

    // Ties are stable by slot index.
    if let Some(process) = table.slots[0].as_mut() {
        process.vruntime = 3;
    }
    assert_eq!(next_runnable(&table), Some(0));

    // Empty, blocked and zombie slots never win.
    table.slots[0] = None;
    table.slots[1] = Some(fake_process(2, 1, TaskState::Blocked, 0));
    table.slots[2] = Some(fake_process(3, 1, TaskState::Zombie, 0));
    assert_eq!(next_runnable(&table), None);
}

fn user_frame(rip: u64, rsp: u64) -> InterruptFrame {
    let mut frame = InterruptFrame::zeroed();
    frame.cs = kernel_core::arch::x86_64::USER_CODE_SELECTOR as u64;
    frame.ss = kernel_core::arch::x86_64::USER_DATA_SELECTOR as u64;
    frame.rflags = 0x202;
    frame.rip = rip;
    frame.rsp = rsp;
    frame
}

fn runnable_with_user(pid: u64, ppid: u64) -> Process {
    let mut process = fake_process(pid, ppid, TaskState::Runnable, 0);
    process.user = user_frame(USER_BASE + 0x1000 * pid, USER_LIMIT - 0x1000);
    process
}

#[test]
fn on_timer_without_a_process_table_is_identity() {
    assert!(!INIT.is_completed());
    let mut frame = user_frame(USER_BASE + 0x100, USER_LIMIT - 0x100);
    let address = &mut frame as *mut InterruptFrame;
    assert_eq!(on_timer(address), address);

    // Kernel frames are ignored even when a user-shaped frame would pass.
    frame.cs = kernel_core::arch::x86_64::KERNEL_CODE_SELECTOR as u64;
    assert!(!frame.is_user());
    assert_eq!(on_timer(address), address);
    assert_eq!(on_timer(core::ptr::null_mut()), core::ptr::null_mut());
}

#[test]
fn timer_select_saves_and_keeps_the_only_runnable_process() {
    let mut table = ProcessTable::new();
    let mut first = fake_process(1, 0, TaskState::Running, 0);
    first.user = user_frame(USER_BASE + 0x100, USER_LIMIT - 0x100);
    table.slots[0] = Some(first);
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(timer_select(&mut table, &saved), TimerDecision::Stay);
    assert_eq!(table.current, 0);
    let process = table.slots[0].as_ref().expect("current slot");
    assert_eq!(process.state, TaskState::Running);
    assert_eq!(process.user, saved);
    assert_eq!(process.vruntime, 1);
}

#[test]
fn timer_select_alternates_between_equal_vruntimes() {
    let mut table = ProcessTable::new();
    let mut first = fake_process(1, 0, TaskState::Running, 0);
    first.user = user_frame(USER_BASE + 0x100, USER_LIMIT - 0x100);
    table.slots[0] = Some(first);
    table.slots[1] = Some(runnable_with_user(2, 1));
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(
        timer_select(&mut table, &saved),
        TimerDecision::Switch { from: 0, to: 1 }
    );
    assert_eq!(table.current, 1);
    assert_eq!(
        table.slots[0].as_ref().expect("from slot").state,
        TaskState::Runnable
    );
    assert_eq!(table.slots[0].as_ref().expect("from slot").user, saved);
    assert_eq!(table.slots[0].as_ref().expect("from slot").vruntime, 1);
    assert_eq!(
        table.slots[1].as_ref().expect("target slot").state,
        TaskState::Running
    );

    // The target was also at vruntime 0; after its tick both are at 1 and
    // the lower index (slot 0) gets the CPU back.
    let second = user_frame(USER_BASE + 0x300, USER_LIMIT - 0x300);
    assert_eq!(
        timer_select(&mut table, &second),
        TimerDecision::Switch { from: 1, to: 0 }
    );
    assert_eq!(table.current, 0);
    assert_eq!(table.slots[1].as_ref().expect("from slot").vruntime, 1);
}

#[test]
fn timer_select_keeps_a_lower_vruntime_current() {
    let mut table = ProcessTable::new();
    let mut first = fake_process(1, 0, TaskState::Running, 0);
    first.user = user_frame(USER_BASE + 0x100, USER_LIMIT - 0x100);
    table.slots[0] = Some(first);
    let mut target = runnable_with_user(2, 1);
    target.vruntime = 5;
    table.slots[1] = Some(target);
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(timer_select(&mut table, &saved), TimerDecision::Stay);
    assert_eq!(table.current, 0);
    assert_eq!(
        table.slots[0].as_ref().expect("current slot").state,
        TaskState::Running
    );
    assert_eq!(table.slots[0].as_ref().expect("current slot").vruntime, 1);
    assert_eq!(table.slots[1].as_ref().expect("target slot").vruntime, 5);
}

#[test]
fn timer_select_rejects_an_invalid_target_context() {
    let mut table = ProcessTable::new();
    let mut first = fake_process(1, 0, TaskState::Running, 0);
    first.user = user_frame(USER_BASE + 0x100, USER_LIMIT - 0x100);
    table.slots[0] = Some(first);
    let mut invalid = fake_process(2, 1, TaskState::Runnable, 0);
    invalid.user = user_frame(kernel_core::arch::x86_64::KERNEL_BASE, 0);
    table.slots[1] = Some(invalid);
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(timer_select(&mut table, &saved), TimerDecision::Stay);
    assert_eq!(table.current, 0);
    assert_eq!(
        table.slots[0].as_ref().expect("from slot").state,
        TaskState::Running
    );
    assert_eq!(table.slots[0].as_ref().expect("from slot").vruntime, 1);
    assert_eq!(
        table.slots[1].as_ref().expect("target slot").state,
        TaskState::Runnable
    );
    assert_eq!(
        table.slots[1].as_ref().expect("target slot").user.rip,
        kernel_core::arch::x86_64::KERNEL_BASE
    );
}

#[test]
fn timer_select_does_not_run_without_a_current_process() {
    let mut table = ProcessTable::new();
    table.slots[1] = Some(runnable_with_user(2, 1));
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(timer_select(&mut table, &saved), TimerDecision::Stay);
    assert_eq!(table.current, 0);
    assert_eq!(
        table.slots[1].as_ref().expect("target slot").state,
        TaskState::Runnable
    );
}

#[test]
fn timer_select_keeps_a_blocked_current_slot_untouched() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
    table.slots[1] = Some(runnable_with_user(2, 1));
    table.current = 0;

    let saved = user_frame(USER_BASE + 0x200, USER_LIMIT - 0x200);
    assert_eq!(timer_select(&mut table, &saved), TimerDecision::Stay);
    assert_eq!(table.current, 0);
    assert_eq!(
        table.slots[0].as_ref().expect("current slot").state,
        TaskState::Blocked
    );
    assert_eq!(table.slots[0].as_ref().expect("current slot").user.rip, 0);
    assert_eq!(table.slots[0].as_ref().expect("current slot").vruntime, 0);
}

#[test]
fn preemption_counter_tracks_switches() {
    let before = preemptions();
    note_preemption(1, 2);
    note_preemption(2, 1);
    assert_eq!(preemptions(), before + 2);
}

#[test]
fn wait_reaps_a_matching_zombie() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 7 << 8));
    slots[2] = Some(fake_process(3, 1, TaskState::Runnable, 0));

    assert_eq!(wait_child(&mut slots, 1, -1), Ok(Some((2, 7 << 8))));
    assert!(slots[1].is_none());
    assert_eq!(
        wait_child(&mut slots, 2, -1),
        Err(KernelError::Abi(Errno::ECHILD))
    );
}

#[test]
fn wait_reports_live_children_and_ignores_strangers() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    slots[2] = Some(fake_process(3, 2, TaskState::Zombie, 9));

    assert_eq!(wait_child(&mut slots, 1, -1), Ok(None));
    assert_eq!(wait_child(&mut slots, 1, 2), Ok(None));
    assert_eq!(
        wait_child(&mut slots, 1, 3),
        Err(KernelError::Abi(Errno::ECHILD))
    );
    // Another parent's zombie stays in the table.
    assert!(slots[2].is_some());
}

#[test]
fn wait_reaps_an_exact_zombie_only() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 5 << 8));

    assert_eq!(wait_child(&mut slots, 1, 2), Ok(Some((2, 5 << 8))));
    assert!(slots[1].is_none());
}

#[test]
fn free_slot_skips_the_pid_one_slot() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    assert_eq!(free_slot(&slots), Ok(1));
    slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    assert_eq!(free_slot(&slots), Ok(2));
    for slot in slots.iter_mut().skip(1) {
        *slot = Some(fake_process(2, 1, TaskState::Runnable, 0));
    }
    assert_eq!(free_slot(&slots), Err(KernelError::NoMemory));
    assert_eq!(
        free_slot(&slots).expect_err("full table").as_errno(),
        Errno::ENOMEM
    );
    // Even if slot 0 were empty, PID 1's slot is never handed out.
    slots[0] = None;
    assert_eq!(free_slot(&slots), Err(KernelError::NoMemory));
}

#[test]
fn fork_slot_reservation_fills_table_with_enomem_and_reuses_slots() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    let mut count = 0;
    for pid in 2..=MAX_PROCESSES as u64 {
        let slot = reserve_child_slot(&table).expect("free child slot");
        table.slots[slot] = Some(fake_process(pid, 1, TaskState::Runnable, 0));
        count += 1;
    }
    assert_eq!(count, MAX_PROCESSES - 1);
    assert_eq!(reserve_child_slot(&table), Err(KernelError::NoMemory));
    assert_eq!(
        reserve_child_slot(&table)
            .expect_err("full table")
            .as_errno(),
        Errno::ENOMEM
    );

    // Reaping frees the zombie slot; the next fork reuses the lowest hole.
    table.slots[5] = None;
    let reused = reserve_child_slot(&table).expect("reaped slot is reusable");
    assert_eq!(reused, 5);
    table.slots[reused] = Some(fake_process(
        MAX_PROCESSES as u64 + 1,
        1,
        TaskState::Runnable,
        0,
    ));
    assert_eq!(reserve_child_slot(&table), Err(KernelError::NoMemory));
}

#[test]
fn process_ids_track_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_ids(&table), (1, 0));

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(process_ids(&table), (2, 1));
}

#[test]
fn root_helpers_validate_and_update_the_current_slot() {
    use kernel_core::mem::PhysAddr;

    let mut table = ProcessTable::new();
    assert_eq!(process_root(&table), None);
    assert_eq!(
        set_root(&mut table, Frame::from_number(0x200)),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(process_root(&table), Some(Frame::from_number(0x102)));

    assert_eq!(
        set_root(&mut table, Frame::default()),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_root(&mut table, Frame(PhysAddr::new(0x1234))),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(process_root(&table), Some(Frame::from_number(0x102)));

    let new_root = Frame::from_number(0x400);
    assert_eq!(set_root(&mut table, new_root), Ok(()));
    assert_eq!(process_root(&table), Some(new_root));
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.root),
        Some(Frame::from_number(0x101))
    );
}

#[test]
fn current_root_is_none_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_root(), None);
    assert_eq!(
        set_current_root(Frame::from_number(0x100)),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(
        set_current_root(Frame::default()),
        Err(KernelError::WouldBlock)
    );
}

#[test]
fn current_pid_falls_back_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_pid(), 1);
    assert_eq!(current_ppid(), 0);
}

#[test]
fn fs_base_helpers_track_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_fs_base(&table), 0);
    assert_eq!(
        set_fs_base(&mut table, 0x7000),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(process_fs_base(&table), 0x2000);
    assert_eq!(set_fs_base(&mut table, 0xdead_0000), Ok(()));
    assert_eq!(process_fs_base(&table), 0xdead_0000);
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.fs_base),
        Some(0x1000)
    );
}

#[test]
fn current_fs_base_is_zero_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_fs_base(), 0);
    assert_eq!(set_current_fs_base(0x1234), Err(KernelError::WouldBlock));
}

#[test]
fn cwd_defaults_to_root_and_rejects_invalid_paths() {
    let mut cwd = Cwd::root();
    assert_eq!(cwd.as_str(), "/");
    assert_eq!(Cwd::default().as_str(), "/");
    assert_eq!(cwd.set("/tmp"), Ok(()));
    assert_eq!(cwd.as_str(), "/tmp");
    assert_eq!(cwd.set("./relative"), Err(KernelError::InvalidArgument));
    assert_eq!(cwd.set("/bad\0path"), Err(KernelError::InvalidArgument));

    let too_long = format!("/{}", "a".repeat(CWD_MAX));
    assert_eq!(
        cwd.set(&too_long),
        Err(KernelError::Abi(Errno::ENAMETOOLONG))
    );
    assert_eq!(cwd.as_str(), "/tmp");

    let max = format!("/{}", "a".repeat(CWD_MAX - 1));
    assert_eq!(max.len(), CWD_MAX);
    assert_eq!(cwd.set(&max), Ok(()));
    assert_eq!(cwd.as_str(), max);
}

#[test]
fn cwd_accepts_linux_path_max_and_max_length_components() {
    let mut cwd = Cwd::root();
    let component = "a".repeat(255);
    let mut path = String::new();
    for _ in 0..15 {
        path.push('/');
        path.push_str(&component);
    }
    assert_eq!(path.len(), 15 * 256);
    assert!(path.len() <= CWD_MAX);
    assert_eq!(cwd.set(&path), Ok(()));
    assert_eq!(cwd.as_str(), path);

    let too_long = format!("{path}/{}/x", "b".repeat(255));
    assert_eq!(
        cwd.set(&too_long),
        Err(KernelError::Abi(Errno::ENAMETOOLONG))
    );
    assert_eq!(cwd.as_str(), path);
}

#[test]
fn cwd_accessors_fall_back_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_cwd().as_str(), "/");
    assert_eq!(set_current_cwd("/tmp"), Err(KernelError::WouldBlock));
}

#[test]
fn cwd_helpers_track_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_cwd(&table).as_str(), "/");
    assert_eq!(set_cwd(&mut table, "/tmp"), Err(KernelError::WouldBlock));

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(set_cwd(&mut table, "/etc"), Ok(()));
    assert_eq!(process_cwd(&table).as_str(), "/etc");
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.cwd.clone()),
        Some(Cwd::root())
    );
}

#[test]
fn fs_root_defaults_to_root_and_rejects_invalid_paths() {
    let mut root = Cwd::root();
    assert_eq!(root.as_str(), "/");
    assert_eq!(root.set("/mnt"), Ok(()));
    assert_eq!(root.as_str(), "/mnt");
    assert_eq!(root.set("relative"), Err(KernelError::InvalidArgument));
    assert_eq!(root.set("/bad\0path"), Err(KernelError::InvalidArgument));

    let too_long = format!("/{}", "a".repeat(CWD_MAX));
    assert_eq!(
        root.set(&too_long),
        Err(KernelError::Abi(Errno::ENAMETOOLONG))
    );
    assert_eq!(root.as_str(), "/mnt");
}

#[test]
fn fs_root_accessors_fall_back_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_fs_root().as_str(), "/");
    assert_eq!(set_current_fs_root("/mnt"), Err(KernelError::WouldBlock));
}

#[test]
fn fs_root_is_per_process_and_shared_by_threads_across_exec_reset() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    assert_eq!(process_fs_root(&table).as_str(), "/");
    assert_eq!(
        set_fs_root(&mut table, "/mnt"),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Running, 0));
    table.slots[2] = Some(thread_process(3, 1, 0, TaskState::Runnable));
    table.current = 0;
    assert_eq!(set_fs_root(&mut table, "/mnt"), Ok(()));
    assert_eq!(process_fs_root(&table).as_str(), "/mnt");
    // The sibling process keeps its own root.
    table.current = 1;
    assert_eq!(process_fs_root(&table).as_str(), "/");
    // A thread uses the leader's root.
    table.current = 2;
    assert_eq!(process_fs_root(&table).as_str(), "/mnt");

    // `execve` only resets the VMA table; the logical root survives.
    reset_slot(0);
    reset_slot(2);
    table.current = 0;
    assert_eq!(process_fs_root(&table).as_str(), "/mnt");
}

#[test]
fn signal_mask_operations_block_unblock_and_set() {
    assert_eq!(signal_mask_after(0b0011, 0b1100, 0), Ok(0b1111));
    assert_eq!(signal_mask_after(0b1111, 0b0101, 1), Ok(0b1010));
    assert_eq!(signal_mask_after(0b1111, 0b0101, 2), Ok(0b0101));
    assert_eq!(
        signal_mask_after(0, 0, 3),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn signal_helpers_track_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_sig_blocked(&table), 0);
    assert_eq!(
        set_sig_blocked(&mut table, 0x55),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(set_sig_blocked(&mut table, 0x55), Ok(()));
    assert_eq!(process_sig_blocked(&table), 0x55);
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.sig_blocked),
        Some(0)
    );
}

#[test]
fn sigchld_wakes_only_a_blocked_parent_with_a_handler() {
    let handler = SigAction {
        handler: 0x0040_1000,
        restorer: 0x0040_2000,
        ..SigAction::default()
    };
    let mut process = fake_process(2, 1, TaskState::Blocked, 0);
    assert!(!wake_for_sigchld(&mut process, SigAction::default()));
    assert_eq!(process.state, TaskState::Blocked);

    process.sig_blocked = SIGCHLD_BIT;
    assert!(!wake_for_sigchld(&mut process, handler));
    assert_eq!(process.state, TaskState::Blocked);

    process.sig_blocked = 0;
    assert!(wake_for_sigchld(&mut process, handler));
    assert_eq!(process.state, TaskState::Runnable);

    let mut running = fake_process(3, 1, TaskState::Running, 0);
    assert!(!wake_for_sigchld(&mut running, handler));
    assert_eq!(running.state, TaskState::Running);
}

#[test]
fn child_exit_marks_the_parent_pending_without_reaping() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 3));
    table.slots[2] = Some(fake_process(3, 1, TaskState::Runnable, 0));
    set_action_for_slot(
        0,
        SIGCHLD,
        SigAction {
            handler: 0x0040_1000,
            restorer: 0x0040_2000,
            ..SigAction::default()
        },
    );

    note_child_exit(&mut table, 1, 2, 2);

    let parent = table.slots[0].as_ref().expect("parent slot");
    assert_ne!(parent.sig_pending & SIGCHLD_BIT, 0);
    assert_eq!(parent.state, TaskState::Runnable);
    assert!(table.slots[1].is_some());
    assert_eq!(
        table.slots[1].as_ref().map(|process| process.exit_status),
        Some(3)
    );
    clear_actions_for_slot(0);
}

#[test]
fn sigchld_wakes_a_blocked_sigtimedwait() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let _pending = super::pending::PENDING_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    let mut parent = fake_process(1, 0, TaskState::Blocked, 0);
    parent.sig_blocked = SIGCHLD_BIT;
    table.slots[0] = Some(parent);
    table.slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 0));
    assert!(super::pending::set_pending(
        0,
        super::pending::Pending::SignalWait {
            mask: SIGCHLD_BIT,
            info_ptr: 0,
            deadline_ns: None,
        }
    ));

    note_child_exit(&mut table, 1, 2, 2);

    let parent = table.slots[0].as_ref().expect("parent slot");
    assert_ne!(parent.sig_pending & SIGCHLD_BIT, 0);
    assert_eq!(parent.state, TaskState::Runnable);
    super::pending::clear_pending(0);
}

#[test]
fn signal_actions_are_per_slot_and_survive_fork() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let action = SigAction {
        handler: 0x0040_1000,
        flags: 0,
        restorer: 0x0040_2000,
        mask: 0x20,
    };
    clear_actions_for_slot(5);
    clear_actions_for_slot(6);
    set_action_for_slot(5, SIGTERM, action);
    assert_eq!(action_for_slot(5, SIGTERM), action);
    assert_eq!(action_for_slot(6, SIGTERM), SigAction::default());

    copy_actions_for_slot(5, 6);
    assert_eq!(action_for_slot(6, SIGTERM), action);

    clear_actions_for_slot(6);
    assert_eq!(action_for_slot(6, SIGTERM), SigAction::default());
    clear_actions_for_slot(5);
}

#[test]
fn exec_resets_captured_handlers_but_keeps_sig_ign() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let handler = SigAction {
        handler: 0x0040_1000,
        restorer: 0x0040_2000,
        ..SigAction::default()
    };
    let ignore = SigAction {
        handler: SIG_IGN,
        ..SigAction::default()
    };
    clear_actions_for_slot(7);
    set_action_for_slot(7, SIGTERM, handler);
    set_action_for_slot(7, SIGCHLD, ignore);

    reset_actions_for_exec(7);

    assert_eq!(action_for_slot(7, SIGTERM), SigAction::default());
    assert_eq!(action_for_slot(7, SIGCHLD), ignore);
    clear_actions_for_slot(7);
}

#[test]
fn parent_auto_reap_honours_explicit_sig_ign_and_nocldwait() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    assert!(!parent_auto_reaps(&table, 1));
    set_action_for_slot(
        0,
        SIGCHLD,
        SigAction {
            handler: SIG_IGN,
            ..SigAction::default()
        },
    );
    assert!(parent_auto_reaps(&table, 1));
    set_action_for_slot(
        0,
        SIGCHLD,
        SigAction {
            flags: u64::from(kernel_abi::signal::action::SA_NOCLDWAIT),
            ..SigAction::default()
        },
    );
    assert!(parent_auto_reaps(&table, 1));
    clear_actions_for_slot(0);
    assert!(!parent_auto_reaps(&table, 1));
    assert!(!parent_auto_reaps(&table, 0));
    assert!(!parent_auto_reaps(&table, 99));
}

#[test]
fn wait_sigmask_swaps_the_mask_and_reports_a_deliverable_signal() {
    let _signal = SIGNAL_TEST_LOCK.lock();
    let _table = super::test_support::TABLE_TEST_LOCK.lock();
    let _pending = super::pending::PENDING_TEST_LOCK.lock();
    super::test_support::clear();
    super::test_support::install(0, 1, TaskState::Running);
    super::test_support::set_current(0);
    super::test_support::set_sig_blocked(0, SIGCHLD_BIT);
    super::test_support::set_sig_pending(0, SIGCHLD_BIT);
    set_action_for_slot(
        0,
        SIGCHLD,
        SigAction {
            handler: 0x0040_1000,
            ..SigAction::default()
        },
    );

    assert_eq!(begin_wait_sigmask(0), Ok(true));
    {
        let table = PROCESSES.lock();
        let parent = table.slots[0].as_ref().expect("process slot");
        assert_eq!(parent.sig_blocked, 0);
        assert!(parent.in_sigsuspend);
        assert_eq!(parent.sigsuspend_old_mask, SIGCHLD_BIT);
    }
    assert_eq!(end_wait_sigmask(), Ok(()));
    {
        let table = PROCESSES.lock();
        let parent = table.slots[0].as_ref().expect("process slot");
        assert_eq!(parent.sig_blocked, SIGCHLD_BIT);
        assert!(!parent.in_sigsuspend);
        assert_eq!(parent.sigsuspend_old_mask, 0);
    }
    clear_actions_for_slot(0);
    super::test_support::clear();
}

#[test]
fn poll_timeout_restores_the_temporary_wait_sigmask() {
    let _table = super::test_support::TABLE_TEST_LOCK.lock();
    let _pending = super::pending::PENDING_TEST_LOCK.lock();
    super::test_support::clear();
    super::test_support::install(0, 1, TaskState::Blocked);
    super::test_support::set_current(0);
    super::test_support::set_sig_blocked(0, SIGCHLD_BIT);
    assert_eq!(begin_wait_sigmask(0), Ok(false));
    assert!(set_pending(
        0,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: Some(0),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(super::test_support::complete(0, &mut frame));
    assert_eq!(frame.rax, 0);
    {
        let table = PROCESSES.lock();
        let process = table.slots[0].as_ref().expect("process slot");
        assert_eq!(process.sig_blocked, SIGCHLD_BIT);
        assert!(!process.in_sigsuspend);
    }
    super::test_support::clear();
}

#[test]
fn begin_sigsuspend_before_init_does_not_block() {
    assert!(!INIT.is_completed());
    assert_eq!(begin_sigsuspend(0), Ok(true));
    assert_eq!(reset_signals_for_exec(), Err(KernelError::WouldBlock));
    assert_eq!(current_sig_pending(), 0);
    assert_eq!(
        set_signal_action(SIGTERM, SigAction::default()),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(signal_action(SIGTERM), SigAction::default());
    assert_eq!(
        set_signal_action(
            SIGKILL,
            SigAction {
                handler: 2,
                ..SigAction::default()
            }
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_signal_action(
            SIGSTOP,
            SigAction {
                handler: 2,
                ..SigAction::default()
            }
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_signal_action(0, SigAction::default()),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn umask_roundtrips_through_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_umask(&table), DEFAULT_UMASK);
    assert_eq!(
        update_umask(&mut table, 0o077),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.current = 0;
    assert_eq!(update_umask(&mut table, 0o077), Ok(DEFAULT_UMASK));
    assert_eq!(process_umask(&table), 0o077);
    assert_eq!(update_umask(&mut table, DEFAULT_UMASK), Ok(0o077));
}

#[test]
fn umask_getters_fall_back_before_init() {
    assert!(!INIT.is_completed());
    assert_eq!(current_umask(), DEFAULT_UMASK);
    assert_eq!(set_current_umask(0o077), Err(KernelError::WouldBlock));
}

#[test]
fn pid_lookup_handles_pid_one_and_table_slots() {
    assert!(pid_exists(0));
    assert!(pid_exists(1));
    assert!(pid_exists(-1));
    assert!(!pid_exists(999));

    let mut table = ProcessTable::new();
    assert!(!target_exists(&table, 1));
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    if let Some(child) = table.slots[1].as_mut() {
        child.pgid = 1;
    }
    table.current = 1;
    assert!(target_exists(&table, 2));
    assert!(target_exists(&table, 0));
    assert!(target_exists(&table, -1));
    assert!(!target_exists(&table, -7));
    assert!(!target_exists(&table, 3));
}

#[test]
fn kill_targets_pid_group_and_current_group() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Blocked, 0));
    table.slots[2] = Some(fake_process(3, 1, TaskState::Runnable, 0));
    if let Some(child) = table.slots[1].as_mut() {
        child.pgid = 2;
    }
    if let Some(child) = table.slots[2].as_mut() {
        child.pgid = 1;
    }
    table.current = 2;

    // pid > 0: set the pending bit and wake a blocked target.
    assert_eq!(send_signal_in(&mut table, 2, SIGTERM), Ok(()));
    let target = table.slots[1].as_ref().expect("target");
    assert_ne!(target.sig_pending & signals::signal_bit(SIGTERM), 0);
    assert_eq!(target.state, TaskState::Runnable);

    // pid == 0: the caller's group (1) reaches slots 0 and 2.
    assert_eq!(send_signal_in(&mut table, 0, SIGINT), Ok(()));
    assert_ne!(
        table.slots[0]
            .as_ref()
            .map(|process| process.sig_pending & signals::signal_bit(SIGINT)),
        Some(0)
    );
    assert_ne!(
        table.slots[2]
            .as_ref()
            .map(|process| process.sig_pending & signals::signal_bit(SIGINT)),
        Some(0)
    );
    assert_eq!(
        table.slots[1]
            .as_ref()
            .map(|process| process.sig_pending & signals::signal_bit(SIGINT)),
        Some(0)
    );

    // pid < 0: group -pid.
    assert_eq!(send_signal_in(&mut table, -2, SIGHUP), Ok(()));
    assert_ne!(
        table.slots[1]
            .as_ref()
            .map(|process| process.sig_pending & signals::signal_bit(SIGHUP)),
        Some(0)
    );

    // Signal 0 only checks existence.
    assert_eq!(send_signal_in(&mut table, 1, 0), Ok(()));
    assert_eq!(
        send_signal_in(&mut table, 99, 0),
        Err(KernelError::Abi(Errno::ESRCH))
    );
    assert_eq!(
        send_signal_in(&mut table, -99, SIGTERM),
        Err(KernelError::Abi(Errno::ESRCH))
    );

    // A blocked target does not wake, but the signal is still queued.
    if let Some(child) = table.slots[1].as_mut() {
        child.state = TaskState::Blocked;
        child.sig_blocked = signals::signal_bit(SIGUSR1);
    }
    assert_eq!(send_signal_in(&mut table, 2, SIGUSR1), Ok(()));
    let target = table.slots[1].as_ref().expect("target");
    assert_eq!(target.state, TaskState::Blocked);
    assert_ne!(target.sig_pending & signals::signal_bit(SIGUSR1), 0);
}

#[test]
fn tgkill_requires_matching_tgid_and_tid() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    assert_eq!(send_signal_in(&mut table, 1, 0), Ok(()));
    assert_eq!(
        send_signal_in(&mut table, 2, 0),
        Err(KernelError::Abi(Errno::ESRCH))
    );
    // The public wrapper rejects non-matching IDs before the table lock.
    assert_eq!(tgkill(1, 2, 0), Err(KernelError::Abi(Errno::ESRCH)));
}

#[test]
fn signal_delivery_ignores_terminates_and_keeps_handlers() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[1] = Some(fake_process(2, 1, TaskState::Running, 0));
    table.current = 1;

    // SIGWINCH has a default-ignore disposition.
    if let Some(process) = table.slots[1].as_mut() {
        process.sig_pending = signals::signal_bit(SIGWINCH);
    }
    assert_eq!(
        deliver_pending(&mut table, 1, core::ptr::null_mut()),
        DeliveryOutcome::Keep
    );
    assert_eq!(
        table.slots[1].as_ref().map(|process| process.sig_pending),
        Some(0)
    );

    // A handled signal stays pending because host tests have no user stack
    // to build the 200-byte frame.
    set_action_for_slot(
        1,
        SIGCHLD,
        SigAction {
            handler: 0x0040_1000,
            restorer: 0x0040_2000,
            ..SigAction::default()
        },
    );
    if let Some(process) = table.slots[1].as_mut() {
        process.sig_pending = SIGCHLD_BIT;
    }
    assert_eq!(
        deliver_pending(&mut table, 1, core::ptr::null_mut()),
        DeliveryOutcome::Keep
    );
    assert_ne!(
        table.slots[1].as_ref().map(|process| process.sig_pending),
        Some(0)
    );

    // A blocked pending signal is not delivered and stays queued.
    if let Some(process) = table.slots[1].as_mut() {
        process.sig_pending = signals::signal_bit(SIGTERM);
        process.sig_blocked = signals::signal_bit(SIGTERM);
    }
    assert_eq!(
        deliver_pending(&mut table, 1, core::ptr::null_mut()),
        DeliveryOutcome::Keep
    );
    assert_ne!(
        table.slots[1].as_ref().map(|process| process.sig_pending),
        Some(0)
    );

    // SIGTERM terminates with the raw POSIX status and wakes the parent.
    table.slots[0] = Some(fake_process(1, 0, TaskState::Blocked, 0));
    if let Some(process) = table.slots[1].as_mut() {
        process.sig_pending = signals::signal_bit(SIGTERM);
        process.sig_blocked = 0;
    }
    assert_eq!(
        deliver_pending(&mut table, 1, core::ptr::null_mut()),
        DeliveryOutcome::Died
    );
    let dead = table.slots[1].as_ref().expect("dead slot");
    assert_eq!(dead.state, TaskState::Zombie);
    assert_eq!(dead.exit_status, SIGTERM as i32);
    assert_eq!(dead.sig_pending, 0);
    let parent = table.slots[0].as_ref().expect("parent");
    assert_ne!(parent.sig_pending & SIGCHLD_BIT, 0);
    clear_actions_for_slot(1);
}

#[test]
fn sigkill_terminates_even_when_blocked() {
    let _guard = SIGNAL_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[1] = Some(fake_process(2, 1, TaskState::Running, 0));
    table.current = 1;
    if let Some(process) = table.slots[1].as_mut() {
        process.sig_pending = signals::signal_bit(SIGKILL);
        process.sig_blocked = signals::signal_bit(SIGKILL);
    }
    assert_eq!(
        deliver_pending(&mut table, 1, core::ptr::null_mut()),
        DeliveryOutcome::Died
    );
    let dead = table.slots[1].as_ref().expect("dead slot");
    assert_eq!(dead.state, TaskState::Zombie);
    assert_eq!(dead.exit_status, SIGKILL as i32);
}

#[test]
fn exit_and_signal_wait_status_use_the_posix_encoding() {
    assert_eq!(signals::exit_status_from_code(0), 0);
    assert_eq!(signals::exit_status_from_code(7), 0x700);
    assert_eq!(signals::exit_status_from_code(255), 0xff00);
    assert_eq!(signals::signal_exit_status(SIGTERM, false), 15);
    assert_eq!(signals::signal_exit_status(SIGSEGV, true), 0x8b);
}

#[test]
fn brk_and_mmap_before_init_fall_back_or_fail() {
    assert!(!INIT.is_completed());
    assert_eq!(current_brk(), USER_BASE);
    assert_eq!(brk(0), Ok(USER_BASE));
    assert_eq!(brk(USER_BASE), Err(KernelError::WouldBlock));
    assert_eq!(
        mmap(0, 0, 0, 0, -1, 0),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        mmap(0, PAGE_SIZE as u64, 3, 0x22, -1, 0),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(current_mmap_base(), USER_STACK_BOTTOM);
    assert_eq!(
        set_current_mmap_base(USER_STACK_BOTTOM),
        Err(KernelError::WouldBlock)
    );
}

#[test]
fn brk_shrink_releases_only_fully_unused_pages() {
    let page = PAGE_SIZE as u64;
    let base = USER_BASE + 4 * page;
    assert_eq!(brk_shrink_range_for_test(base, base), None);
    assert_eq!(brk_shrink_range_for_test(base, base + 1), None);
    assert_eq!(
        brk_shrink_range_for_test(base + 2 * page, base),
        Some((base, base + 2 * page))
    );
    // The partial page that still contains bytes below the new break stays.
    assert_eq!(
        brk_shrink_range_for_test(base + 2 * page, base + page / 2),
        Some((base + page, base + 2 * page))
    );
    assert_eq!(
        brk_shrink_range_for_test(base + page, base + page - 1),
        None
    );
}

#[test]
fn brk_limit_reserves_one_guard_page() {
    assert_eq!(
        brk_limit(USER_STACK_BOTTOM),
        USER_STACK_BOTTOM - PAGE_SIZE as u64
    );
    assert_eq!(brk_limit(PAGE_SIZE as u64 - 1), 0);
    assert_eq!(brk_limit(0), 0);
}

#[test]
fn mmap_placement_grows_down_and_respects_the_guard() {
    let base = USER_STACK_BOTTOM;
    let page = PAGE_SIZE as u64;
    assert_eq!(mmap_placement(USER_BASE, base, page), Some(base - page));
    // Unaligned lengths round up to one page.
    assert_eq!(mmap_placement(USER_BASE, base, 1), Some(base - page));
    assert_eq!(mmap_placement(USER_BASE, base, 0), None);
    assert_eq!(mmap_placement(USER_BASE, base, u64::MAX), None);
    // The first mapping cannot reach USER_BASE once the guard page is
    // taken into account.
    assert_eq!(mmap_placement(USER_BASE, base, base - USER_BASE), None);
    // One guard page must stay above the break.
    assert_eq!(mmap_placement(base - page, base, page), None);
    assert_eq!(
        mmap_placement(base - 2 * page, base, page),
        Some(base - page)
    );
}

#[test]
fn brk_and_mmap_helpers_track_the_current_slot() {
    let mut table = ProcessTable::new();
    assert_eq!(process_brk(&table), USER_BASE);
    assert_eq!(process_mmap_base(&table), USER_STACK_BOTTOM);
    assert_eq!(
        set_brk(&mut table, USER_BASE + 0x1000),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(
        set_mmap_base(&mut table, USER_STACK_BOTTOM - PAGE_SIZE as u64),
        Err(KernelError::WouldBlock)
    );

    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    assert_eq!(process_brk(&table), 0x0060_0000);
    assert_eq!(process_mmap_base(&table), USER_STACK_BOTTOM);

    assert_eq!(set_brk(&mut table, USER_BASE + 0x5000), Ok(()));
    assert_eq!(process_brk(&table), USER_BASE + 0x5000);
    assert_eq!(
        set_brk(&mut table, USER_STACK_BOTTOM + 1),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_brk(&mut table, USER_BASE - 1),
        Err(KernelError::InvalidArgument)
    );

    let new_base = USER_STACK_BOTTOM - PAGE_SIZE as u64;
    assert_eq!(set_mmap_base(&mut table, new_base), Ok(()));
    assert_eq!(process_mmap_base(&table), new_base);
    assert_eq!(
        set_mmap_base(&mut table, new_base + 1),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_mmap_base(&mut table, USER_BASE - PAGE_SIZE as u64),
        Err(KernelError::InvalidArgument)
    );

    assert_eq!(
        table.slots[0].as_ref().map(|process| process.brk),
        Some(0x0060_0000)
    );
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.mmap_base),
        Some(USER_STACK_BOTTOM)
    );
}

#[test]
fn munmap_and_mprotect_are_noops() {
    assert_eq!(munmap(USER_BASE, 0x1000), Ok(()));
    assert_eq!(mprotect(USER_BASE, 0x1000, 0), Ok(()));
}

#[test]
fn init_rejects_invalid_arguments_without_creating_processes() {
    assert_eq!(
        init(Frame::default(), 0x8000, USER_BASE),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        init(Frame::from_number(0x100), 0, USER_BASE),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        init(Frame::from_number(0x100), 0x8000, USER_STACK_BOTTOM + 1),
        Err(KernelError::InvalidArgument)
    );
    assert!(!INIT.is_completed());
}

#[test]
fn kernel_stacks_are_aligned_and_distinct() {
    let slots = [0usize, 1, 2, 3, 7, 31, MAX_PROCESSES - 1];
    let mut tops = [0u64; 7];
    for (index, slot) in slots.iter().enumerate() {
        let value = kernel_stack_top(*slot).expect("kernel stack");
        assert_eq!(value % 16, 0);
        assert_ne!(value, 0);
        tops[index] = value;
    }
    tops.sort_unstable();
    for pair in tops.windows(2) {
        assert_ne!(pair[0], pair[1]);
    }
    for slot in slots {
        super::table::release_kernel_stack(slot);
    }
    assert_eq!(kernel_stack_top(MAX_PROCESSES), None);
}

#[test]
fn process_tables_fit_the_documented_static_footprint() {
    use core::mem::size_of;

    let process_slot = size_of::<Option<Process>>();
    assert!((1024..=2048).contains(&process_slot));
    let process_table = MAX_PROCESSES * process_slot;
    assert!(process_table <= 6 * 1024 * 1024);

    assert_eq!(size_of::<Vma>(), 56);
    assert_eq!(size_of::<Option<Vma>>(), 56);
    // VMA tables are heap-backed and created lazily per process slot; only
    // the optional table headers live in the static array.
    let vma_table = MAX_PROCESSES * size_of::<Option<VmaTable>>();
    assert!(vma_table <= 64 * 1024);

    assert_eq!(size_of::<Option<Pending>>(), 56);
    let pending_table = MAX_PROCESSES * size_of::<Option<Pending>>();
    assert!(pending_table <= 128 * 1024);

    assert_eq!(size_of::<SigAction>(), 32);
    let signal_table = MAX_PROCESSES * crate::signals::SIGNAL_COUNT * size_of::<SigAction>();
    assert!(signal_table <= 6 * 1024 * 1024);

    let stack_tops = MAX_PROCESSES * size_of::<Option<alloc::boxed::Box<[u128]>>>();
    assert!(stack_tops <= 64 * 1024);
    // Each slot can own a lazily heap-allocated 128 KiB kernel stack; unused
    // or reaped slots cost only their nullable box entry in the static table.
    assert_eq!(MAX_PROCESSES * KERNEL_STACK_SIZE, 256 * 1024 * 1024);
    // The static early child pool in kernel-core stays fixed at 31 * 16 KiB =
    // 496 KiB, plus the 16 KiB native syscall stack; the rest of the slots use
    // the lazily allocated heap stacks.
    let child_stacks = kernel_core::arch::x86_64::syscall::CHILD_STACK_COUNT
        * kernel_core::arch::x86_64::syscall::CHILD_STACK_SIZE;
    assert_eq!(child_stacks, 496 * 1024);
    let syscall_stack = kernel_core::arch::x86_64::syscall::SYSCALL_STACK_SIZE;

    // FD_TABLES keeps only the slot-to-box index in BSS; each table is
    // allocated lazily on the heap on first use.
    let fd_tables = crate::fd::FD_TABLE_STATIC_BYTES;
    assert_eq!(fd_tables, MAX_PROCESSES * 8);
    assert_eq!(crate::fd::FD_MAX, 4096);

    // Static tables fit the bounded BSS budget; per-process VMA storage,
    // descriptor tables and kernel stacks are heap-backed.
    let total = process_table
        + fd_tables
        + vma_table
        + pending_table
        + signal_table
        + stack_tops
        + child_stacks
        + syscall_stack;
    assert!(total <= 16 * 1024 * 1024);
}

#[test]
fn rlimits_are_stored_validated_and_visible_to_enforcement_hooks() {
    use core::sync::atomic::Ordering;

    use kernel_abi::structs::Rlimit;

    let _guard = super::test_support::TABLE_TEST_LOCK.lock();
    super::test_support::clear();
    super::table::INIT_OK.store(true, Ordering::Release);
    super::test_support::install(0, 1, TaskState::Running);

    assert_eq!(
        current_rlimit(RLIMIT_NOFILE).unwrap().rlim_cur,
        crate::fd::FD_MAX as u64
    );
    assert_eq!(current_rlimit(RLIMIT_AS).unwrap().rlim_cur, u64::MAX);
    assert_eq!(
        current_rlimit(RLIMIT_STACK).unwrap().rlim_cur,
        8 * 1024 * 1024
    );
    assert_eq!(
        current_rlimit(16).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        set_current_rlimit(
            RLIMIT_NOFILE,
            Rlimit {
                rlim_cur: 256,
                rlim_max: 128,
            }
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    let previous = set_current_rlimit(
        RLIMIT_NOFILE,
        Rlimit {
            rlim_cur: 128,
            rlim_max: crate::fd::FD_MAX as u64,
        },
    )
    .unwrap();
    assert_eq!(previous.rlim_cur, crate::fd::FD_MAX as u64);
    assert_eq!(current_rlimit(RLIMIT_NOFILE).unwrap().rlim_cur, 128);
    assert_eq!(rlimit_cur_for_slot(0, RLIMIT_NOFILE as usize), 128);

    // A non-root process cannot raise the hard limit without CAP_SYS_RESOURCE.
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.caps = CapabilitySets::empty();
    super::test_support::set_credentials(0, creds);
    assert_eq!(
        set_current_rlimit(
            RLIMIT_NOFILE,
            Rlimit {
                rlim_cur: 128,
                rlim_max: crate::fd::FD_MAX as u64 + 1,
            }
        )
        .unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );

    super::table::INIT_OK.store(false, Ordering::Release);
    super::test_support::clear();
}

#[test]
fn process_fpu_starts_at_the_default_and_copies_by_value() {
    let mut parent = fake_process(1, 0, TaskState::Running, 0);
    assert_eq!(parent.fpu.as_bytes(), fpu::default_state().as_bytes());

    parent.fpu.as_mut_bytes()[2] = 0xaa;
    let child = parent.clone();
    assert_eq!(child.fpu.as_bytes(), parent.fpu.as_bytes());
    assert_eq!(child.fpu.as_bytes()[2], 0xaa);
    assert_ne!(child.fpu.as_bytes(), fpu::default_state().as_bytes());
}

#[test]
fn reset_fpu_for_exec_requires_the_process_table() {
    assert!(!INIT.is_completed());
    assert_eq!(reset_fpu_for_exec(), Err(KernelError::WouldBlock));
}

#[test]
fn pgid_and_sid_queries_use_the_process_table() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    if let Some(child) = table.slots[1].as_mut() {
        child.pgid = 1;
        child.sid = 1;
    }

    assert_eq!(pgid_from_table(&table, 0, |process| process.pgid), Ok(1));
    assert_eq!(pgid_from_table(&table, 2, |process| process.pgid), Ok(1));
    assert_eq!(pgid_from_table(&table, 0, |process| process.sid), Ok(1));
    assert_eq!(pgid_from_table(&table, 1, |process| process.sid), Ok(1));
    assert_eq!(
        pgid_from_table(&table, 99, |process| process.pgid),
        Err(KernelError::Abi(Errno::ESRCH))
    );
    assert_eq!(
        pgid_from_table(&table, -1, |process| process.pgid),
        Err(KernelError::Abi(Errno::ESRCH))
    );
}

#[test]
fn setpgid_moves_the_caller_and_rejects_strangers() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.slots[2] = Some(fake_process(3, 2, TaskState::Runnable, 0));
    table.current = 1;
    for slot in table.slots.iter_mut().flatten() {
        slot.pgid = 1;
        slot.sid = 1;
    }
    // PID 1 already leads its group.
    table.current = 0;
    assert_eq!(
        setpgid_in(&mut table, 0, 0),
        Err(KernelError::Abi(Errno::EPERM))
    );
    table.current = 1;

    // The caller creates group 2 for itself.
    assert_eq!(setpgid_in(&mut table, 0, 0), Ok(()));
    assert_eq!(table.slots[1].as_ref().map(|process| process.pgid), Some(2));
    // Repeating the call after the child is already in its own group is a
    // successful no-op (bash does this in both parent and child).
    assert_eq!(setpgid_in(&mut table, 0, 0), Ok(()));
    // A parent may move its child into an existing group of the session.
    assert_eq!(setpgid_in(&mut table, 3, 2), Ok(()));
    assert_eq!(table.slots[2].as_ref().map(|process| process.pgid), Some(2));
    // A stranger (not the caller nor a direct child) is refused.
    assert_eq!(
        setpgid_in(&mut table, 1, 2),
        Err(KernelError::Abi(Errno::EPERM))
    );
    // Unknown PIDs and negative groups are rejected.
    assert_eq!(
        setpgid_in(&mut table, 99, 0),
        Err(KernelError::Abi(Errno::ESRCH))
    );
    assert_eq!(
        setpgid_in(&mut table, 0, -1),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    // A group that does not exist cannot be joined.
    assert_eq!(
        setpgid_in(&mut table, 0, 77),
        Err(KernelError::Abi(Errno::EPERM))
    );
}

#[test]
fn setsid_starts_a_session_and_rejects_leaders() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    assert_eq!(setsid_in(&mut table), Err(KernelError::Abi(Errno::EPERM)));

    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    table.current = 1;
    if let Some(process) = table.slots[1].as_mut() {
        process.pgid = 1;
        process.sid = 1;
    }
    assert_eq!(setsid_in(&mut table), Ok(2));
    assert_eq!(table.slots[1].as_ref().map(|process| process.pgid), Some(2));
    assert_eq!(table.slots[1].as_ref().map(|process| process.sid), Some(2));
    assert_eq!(setsid_in(&mut table), Err(KernelError::Abi(Errno::EPERM)));
    assert_eq!(pgid_from_table(&table, 0, |process| process.sid), Ok(2));
}

#[test]
fn threads_share_leader_resources_and_keep_their_tid() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(thread_process(2, 1, 0, TaskState::Runnable));
    table.current = 1;

    assert_eq!(resource_index(&table), Some(0));
    assert_eq!(process_tgid(&table), 1);
    assert_eq!(process_ids(&table), (2, 1));
    // TLS stays per thread even though every other resource follows the leader.
    assert_eq!(process_fs_base(&table), 0x2000);

    assert_eq!(set_brk(&mut table, USER_BASE + 0x3000), Ok(()));
    assert_eq!(process_brk(&table), USER_BASE + 0x3000);
    assert_eq!(
        table.slots[0].as_ref().map(|process| process.brk),
        Some(USER_BASE + 0x3000)
    );
    assert_eq!(
        table.slots[1].as_ref().map(|process| process.brk),
        Some(0x0060_0000)
    );

    assert_eq!(set_cwd(&mut table, "/tmp"), Ok(()));
    assert_eq!(process_cwd(&table).as_str(), "/tmp");
    assert_eq!(
        table.slots[1].as_ref().map(|process| process.cwd.clone()),
        Some(Cwd::root())
    );

    reset_slot(0);
    reset_slot(1);
    assert_eq!(
        with_table(0, |vmas| vmas.insert(Vma::anon(
            0x1000_0000,
            0x1000_1000,
            3
        ))),
        Some(Ok(()))
    );
    assert_eq!(with_table(0, |vmas| vmas.len()), Some(1));
    assert_eq!(with_table(1, |vmas| vmas.len()), Some(0));
    reset_slot(0);
}

#[test]
fn wait_ignores_thread_slots_and_reaps_the_group_leader() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    slots[1] = Some(fake_process(2, 1, TaskState::Running, 0));
    slots[2] = Some(thread_process(3, 2, 1, TaskState::Zombie));
    if let Some(thread) = slots[2].as_mut() {
        thread.ppid = 1;
    }

    // The thread zombie is not a child of PID 1 and the leader is alive.
    assert_eq!(wait_child(&mut slots, 1, -1), Ok(None));
    assert!(slots[2].is_some());

    if let Some(leader) = slots[1].as_mut() {
        leader.state = TaskState::Zombie;
        leader.exit_status = 5 << 8;
    }
    assert_eq!(wait_child(&mut slots, 1, -1), Ok(Some((2, 5 << 8))));
    assert!(slots[1].is_none());
}

#[test]
fn wait_cannot_reap_a_zombie_leader_with_live_threads() {
    let mut slots = alloc::vec![None; MAX_PROCESSES];
    slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    slots[1] = Some(fake_process(2, 1, TaskState::Zombie, 4 << 8));
    slots[2] = Some(thread_process(3, 2, 1, TaskState::Runnable));
    if let Some(thread) = slots[2].as_mut() {
        thread.ppid = 1;
    }

    assert_eq!(wait_child(&mut slots, 1, 2), Ok(None));
    assert!(slots[1].is_some());

    slots[2] = None;
    assert_eq!(wait_child(&mut slots, 1, 2), Ok(Some((2, 4 << 8))));
}

#[test]
fn thread_exit_frees_only_its_slot() {
    let _guard = super::test_support::TABLE_TEST_LOCK.lock();
    super::test_support::clear();
    super::test_support::install(0, 10, TaskState::Running);
    super::test_support::install_thread(1, 11, 10, 0, TaskState::Running);
    super::test_support::set_current(1);

    assert_eq!(exit(3), 0);
    assert_eq!(super::test_support::state(0), Some(TaskState::Running));
    assert_eq!(super::test_support::state(1), None);
    let leader_sig = {
        let table = PROCESSES.lock();
        table.slots[0].as_ref().map(|process| process.sig_pending)
    };
    assert_eq!(leader_sig, Some(0));
    super::test_support::clear();
}

#[test]
fn exit_group_leaves_a_zombie_leader_and_frees_threads() {
    // Keep the suite-wide test lock order (`TEST_LOCK -> TABLE_TEST_LOCK`).
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _guard = super::test_support::TABLE_TEST_LOCK.lock();
    super::test_support::clear();
    super::test_support::install(0, 10, TaskState::Running);
    super::test_support::install_thread(1, 11, 10, 0, TaskState::Runnable);
    super::test_support::install_thread(2, 12, 10, 0, TaskState::Runnable);
    super::test_support::set_current(1);
    // Host tests have no real page tables; keep the queued-root path inert.
    if let Some(leader) = PROCESSES.lock().slots[0].as_mut() {
        leader.root = Frame::default();
    }

    assert_eq!(exit_group(7), 0);
    assert_eq!(super::test_support::state(0), Some(TaskState::Zombie));
    assert_eq!(super::test_support::state(1), None);
    assert_eq!(super::test_support::state(2), None);
    let (status, is_thread, tgid, root) = {
        let table = PROCESSES.lock();
        let leader = table.slots[0].as_ref().expect("zombie leader");
        (
            leader.exit_status,
            leader.is_thread,
            leader.tgid,
            leader.root,
        )
    };
    assert_eq!(status, signals::exit_status_from_code(7));
    assert!(!is_thread);
    assert_eq!(tgid, 10);
    assert_eq!(root, Frame::default());
    super::test_support::clear();
}

#[test]
fn stop_and_continue_move_every_thread_of_the_group() {
    let _guard = super::test_support::TABLE_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Runnable, 0));
    let mut thread = thread_process(3, 2, 1, TaskState::Runnable);
    thread.pgid = 2;
    thread.sid = 2;
    table.slots[2] = Some(thread);
    table.current = 0;

    assert_eq!(
        send_signal_in(&mut table, -2, crate::signals::SIGSTOP),
        Ok(())
    );
    for slot in table.slots.iter().skip(1).take(2) {
        assert_eq!(slot.as_ref().unwrap().state, TaskState::Stopped);
    }
    assert_eq!(
        table.slots[1].as_ref().unwrap().stop_signal,
        crate::signals::SIGSTOP
    );

    assert_eq!(
        send_signal_in(&mut table, -2, crate::signals::SIGCONT),
        Ok(())
    );
    for slot in table.slots.iter().skip(1).take(2) {
        assert_eq!(slot.as_ref().unwrap().state, TaskState::Runnable);
    }
    let leader = table.slots[1].as_ref().unwrap();
    assert_eq!(leader.stop_signal, 0);
    assert!(leader.continue_pending);
}

#[test]
fn sigkill_wakes_a_stopped_group_for_delivery() {
    let _guard = super::test_support::TABLE_TEST_LOCK.lock();
    let mut table = ProcessTable::new();
    table.slots[0] = Some(fake_process(1, 0, TaskState::Running, 0));
    table.slots[1] = Some(fake_process(2, 1, TaskState::Stopped, 0));
    table.current = 0;

    assert_eq!(
        send_signal_in(&mut table, 2, crate::signals::SIGKILL),
        Ok(())
    );
    let child = table.slots[1].as_ref().unwrap();
    assert_eq!(child.state, TaskState::Runnable);
    assert_ne!(
        child.sig_pending & crate::signals::signal_bit(crate::signals::SIGKILL),
        0
    );
}

#[test]
fn thread_resource_slot_resolves_the_group_leader() {
    let _guard = test_support::TABLE_TEST_LOCK.lock();
    test_support::clear();
    test_support::install(0, 10, TaskState::Running);
    test_support::install_thread(1, 11, 10, 0, TaskState::Running);
    let table = PROCESSES.lock();
    assert_eq!(resource_slot_for(&table, 0), 0);
    assert_eq!(resource_slot_for(&table, 1), 0);
    assert_eq!(resource_slot_for(&table, 7), 7);
    drop(table);
    test_support::clear();
}
