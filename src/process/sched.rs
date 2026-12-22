//! CFS-like scheduling hooks, timer preemption and syscall-exit switching.

use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{
    read_frame, read_frame_cs, set_kernel_stack, write_frame,
};
use kernel_core::arch::x86_64::timer;
use kernel_core::arch::x86_64::tss;
#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_core::console::Console;
use kernel_core::fpu;
use kernel_core::task::TaskState;

use crate::sched;
use crate::signals::{self, SIGKILL, SIGSEGV, valid_user_context};

use super::MAX_PROCESSES;
use super::pending::{
    IdleAction, PendingOutcome, complete_pending, has_console_waiters, has_net_waiters,
    has_pending, idle_action, next_io_deadline, wait_until, wake_console_waiters_locked,
    wake_expired_io,
};
use super::signal::{DeliveryOutcome, deliver_pending};
use super::table::{INIT_OK, PROCESSES, Process, ProcessTable, current_process_mut};

/// Completed timer preemptions (task switches forced by IRQ 32).
static PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
/// Console lines emitted for the first preemptions of a boot.
const PREEMPT_LOG_LIMIT: u64 = 8;

/// Number of `u64` words needed to track one bit per process slot.
const SLOT_WORDS: usize = MAX_PROCESSES.div_ceil(64);

/// Fixed bitset of process slots.
///
/// The scheduler tracks slots that died during one hook (`dead`) and slots
/// whose descriptor tables must be closed (`close`). A `u64` mask only covered
/// 64 slots; this bitset scales with `MAX_PROCESSES` and never shifts past the
/// word width.
#[derive(Clone, Copy)]
struct SlotSet {
    words: [u64; SLOT_WORDS],
}

impl SlotSet {
    const fn new() -> Self {
        Self {
            words: [0; SLOT_WORDS],
        }
    }

    fn mark(&mut self, slot: usize) {
        if slot < MAX_PROCESSES {
            self.words[slot / 64] |= 1u64 << (slot % 64);
        }
    }

    fn contains(&self, slot: usize) -> bool {
        slot < MAX_PROCESSES && (self.words[slot / 64] & (1u64 << (slot % 64))) != 0
    }
}

/// Snapshot expired `ITIMER_REAL` pids without holding `PROCESSES`.
fn collect_expired_alarms() -> ([u64; crate::syscall::ALARM_SLOTS], usize) {
    let mut expired = [0u64; crate::syscall::ALARM_SLOTS];
    let count = crate::syscall::take_expired_timers(&mut expired);
    (expired, count)
}

/// Queue `SIGALRM` for expired timer PIDs in the locked process table.
fn mark_expired_alarms(table: &mut ProcessTable, pids: &[u64]) {
    if pids.is_empty() {
        return;
    }
    let bit = signals::signal_bit(kernel_abi::signal::SIGALRM as u64);
    for process in table.slots.iter_mut().flatten() {
        if pids.contains(&process.pid) {
            process.sig_pending |= bit;
            if process.state == TaskState::Blocked && process.sig_blocked & bit == 0 {
                process.state = TaskState::Runnable;
            }
        }
    }
}

/// Snapshot the runnable task with the smallest `(vruntime, index)`.
///
/// Empty slots and non-runnable tasks are excluded; the current slot competes
/// when it is `Runnable`. The caller decides whether a win by the current slot
/// means keeping the live frame instead of switching.
pub(super) fn next_runnable(table: &ProcessTable) -> Option<usize> {
    // Borrow the slots directly instead of materialising the state/vruntime
    // arrays on the stack: this runs on every scheduling decision.
    let mut best: Option<(u64, usize)> = None;
    for (index, slot) in table.slots.iter().enumerate() {
        let Some(process) = slot.as_ref() else {
            continue;
        };
        if process.state != TaskState::Runnable {
            continue;
        }
        let candidate = (process.vruntime, index);
        if best.is_none_or(|current| candidate < current) {
            best = Some(candidate);
        }
    }
    best.map(|(_, index)| index)
}

/// Whether another runnable slot would win over `current` with `vruntime`.
///
/// Mirrors the `(vruntime, index)` order of [`sched::pick_next`] without
/// building the comparison arrays.
fn other_runnable_better(table: &ProcessTable, current: usize, vruntime: u64) -> bool {
    let current_key = (vruntime, current);
    for (index, slot) in table.slots.iter().enumerate() {
        if index == current {
            continue;
        }
        let Some(process) = slot.as_ref() else {
            continue;
        };
        if process.state == TaskState::Runnable && (process.vruntime, index) < current_key {
            return true;
        }
    }
    false
}

/// Minimum interval between background NIC/input/console polls on the
/// syscall-exit fast path.
///
/// Polling every driver on every syscall cost ~15 µs per `getpid`; the timer
/// IRQ hook, the idle loop and blocking syscall paths still poll explicitly,
/// so a 250 µs cap only bounds wake-up latency for already-blocked waiters.
const BACKGROUND_POLL_INTERVAL_NS: u64 = 250_000;
/// Monotonic timestamp of the last background poll (0 forces an immediate one).
static LAST_BACKGROUND_POLL_NS: AtomicU64 = AtomicU64::new(0);

/// `sched_yield`: charge one yield quantum to the running process.
///
/// Advancing the vruntime before the syscall-exit hook picks the next task
/// lets a parent polling with `wait4(WNOHANG)` hand the CPU to a child that
/// inherited the same vruntime at `fork`. Returns 0, the syscall result, and is
/// a no-op before the process table exists.
pub fn yield_current() -> i64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 0;
    }
    let mut table = PROCESSES.lock();
    if let Some(process) = current_process_mut(&mut table) {
        advance_for_yield(process);
    }
    0
}

/// Charge the one-tick quantum used by an explicit yield.
pub(super) fn advance_for_yield(process: &mut Process) {
    process.vruntime = sched::advance(process.vruntime, 1, process.weight);
}

/// Scheduling outcome of one timer tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TimerDecision {
    /// Keep running the interrupted task with its live frame.
    Stay,
    /// Copy the target context onto the live frame and switch to it.
    Switch { from: usize, to: usize },
}

/// Apply the timer scheduling policy to `table` without touching hardware.
///
/// `saved` is the context interrupted in ring 3. When the current process is
/// `Running` its one-tick vruntime is charged, its context is stored and it
/// becomes `Runnable`; then the `Runnable` slot with the smallest
/// `(vruntime, index)` is selected. A target is only accepted when its saved
/// context passes [`valid_user_context`]. Every stay path leaves the
/// interrupted process `Running`; only a validated switch updates
/// `table.current`.
pub(super) fn timer_select(table: &mut ProcessTable, saved: &InterruptFrame) -> TimerDecision {
    let current = table.current;
    let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) else {
        return TimerDecision::Stay;
    };
    if process.state != TaskState::Running {
        // A ring-3 frame can only belong to the running slot. Refuse to
        // schedule instead of losing a context that was never saved.
        return TimerDecision::Stay;
    }
    process.vruntime = sched::advance(process.vruntime, 1, process.weight);
    process.utime_ns = process
        .utime_ns
        .saturating_add(crate::syscall::calibrated_nanos_per_tick());
    process.user = *saved;
    process.state = TaskState::Runnable;

    let Some(next) = next_runnable(table) else {
        mark_running(table, current);
        return TimerDecision::Stay;
    };
    if next == current {
        mark_running(table, current);
        return TimerDecision::Stay;
    }

    let valid = table
        .slots
        .get(next)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|process| valid_user_context(&process.user));
    if !valid {
        mark_running(table, current);
        return TimerDecision::Stay;
    }

    if let Some(target) = table.slots.get_mut(next).and_then(|slot| slot.as_mut()) {
        target.state = TaskState::Running;
    }
    table.current = next;
    TimerDecision::Switch {
        from: current,
        to: next,
    }
}

/// Restore slot `index` to `Running` when it still exists.
fn mark_running(table: &mut ProcessTable, index: usize) {
    if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
        process.state = TaskState::Running;
    }
}

/// Copy slot `index` onto the live frame and activate its address space.
///
/// Sets `table.current`, marks the target `Running`, writes the saved user
/// context (with `vector` when given) and programs CR3, FS base, TSS.RSP0 and
/// the syscall kernel stack. Returns `false` when the slot is missing or the
/// frame cannot be written; the caller halts.
fn activate_target(
    table: &mut ProcessTable,
    index: usize,
    frame: *mut InterruptFrame,
    vector: Option<u64>,
) -> bool {
    let Some(target) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
        return false;
    };
    target.state = TaskState::Running;
    let root = target.root;
    let stack_top = target.kstack_top;
    let fs_base = target.fs_base;
    let mut user = target.user;
    if let Some(vector) = vector {
        // `isr_common` uses the vector to decide whether it must reload the
        // user scratch. A timer return must not let a target last saved by a
        // syscall (vector 128) overwrite the state restored by the hook.
        user.vector = vector;
    }
    table.current = index;
    if !write_frame(frame, &user) {
        return false;
    }
    // Activate the target address space before delivering a signal into its
    // user stack.
    if kernel_core::cpu::switch_address_space(root).is_err() {
        return false;
    }
    kernel_core::cpu::write_fs_base(fs_base);
    tss::set_rsp0(stack_top);
    set_kernel_stack(stack_top);
    true
}

/// Close the descriptor tables of dead groups, never of live threads.
///
/// Threads share the leader descriptor table, so a thread death must not close
/// it. A leader killed while its threads are alive keeps the table until the
/// last thread exits; the scan also catches a group whose last thread was
/// freed by the signal path, because its zombie leader is still present.
fn close_slot_fds(dead: SlotSet) {
    let close = {
        let table = PROCESSES.lock();
        let mut close = SlotSet::new();
        for slot in 0..MAX_PROCESSES {
            let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
                continue;
            };
            if process.is_thread {
                continue;
            }
            let tgid = process.tgid;
            let live_group = table.slots.iter().enumerate().any(|(other, entry)| {
                other != slot
                    && entry.as_ref().is_some_and(|process| {
                        process.tgid == tgid && process.state != TaskState::Zombie
                    })
            });
            if live_group {
                continue;
            }
            if dead.contains(slot) || process.state == TaskState::Zombie {
                close.mark(slot);
            }
        }
        close
    };
    for slot in 0..MAX_PROCESSES {
        if close.contains(slot) {
            crate::vfs::fd_close_all(slot);
        }
    }
}

/// Timer hook: preempt the interrupted ring-3 task on every LAPIC tick.
///
/// The hook runs from the timer IRQ after `timer::on_timer()` has sent the EOI.
/// It ignores kernel frames, charges one tick of virtual runtime to the
/// interrupted task, saves its context, picks the `Runnable` process with the
/// smallest `(vruntime, index)` and copies that context onto the live frame,
/// which the stub restores with `iretq`. The target must be a ring-3 context
/// inside the user window; otherwise the interrupted task resumes unchanged.
/// After the address-space switch the target's pending signals are delivered;
/// a default-terminate action frees the slot's descriptors and picks another
/// runnable process before returning a frame.
///
/// The first [`PREEMPT_LOG_LIMIT`] switches of a boot log
/// `kernel: preempt <n> from=<pid> to=<pid>`.
pub fn on_timer(frame: *mut InterruptFrame) -> *mut InterruptFrame {
    super::wait::drain_deferred_reap();
    super::exit::drain_deferred_fd_close();
    let Some(cs) = read_frame_cs(frame) else {
        return frame;
    };
    if cs & 3 != 3 {
        return frame;
    }
    if !INIT_OK.load(Ordering::Acquire) {
        // No scheduler can claim the interrupted state; restore the scratch the
        // entry stub saved instead of leaving the handler's SSE in place.
        fpu::restore(&fpu::scratch_state());
        return frame;
    }
    let Some(saved) = read_frame(frame) else {
        fpu::restore(&fpu::scratch_state());
        return frame;
    };

    // Drain the NIC and the polled input device before taking PROCESSES: an
    // arriving packet or key can wake NetRead/Poll/Epoll waiters, and the
    // scheduler then picks them. Both locks are released before the wake
    // helpers take PROCESSES.
    crate::net::poll();
    crate::input::poll();
    let (expired, expired_count) = collect_expired_alarms();

    let mut table = PROCESSES.lock();
    mark_expired_alarms(&mut table, &expired[..expired_count]);
    // Expired poll/epoll deadlines become runnable before the scheduler picks
    // the next task; their completion then returns 0 (or the ready events).
    wake_expired_io(&mut table);
    if crate::syscall::console_has_input() {
        wake_console_waiters_locked(&mut table);
    }
    let current = table.current;
    let mut current_saved = false;
    if let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut())
        && matches!(process.state, TaskState::Running | TaskState::Blocked)
    {
        // The entry stub saved the interrupted state in the user scratch; keep
        // it with the process before `timer_select` may overwrite the frame.
        fpu::save_scratch_to(&mut process.fpu);
        current_saved = true;
    }
    let from_pid = table
        .slots
        .get(current)
        .and_then(|slot| slot.as_ref())
        .map_or(0, |process| process.pid);

    let mut dead = SlotSet::new();
    let mut selected = match timer_select(&mut table, &saved) {
        TimerDecision::Stay => {
            let running = table
                .slots
                .get(current)
                .and_then(|slot| slot.as_ref())
                .is_some_and(|process| process.state == TaskState::Running);
            if !running {
                if current_saved {
                    if let Some(process) = table.slots.get(current).and_then(|slot| slot.as_ref()) {
                        fpu::restore(&process.fpu);
                    }
                } else {
                    fpu::restore(&fpu::scratch_state());
                }
                return frame;
            }
            // A woken task with a pending syscall cannot return its live frame:
            // finish or cancel it first and otherwise pick another task.
            if has_pending(current)
                && complete_pending(&mut table, current, frame) == PendingOutcome::Blocked
            {
                None
            } else {
                match deliver_pending(&mut table, current, frame) {
                    DeliveryOutcome::Keep => {
                        if let Some(process) =
                            table.slots.get(current).and_then(|slot| slot.as_ref())
                        {
                            fpu::restore(&process.fpu);
                        }
                        return frame;
                    }
                    DeliveryOutcome::Died => {
                        dead.mark(current);
                        None
                    }
                    DeliveryOutcome::Stopped => None,
                }
            }
        }
        TimerDecision::Switch { to, .. } => Some(to),
    };

    // Keep picking runnable tasks until one survives completion and signal
    // delivery or nothing is left to run. `selected` carries the target the
    // timer already chose; spurious completions restart from `next_runnable`.
    loop {
        let next = match selected.take() {
            Some(next) => next,
            None => match next_runnable(&table) {
                Some(next) => next,
                None => {
                    drop(table);
                    close_slot_fds(dead);
                    halt_forever();
                }
            },
        };
        let next_pid = table
            .slots
            .get(next)
            .and_then(|slot| slot.as_ref())
            .map_or(0, |process| process.pid);
        if !activate_target(&mut table, next, frame, Some(timer::TIMER_VECTOR as u64)) {
            drop(table);
            close_slot_fds(dead);
            halt_forever();
        }
        if has_pending(next) && complete_pending(&mut table, next, frame) == PendingOutcome::Blocked
        {
            continue;
        }
        match deliver_pending(&mut table, next, frame) {
            DeliveryOutcome::Keep => {
                if let Some(target) = table.slots.get(next).and_then(|slot| slot.as_ref()) {
                    fpu::restore(&target.fpu);
                }
                drop(table);
                close_slot_fds(dead);
                super::exit::drain_deferred_active_reap();
                note_preemption(from_pid, next_pid);
                return frame;
            }
            DeliveryOutcome::Died => dead.mark(next),
            DeliveryOutcome::Stopped => {}
        }
    }
}

/// Ring-3 page-fault hook: turn the fault into `SIGSEGV` delivery.
///
/// A synchronous page fault cannot be blocked: the pending bit is set and the
/// blocked mask is cleared so the handler or the default terminate action runs.
/// When a handler is installed the frame is rewritten to enter it; otherwise the
/// faulting process becomes a zombie and the syscall-exit selector picks the
/// next runnable task. The returned frame always belongs to a ring-3 context;
/// if no process can resume the CPU halts.
pub fn on_page_fault(
    frame: *mut InterruptFrame,
    address: u64,
    error_code: u64,
) -> *mut InterruptFrame {
    if frame.is_null() || !INIT_OK.load(Ordering::Acquire) {
        halt_forever();
    }
    let Some(saved) = read_frame(frame) else {
        halt_forever();
    };
    if !saved.is_user() {
        halt_forever();
    }
    // Demand paging: a non-present fault in a lazy private high VMA gets its
    // page mapped and the faulting instruction retries without a signal.
    if super::mm::handle_page_fault(address, error_code) {
        // No context switch happens here: reload the user SSE image captured
        // by the exception entry. The per-process image is refreshed by the
        // next timer preemption or slow syscall exit, so the fast fault path
        // avoids taking PROCESSES.
        fpu::restore(&fpu::scratch_state());
        return frame;
    }

    deliver_user_signal(frame, SIGSEGV)
}

/// Ring-3 non-page-fault exception hook (`#GP`, `#UD`, `#BP`, `#DE`, ...).
///
/// Maps the architectural exception vector to the Linux signal a process sees
/// and delivers it through the normal signal machinery instead of halting the
/// kernel. Kernel-mode exceptions never reach this hook.
pub fn on_user_exception(frame: *mut InterruptFrame) -> *mut InterruptFrame {
    if frame.is_null() || !INIT_OK.load(Ordering::Acquire) {
        halt_forever();
    }
    let Some(saved) = read_frame(frame) else {
        halt_forever();
    };
    if !saved.is_user() {
        halt_forever();
    }
    let signal = match saved.vector {
        0 | 16 | 19 => signals::SIGFPE,
        1 | 3 => signals::SIGTRAP,
        6 | 7 => signals::SIGILL,
        13 => signals::SIGSEGV,
        17 => signals::SIGBUS,
        _ => signals::SIGSEGV,
    };
    deliver_user_signal(frame, signal)
}

/// Deliver a synchronous user signal (page fault, trap, illegal instruction,
/// ...) as the process's handler or default termination action.
fn deliver_user_signal(frame: *mut InterruptFrame, signal: u64) -> *mut InterruptFrame {
    let mut table = PROCESSES.lock();
    let current = table.current;
    let bit = signals::signal_bit(signal);
    let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) else {
        drop(table);
        halt_forever();
    };
    fpu::save_scratch_to(&mut process.fpu);
    process.sig_pending |= bit;
    process.sig_blocked &= !bit;

    let mut outcome = deliver_pending(&mut table, current, frame);
    if outcome == DeliveryOutcome::Keep {
        // A handler that could not be delivered leaves the bit pending; force
        // termination instead of retrying the faulting instruction forever.
        let pending = table
            .slots
            .get(current)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|process| process.sig_pending & bit != 0);
        if pending {
            if let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) {
                process.sig_pending |= signals::signal_bit(SIGKILL);
            }
            outcome = deliver_pending(&mut table, current, frame);
        }
    }
    match outcome {
        DeliveryOutcome::Keep => {
            if let Some(process) = table.slots.get(current).and_then(|slot| slot.as_ref()) {
                fpu::restore(&process.fpu);
            }
            drop(table);
            frame
        }
        DeliveryOutcome::Stopped => {
            drop(table);
            halt_forever();
        }
        DeliveryOutcome::Died => {
            let mut dead = SlotSet::new();
            dead.mark(current);
            drop(table);
            close_slot_fds(dead);
            let result = on_syscall_exit(frame);
            // The assembly restore path reloads the user scratch when the
            // returned vector is 128 (syscall). The selector already restored
            // the target FPU state, so mark the frame as an exception.
            if let Some(mut next) = read_frame(result) {
                next.vector = kernel_core::arch::x86_64::exceptions::PAGE_FAULT_VECTOR;
                let _ = write_frame(result, &next);
            }
            result
        }
    }
}

/// Total timer preemptions (successful task switches) since boot.
pub fn preemptions() -> u64 {
    PREEMPTIONS.load(Ordering::Acquire)
}

/// Record one timer preemption and log the first few to the console.
pub(super) fn note_preemption(from: u64, to: u64) {
    let count = PREEMPTIONS.fetch_add(1, Ordering::Relaxed) + 1;
    if count > PREEMPT_LOG_LIMIT {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let console = &crate::console::EARLY_CONSOLE;
        console.write_str("kernel: preempt ");
        console.write_u64(count);
        console.write_str(" from=");
        console.write_u64(from);
        console.write_str(" to=");
        console.write_u64(to);
        console.write_str("\n");
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        let _ = (from, to);
    }
}

/// Syscall exit hook: save the current context, deliver pending signals and
/// switch to the fairest process.
///
/// `Running` processes become `Runnable`; a process that just blocked in
/// `rt_sigsuspend` (`Blocked`) still has its context saved so a later signal or
/// child exit can resume it. The next task is the `Runnable` slot with the
/// smallest `(vruntime, index)`; syscall time is not charged to vruntime.
/// Before returning a frame, the target's pending signals are delivered:
/// ignored actions are dropped, handlers get a user frame and a
/// default-terminate action (or `SIGKILL`) turns the target into a zombie. In
/// that last case the hook picks another task; if none is left it halts.
///
/// On a switch, the target context is copied into the live interrupt frame on
/// the current kernel stack; the stub then restores it with `iretq`. The
/// target kernel stack is programmed into TSS.RSP0 and `GS:8` for its next
/// kernel entry.
///
/// The returned frame always belongs to the process left running, never null.
/// When no process is runnable but a `poll`/`epoll` timeout is pending, the
/// hook idles with interrupts enabled until the earliest deadline and retries.
/// If a socket reader or poller is blocked, it also drains the NIC every tick
/// while idling, because timer IRQs taken in ring 0 do not run the process
/// hook. With neither a deadline nor network waiters the CPU halts.
pub fn on_syscall_exit(frame: *mut InterruptFrame) -> *mut InterruptFrame {
    if frame.is_null() {
        halt_forever();
    }
    super::wait::drain_deferred_reap();
    super::exit::drain_deferred_fd_close();
    let (expired, expired_count) = collect_expired_alarms();

    // The common syscall (running task stays running, nothing pending,
    // nothing deliverable, another task is not fairer) only has to save the
    // frame and reload the FPU image. NIC/input/console polling and the
    // pending/timer/signal tables are visited on the slow path below or at a
    // bounded background cadence, so an idle desktop with a blocked epoll
    // waiter still wakes within 250 us.
    let now = monotonic_nanos();
    let last_poll = LAST_BACKGROUND_POLL_NS.load(Ordering::Relaxed);
    let polled = now.wrapping_sub(last_poll) >= BACKGROUND_POLL_INTERVAL_NS;
    let mut background_wake = false;
    let mut console_ready = false;
    if polled {
        LAST_BACKGROUND_POLL_NS.store(now, Ordering::Relaxed);
        background_wake |= crate::net::poll();
        if super::pending::any_poll_waiters() {
            background_wake |= crate::input::poll();
        }
        if super::pending::any_console_waiters() && crate::syscall::console_has_input() {
            console_ready = true;
        }
    }
    let Some(saved) = read_frame(frame) else {
        halt_forever();
    };
    {
        let table = PROCESSES.lock();
        let initial = table.current;
        let fast = !background_wake
            && !console_ready
            && expired_count == 0
            && !has_pending(initial)
            && table
                .slots
                .get(initial)
                .and_then(|slot| slot.as_ref())
                .is_some_and(|process| {
                    process.state == TaskState::Running
                        && process.sig_pending == 0
                        && !other_runnable_better(&table, initial, process.vruntime)
                });
        if fast {
            let mut table = table;
            if let Some(process) = table.slots.get_mut(initial).and_then(|slot| slot.as_mut()) {
                process.user = saved;
                // Keep the saved FPU image current for a later timer
                // preemption and reload it before iretq (the kernel may have
                // used SSE since the entry).
                fpu::save_scratch_to(&mut process.fpu);
                fpu::restore(&process.fpu);
            }
            return frame;
        }
    }

    // Slow path: poll the NIC and input device first (they may wake blocked
    // waiters through PROCESSES), then take the process table. When the
    // periodic poll already ran in this entry its result is current enough.
    if !polled {
        background_wake |= crate::net::poll();
        if super::pending::any_poll_waiters() {
            background_wake |= crate::input::poll();
        }
    }
    let _ = background_wake;
    let mut table = PROCESSES.lock();
    if console_ready || crate::syscall::console_has_input() {
        wake_console_waiters_locked(&mut table);
    }
    let initial = table.current;
    if let Some(process) = table.slots.get_mut(initial).and_then(|slot| slot.as_mut()) {
        // The entry stub saved the live user state in the scratch image before
        // any Rust code ran; persist it before choosing the next task.
        // `Runnable` is included because a blocking path can observe readiness
        // immediately after installing its pending entry (the socket recheck)
        // and mark the caller runnable before this hook saves the frame.
        if matches!(
            process.state,
            TaskState::Running | TaskState::Blocked | TaskState::Runnable
        ) {
            fpu::save_scratch_to(&mut process.fpu);
        }
        match process.state {
            TaskState::Running => {
                process.state = TaskState::Runnable;
                process.user = saved;
            }
            TaskState::Blocked | TaskState::Runnable => {
                process.user = saved;
            }
            _ => {}
        }
    }

    let mut dead = SlotSet::new();
    mark_expired_alarms(&mut table, &expired[..expired_count]);
    loop {
        let current = table.current;
        let Some(next) = next_runnable(&table) else {
            // A lone process blocked on a timeout still needs the timer. With
            // network waiters it also needs the NIC drained: timer IRQs taken
            // in ring 0 do not run the process hook, so idle one tick at a
            // time and poll explicitly until traffic wakes a waiter or the
            // deadline expires.
            let io_deadline = next_io_deadline(&table);
            let alarm_deadline = crate::syscall::next_alarm_deadline();
            let deadline = match (io_deadline, alarm_deadline) {
                (Some(io), Some(alarm)) => Some(io.min(alarm)),
                (io, alarm) => io.or(alarm),
            };
            let network = has_net_waiters(&table);
            let console = has_console_waiters(&table);
            if deadline.is_none() && !network && !console {
                drop(table);
                close_slot_fds(dead);
                halt_forever();
            }
            let console_ready = console && crate::syscall::console_has_input();
            drop(table);
            let network_active = network && {
                crate::input::poll();
                crate::net::poll()
            };
            let action = idle_action(
                console_ready,
                console,
                network,
                network_active,
                deadline,
                timer::ticks(),
            );
            if let IdleAction::Wait(tick) = action {
                wait_until(tick);
            }
            let (expired, expired_count) = collect_expired_alarms();
            table = PROCESSES.lock();
            mark_expired_alarms(&mut table, &expired[..expired_count]);
            wake_expired_io(&mut table);
            if crate::syscall::console_has_input() {
                wake_console_waiters_locked(&mut table);
            }
            continue;
        };

        if next == current {
            if let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) {
                process.state = TaskState::Running;
            }
            // A woken task with a pending syscall must finish it (or cancel
            // with `-EINTR`) before its frame is returned. A spurious wake-up
            // keeps it blocked and the loop picks another task.
            if has_pending(current)
                && complete_pending(&mut table, current, frame) == PendingOutcome::Blocked
            {
                continue;
            }
            match deliver_pending(&mut table, current, frame) {
                DeliveryOutcome::Keep => {
                    // The kernel may have used SSE since the entry; restore the
                    // running task's state as the last step before `iretq`.
                    if let Some(process) = table.slots.get(current).and_then(|slot| slot.as_ref()) {
                        fpu::restore(&process.fpu);
                    }
                    drop(table);
                    close_slot_fds(dead);
                    return frame;
                }
                DeliveryOutcome::Died => {
                    dead.mark(current);
                    continue;
                }
                DeliveryOutcome::Stopped => continue,
            }
        }

        if !activate_target(&mut table, next, frame, None) {
            drop(table);
            close_slot_fds(dead);
            halt_forever();
        }
        // `activate_target` already switched CR3/TSS/FS; completion writes the
        // wait status into the target address space.
        if has_pending(next) && complete_pending(&mut table, next, frame) == PendingOutcome::Blocked
        {
            continue;
        }
        match deliver_pending(&mut table, next, frame) {
            DeliveryOutcome::Keep => {
                // Last step before `iretq`: the kernel may have clobbered SSE
                // since the entry, so reload the target task's state. Restore
                // straight from the table so no 512-byte image lives on the
                // current kernel stack.
                if let Some(target) = table.slots.get(next).and_then(|slot| slot.as_ref()) {
                    fpu::restore(&target.fpu);
                }
                drop(table);
                close_slot_fds(dead);
                // The previous slot may have queued its root in exit_group;
                // it is safe to free only after `activate_target` switched CR3.
                super::exit::drain_deferred_active_reap();
                return frame;
            }
            DeliveryOutcome::Died => dead.mark(next),
            DeliveryOutcome::Stopped => {}
        }
    }
}

fn halt_forever() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

#[cfg(test)]
mod alarm_tests {
    use super::*;
    use crate::process::test_support;
    use kernel_core::task::TaskState;

    #[test]
    fn expired_alarms_queue_sigalrm_and_wake_blocked_tasks() {
        let mut table = ProcessTable::new();
        let mut process = test_support::fake_process(77, TaskState::Blocked);
        process.sig_blocked = 0;
        table.slots[0] = Some(process);
        mark_expired_alarms(&mut table, &[77]);
        let process = table.slots[0].as_ref().expect("process");
        let bit = signals::signal_bit(kernel_abi::signal::SIGALRM as u64);
        assert_ne!(process.sig_pending & bit, 0);
        assert_eq!(process.state, TaskState::Runnable);

        // A blocked signal stays pending without waking the task.
        let mut table = ProcessTable::new();
        let mut process = test_support::fake_process(78, TaskState::Blocked);
        process.sig_blocked = bit;
        table.slots[0] = Some(process);
        mark_expired_alarms(&mut table, &[78]);
        let process = table.slots[0].as_ref().expect("process");
        assert_ne!(process.sig_pending & bit, 0);
        assert_eq!(process.state, TaskState::Blocked);

        // Unrelated pids are untouched.
        let mut table = ProcessTable::new();
        table.slots[0] = Some(test_support::fake_process(79, TaskState::Running));
        mark_expired_alarms(&mut table, &[80]);
        assert_eq!(table.slots[0].as_ref().map(|p| p.sig_pending), Some(0));
    }
}

#[cfg(test)]
mod fast_path_tests {
    use super::*;
    use crate::process::test_support;

    #[test]
    fn other_runnable_better_matches_pick_next_order() {
        let mut table = ProcessTable::new();
        table.current = 2;
        table.slots[2] = Some(test_support::fake_process(3, TaskState::Running));
        // Equal vruntime with a lower index wins the tie.
        table.slots[1] = Some(test_support::fake_process(2, TaskState::Runnable));
        assert!(other_runnable_better(&table, 2, 10));
        // A higher vruntime does not preempt.
        if let Some(process) = table.slots[1].as_mut() {
            process.vruntime = 11;
        }
        assert!(!other_runnable_better(&table, 2, 10));
        // Lower vruntime wins regardless of the index.
        if let Some(process) = table.slots[1].as_mut() {
            process.vruntime = 9;
        }
        assert!(other_runnable_better(&table, 2, 10));
        // Blocked and zombie slots never compete.
        if let Some(process) = table.slots[1].as_mut() {
            process.vruntime = 0;
            process.state = TaskState::Blocked;
        }
        table.slots[0] = Some(test_support::fake_process(1, TaskState::Zombie));
        assert!(!other_runnable_better(&table, 2, 10));
    }
}
