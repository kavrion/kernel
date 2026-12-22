//! Deadline scanning for blocked `poll`/`epoll`/`timerfd`/futex/signal waits.
//!
//! The syscall-exit hook calls [`next_io_deadline`] when no task is runnable
//! and idles with interrupts enabled until the earliest deadline. The timer
//! hook calls [`wake_expired_io`] with `PROCESSES` held to mark expired waiters
//! runnable; completion then returns the timeout result in the target address
//! space. Tick-based deadlines (`Poll`/`Epoll`/`TimerfdRead`) and absolute
//! monotonic nanosecond deadlines (futex, `rt_sigtimedwait`) are merged here.

use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::irq;
use kernel_core::task::TaskState;

use crate::syscall::tick_deadline_for;

use super::{PENDING, Pending};
use crate::process::table::ProcessTable;

/// Earliest deadline among blocked poll/epoll/timerfd/futex/signal waiters.
///
/// Returns an absolute nominal LAPIC tick deadline for the scheduler idle
/// loop. Nanosecond deadlines are converted with [`tick_deadline_for`] using
/// the same clock and tick sources as the timer hook.
pub(crate) fn next_io_deadline(table: &ProcessTable) -> Option<u64> {
    let pending = PENDING.lock();
    let now_ticks = timer::ticks();
    let now_ns = monotonic_nanos();
    let mut earliest = None;
    for (slot, entry) in pending.iter().enumerate() {
        let deadline = match entry {
            Some(Pending::Poll {
                fds_ptr,
                nfds,
                deadline,
            }) => {
                let fd_slot = crate::process::table::resource_slot_for(table, slot);
                let timerfd = table
                    .slots
                    .get(slot)
                    .and_then(|slot| slot.as_ref())
                    .and_then(|process| {
                        crate::syscall::poll_timerfd_deadline_for(
                            process.root,
                            fd_slot,
                            *fds_ptr,
                            *nfds,
                        )
                    });
                min_deadline(*deadline, timerfd)
            }
            Some(Pending::Epoll {
                state, deadline, ..
            }) => min_deadline(
                *deadline,
                crate::fd::timerfd_epoll_next_deadline(
                    crate::process::table::resource_slot_for(table, slot),
                    state,
                ),
            ),
            Some(Pending::TimerfdRead { timerfd, .. }) => timerfd.next_tick_deadline(),
            Some(Pending::Select { state }) => state.deadline,
            Some(Pending::Futex {
                deadline_ns: Some(deadline_ns),
                ..
            })
            | Some(Pending::SignalWait {
                deadline_ns: Some(deadline_ns),
                ..
            }) => Some(tick_deadline_for(now_ns, *deadline_ns, now_ticks)),
            Some(Pending::Futex {
                deadline_ns: None, ..
            })
            | Some(Pending::SignalWait {
                deadline_ns: None, ..
            }) => None,
            _ => continue,
        };
        let Some(deadline) = deadline else {
            continue;
        };
        let blocked = table
            .slots
            .get(slot)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|process| process.state == TaskState::Blocked);
        if blocked {
            earliest = Some(earliest.map_or(deadline, |current: u64| current.min(deadline)));
        }
    }
    earliest
}

fn min_deadline(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    }
}

/// Wake blocked waiters whose deadline has expired.
///
/// Called from the timer hook and the idle loop with `PROCESSES` held.
/// Tick-based deadlines compare against `timer::ticks()`; nanosecond deadlines
/// compare against the calibrated monotonic clock. Completion rechecks the
/// same condition before returning `ETIMEDOUT`/`EAGAIN` or events/0.
pub(crate) fn wake_expired_io(table: &mut ProcessTable) {
    crate::fd::note_activity();
    let now_ticks = timer::ticks();
    let now_ns = monotonic_nanos();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let expired = match entry {
            Some(Pending::Poll {
                fds_ptr,
                nfds,
                deadline,
            }) => {
                let fd_slot = crate::process::table::resource_slot_for(table, slot);
                let timerfd = table
                    .slots
                    .get(slot)
                    .and_then(|slot| slot.as_ref())
                    .and_then(|process| {
                        crate::syscall::poll_timerfd_deadline_for(
                            process.root,
                            fd_slot,
                            *fds_ptr,
                            *nfds,
                        )
                    });
                min_deadline(*deadline, timerfd).is_some_and(|deadline| deadline <= now_ticks)
            }
            Some(Pending::Epoll {
                state, deadline, ..
            }) => {
                let timerfd = crate::fd::timerfd_epoll_next_deadline(
                    crate::process::table::resource_slot_for(table, slot),
                    state,
                );
                min_deadline(*deadline, timerfd).is_some_and(|deadline| deadline <= now_ticks)
            }
            Some(Pending::TimerfdRead { timerfd, .. }) => timerfd
                .next_tick_deadline()
                .is_some_and(|deadline| deadline <= now_ticks),
            Some(Pending::Select { state }) => {
                state.deadline.is_some_and(|deadline| deadline <= now_ticks)
            }
            Some(Pending::Futex {
                deadline_ns: Some(deadline_ns),
                ..
            })
            | Some(Pending::SignalWait {
                deadline_ns: Some(deadline_ns),
                ..
            }) => *deadline_ns <= now_ns,
            _ => false,
        };
        if !expired {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Action chosen by the scheduler idle loop when no task is runnable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdleAction {
    /// Re-check waiters immediately without sleeping.
    Continue,
    /// Sleep with interrupts enabled until the absolute tick deadline.
    Wait(u64),
}

/// Choose how long the idle loop may sleep before re-checking waiters.
///
/// A console input that is already pending must wake its waiter before any
/// scheduling pass instead of falling through to the IO deadline: the idle
/// wait runs in ring 0, where timer IRQs only advance the tick counter and do
/// not run the process hook. Waiters that the polled console or NIC can wake
/// cap the sleep at the next tick, while pure deadline waiters may sleep until
/// their deadline.
pub(crate) fn idle_action(
    console_ready: bool,
    console: bool,
    network: bool,
    network_active: bool,
    deadline: Option<u64>,
    now_ticks: u64,
) -> IdleAction {
    if console_ready || network_active {
        return IdleAction::Continue;
    }
    let next_tick = now_ticks.saturating_add(1);
    if network || console {
        let limit = deadline.map_or(next_tick, |deadline| deadline.min(next_tick));
        return IdleAction::Wait(limit);
    }
    match deadline {
        Some(deadline) => IdleAction::Wait(deadline),
        None => IdleAction::Continue,
    }
}

/// Idle with interrupts enabled until `deadline` ticks, then mask them again.
///
/// Only called with no runnable task and no process lock held. Timer IRQs see a
/// ring-0 frame and return through the hook without scheduling, but they still
/// advance the tick counter used by the deadline.
pub(crate) fn wait_until(deadline: u64) {
    let now = timer::ticks();
    if now >= deadline {
        return;
    }
    let state = irq::disable();
    kernel_core::arch::wait_ticks(deadline - now);
    irq::restore(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_console_input_never_sleeps_until_an_io_deadline() {
        assert_eq!(
            idle_action(true, true, false, false, Some(10_000), 100),
            IdleAction::Continue
        );
        assert_eq!(
            idle_action(true, true, true, false, Some(10_000), 100),
            IdleAction::Continue
        );
    }

    #[test]
    fn console_waiters_cap_the_sleep_at_the_next_tick() {
        assert_eq!(
            idle_action(false, true, false, false, Some(10_000), 100),
            IdleAction::Wait(101)
        );
        assert_eq!(
            idle_action(false, true, false, false, Some(100), 100),
            IdleAction::Wait(100)
        );
    }

    #[test]
    fn network_waiters_poll_and_cap_the_sleep_at_the_next_tick() {
        assert_eq!(
            idle_action(false, false, true, false, Some(10_000), 100),
            IdleAction::Wait(101)
        );
        assert_eq!(
            idle_action(false, false, true, true, Some(10_000), 100),
            IdleAction::Continue
        );
    }

    #[test]
    fn pure_deadline_waiters_sleep_until_their_deadline() {
        assert_eq!(
            idle_action(false, false, false, false, Some(10_000), 100),
            IdleAction::Wait(10_000)
        );
        assert_eq!(
            idle_action(false, false, false, false, None, 100),
            IdleAction::Continue
        );
    }
}
