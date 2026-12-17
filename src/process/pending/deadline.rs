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
