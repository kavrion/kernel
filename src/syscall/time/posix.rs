//! POSIX per-process timers (`timer_create`, `timer_settime`, `timer_gettime`,
//! `timer_getoverrun` and `timer_delete`).
//!
//! Timers live in a bounded table keyed by owning thread-group ID and timer ID.
//! `SIGEV_SIGNAL` (and the default `NULL` sigevent, which selects `SIGALRM`),
//! `SIGEV_NONE` and `SIGEV_THREAD_ID` are supported; `SIGEV_THREAD` is a
//! userspace helper-thread construct and is rejected with `EINVAL` like the
//! Linux kernel does.
//!
//! Expiration is driven from the same timer hook that delivers `ITIMER_REAL`:
//! `expire_timers` runs without holding `PROCESSES`, updates overrun/rearm
//! state in the timer table, queues an `SI_TIMER` `siginfo` payload and sends
//! the selected signal. `next_deadline_ns` lets the scheduler idle loop wake
//! for the earliest armed POSIX timer.

use kernel_abi::Errno;
use kernel_abi::signal::{SI_TIMER, SIGRTMAX, sigev};
use kernel_abi::structs::{Itimerspec, SigEvent};
use kernel_core::arch::monotonic_nanos;
use kernel_core::sync::SpinLock;

use crate::fd::QueuedSiginfo;
use crate::syscall::user::{read_user, user_slice_mut, write_user};

use super::sleep::{absolute_deadline, clock_now_nanos};
use super::{calibrate_nanos_per_tick, clock_kind, nanos_to_timespec, timespec_to_nanos};

/// Maximum number of live POSIX timers across the kernel.
const MAX_POSIX_TIMERS: usize = 64;
/// `TIMER_ABSTIME` flag of `timer_settime(2)`.
const TIMER_ABSTIME: u64 = 1;
/// `SIGALRM`, the default signal of `timer_create(clockid, NULL, ...)`.
const SIGALRM_I32: i32 = kernel_abi::signal::SIGALRM;

/// One POSIX timer slot.
#[derive(Clone, Copy)]
struct PosixTimer {
    used: bool,
    id: i32,
    owner_tgid: u64,
    clockid: i32,
    notify: i32,
    signal: u32,
    target_tid: i32,
    value: u64,
    deadline_ns: u64,
    interval_ns: u64,
    armed: bool,
    overrun: u32,
}

const EMPTY_TIMER: PosixTimer = PosixTimer {
    used: false,
    id: 0,
    owner_tgid: 0,
    clockid: 0,
    notify: 0,
    signal: 0,
    target_tid: 0,
    value: 0,
    deadline_ns: 0,
    interval_ns: 0,
    armed: false,
    overrun: 0,
};

struct TimerTable {
    entries: [PosixTimer; MAX_POSIX_TIMERS],
    next_id: i32,
}

const EMPTY_TABLE: TimerTable = TimerTable {
    entries: [EMPTY_TIMER; MAX_POSIX_TIMERS],
    next_id: 0,
};

static TIMERS: SpinLock<TimerTable> = SpinLock::new(EMPTY_TABLE);

/// One expiration captured from the timer table for delivery.
struct FiredTimer {
    id: i32,
    owner_tgid: u64,
    notify: i32,
    signal: u32,
    target_tid: i32,
    value: u64,
    overrun: u32,
}

/// Clear the POSIX timer table for host tests.
#[cfg(test)]
pub(super) fn reset_for_tests() {
    *TIMERS.lock() = EMPTY_TABLE;
}

/// Owning thread-group ID of the calling process.
fn current_owner() -> u64 {
    crate::process::current_tgid()
}

/// Decode a 32-bit `timer_t` argument and reject negative IDs.
fn decode_timer_id(value: u64) -> Result<i32, Errno> {
    let id = value as u32 as i32;
    if id < 0 { Err(Errno::EINVAL) } else { Ok(id) }
}

/// Check that a notification signal is in the supported range.
fn validate_signal(signal: i32) -> Result<u32, Errno> {
    if (1..=SIGRTMAX).contains(&signal) {
        Ok(signal as u32)
    } else {
        Err(Errno::EINVAL)
    }
}

/// Remove timer entries whose owning process no longer exists.
///
/// Timers are normally deleted by `timer_delete`; this bounded sweep keeps
/// the fixed table reusable after processes exit without deleting their
/// timers. It snapshots IDs under the timer lock and checks liveness after
/// dropping it, preserving the `TIMERS ->` (never `PROCESSES -> TIMERS`) lock
/// order.
fn prune_dead_timers() {
    let mut candidates = [(0i32, 0u64); MAX_POSIX_TIMERS];
    let mut count = 0usize;
    {
        let table = TIMERS.lock();
        for entry in table.entries.iter().filter(|entry| entry.used) {
            if count < candidates.len() {
                candidates[count] = (entry.id, entry.owner_tgid);
                count += 1;
            }
        }
    }
    for (id, owner) in candidates.iter().take(count) {
        if crate::process::process_info(*owner).is_some() {
            continue;
        }
        let mut table = TIMERS.lock();
        for entry in &mut table.entries {
            if entry.used && entry.id == *id && entry.owner_tgid == *owner {
                *entry = EMPTY_TIMER;
            }
        }
    }
}

/// Allocate a free slot and a unique non-negative timer ID.
fn allocate_timer(table: &mut TimerTable) -> Option<(usize, i32)> {
    let slot = table.entries.iter().position(|entry| !entry.used)?;
    loop {
        let id = table.next_id;
        table.next_id = if id == i32::MAX { 0 } else { id + 1 };
        if !table
            .entries
            .iter()
            .any(|entry| entry.used && entry.id == id)
        {
            return Some((slot, id));
        }
    }
}

/// Convert a settime value into an absolute monotonic deadline.
fn timer_deadline(clockid: i32, now_ns: u64, value_ns: u64, absolute: bool) -> Result<u64, Errno> {
    if !absolute {
        return Ok(now_ns.saturating_add(value_ns));
    }
    let kind = clock_kind(clockid).ok_or(Errno::EINVAL)?;
    let now_clock_ns = clock_now_nanos(kind, now_ns);
    Ok(absolute_deadline(now_ns, now_clock_ns, value_ns).unwrap_or(now_ns))
}

/// `timer_create(clockid, sev, timerid)`.
pub(in crate::syscall) fn sys_timer_create(clockid: u64, sev_ptr: u64, timerid_ptr: u64) -> i64 {
    let clockid = clockid as i32;
    if clock_kind(clockid).is_none() {
        return Errno::EINVAL.as_i64();
    }
    let _ = calibrate_nanos_per_tick();
    if user_slice_mut(timerid_ptr, core::mem::size_of::<i32>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let event = if sev_ptr == 0 {
        SigEvent {
            sigev_value: 0,
            sigev_signo: SIGALRM_I32,
            sigev_notify: sigev::SIGNAL,
            sigev_notify_thread_id: 0,
            __pad: [0; 5],
        }
    } else {
        match read_user::<SigEvent>(sev_ptr) {
            Ok(event) => event,
            Err(errno) => return errno.as_i64(),
        }
    };
    let owner = current_owner();
    let (signal, target_tid) = match event.sigev_notify {
        sigev::SIGNAL => match validate_signal(event.sigev_signo) {
            Ok(signal) => (signal, 0),
            Err(errno) => return errno.as_i64(),
        },
        sigev::NONE => (0, 0),
        sigev::THREAD_ID => {
            let signal = match validate_signal(event.sigev_signo) {
                Ok(signal) => signal,
                Err(errno) => return errno.as_i64(),
            };
            let tid = event.sigev_notify_thread_id;
            if tid <= 0 {
                return Errno::EINVAL.as_i64();
            }
            if crate::process::tgkill(owner as i64, i64::from(tid), 0).is_err() {
                return Errno::EINVAL.as_i64();
            }
            (signal, tid)
        }
        _ => return Errno::EINVAL.as_i64(),
    };
    prune_dead_timers();
    let timer_id = {
        let mut table = TIMERS.lock();
        let Some((slot, id)) = allocate_timer(&mut table) else {
            return Errno::EAGAIN.as_i64();
        };
        table.entries[slot] = PosixTimer {
            used: true,
            id,
            owner_tgid: owner,
            clockid,
            notify: event.sigev_notify,
            signal,
            target_tid,
            value: event.sigev_value,
            deadline_ns: 0,
            interval_ns: 0,
            armed: false,
            overrun: 0,
        };
        id
    };
    let result = write_user(timerid_ptr, timer_id);
    if result != 0 {
        let mut table = TIMERS.lock();
        for entry in &mut table.entries {
            if entry.used && entry.id == timer_id && entry.owner_tgid == owner {
                *entry = EMPTY_TIMER;
            }
        }
    }
    result
}

/// `timer_settime(timerid, flags, new, old)`.
pub(in crate::syscall) fn sys_timer_settime(
    timerid: u64,
    flags: u64,
    new_ptr: u64,
    old_ptr: u64,
) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    if flags & !(TIMER_ABSTIME as u32) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    if new_ptr == 0 {
        return Errno::EFAULT.as_i64();
    }
    let new = match read_user::<Itimerspec>(new_ptr) {
        Ok(spec) => spec,
        Err(errno) => return errno.as_i64(),
    };
    let value_ns = match timespec_to_nanos(new.it_value) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    let interval_ns = match timespec_to_nanos(new.it_interval) {
        Ok(nanos) => nanos,
        Err(errno) => return errno.as_i64(),
    };
    if old_ptr != 0 && user_slice_mut(old_ptr, core::mem::size_of::<Itimerspec>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let absolute = flags & TIMER_ABSTIME as u32 != 0;
    let (old_value, old_interval, fire_now) = {
        let mut table = TIMERS.lock();
        let Some(timer) = table
            .entries
            .iter_mut()
            .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
        else {
            return Errno::EINVAL.as_i64();
        };
        let old_value = if timer.armed {
            timer.deadline_ns.saturating_sub(now_ns)
        } else {
            0
        };
        let old_interval = timer.interval_ns;
        let deadline_ns = if value_ns == 0 {
            0
        } else {
            match timer_deadline(timer.clockid, now_ns, value_ns, absolute) {
                Ok(deadline) => deadline,
                Err(errno) => return errno.as_i64(),
            }
        };
        timer.interval_ns = interval_ns;
        timer.armed = value_ns != 0;
        timer.deadline_ns = deadline_ns;
        timer.overrun = 0;
        let fire_now = timer.armed && deadline_ns <= now_ns;
        (old_value, old_interval, fire_now)
    };
    if old_ptr != 0 {
        let result = write_user(
            old_ptr,
            Itimerspec {
                it_interval: nanos_to_timespec(old_interval),
                it_value: nanos_to_timespec(old_value),
            },
        );
        if result != 0 {
            return result;
        }
    }
    if fire_now {
        expire_timers(now_ns);
    } else if value_ns != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    0
}

/// `timer_gettime(timerid, curr)`.
pub(in crate::syscall) fn sys_timer_gettime(timerid: u64, curr_ptr: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let (value_ns, interval_ns) = {
        let table = TIMERS.lock();
        let Some(timer) = table
            .entries
            .iter()
            .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
        else {
            return Errno::EINVAL.as_i64();
        };
        let value_ns = if timer.armed {
            timer.deadline_ns.saturating_sub(now_ns)
        } else {
            0
        };
        (value_ns, timer.interval_ns)
    };
    write_user(
        curr_ptr,
        Itimerspec {
            it_interval: nanos_to_timespec(interval_ns),
            it_value: nanos_to_timespec(value_ns),
        },
    )
}

/// `timer_getoverrun(timerid)`.
pub(in crate::syscall) fn sys_timer_getoverrun(timerid: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    let owner = current_owner();
    let table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter()
        .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
    else {
        return Errno::EINVAL.as_i64();
    };
    i64::from(timer.overrun)
}

/// `timer_delete(timerid)`.
pub(in crate::syscall) fn sys_timer_delete(timerid: u64) -> i64 {
    let id = match decode_timer_id(timerid) {
        Ok(id) => id,
        Err(errno) => return errno.as_i64(),
    };
    let owner = current_owner();
    let mut table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter_mut()
        .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
    else {
        return Errno::EINVAL.as_i64();
    };
    *timer = EMPTY_TIMER;
    0
}

/// Earliest armed POSIX timer deadline in monotonic nanoseconds.
pub(super) fn next_deadline_ns() -> Option<u64> {
    let table = TIMERS.lock();
    table
        .entries
        .iter()
        .filter(|entry| entry.used && entry.armed)
        .map(|entry| entry.deadline_ns)
        .min()
}

/// Deliver one captured expiration to its owning process.
fn deliver(event: FiredTimer, slot: usize) {
    if event.notify == sigev::NONE || event.signal == 0 {
        return;
    }
    let signal = u64::from(event.signal);
    if !crate::signals::valid_signal(signal) {
        return;
    }
    crate::fd::store_queued_siginfo(
        slot,
        signal,
        QueuedSiginfo {
            code: SI_TIMER,
            pid: event.id as u32,
            uid: event.overrun,
            value: event.value,
        },
    );
    crate::fd::notify_signalfd_signal(slot, signal);
    let result = if event.notify == sigev::THREAD_ID && event.target_tid > 0 {
        crate::process::tgkill(event.owner_tgid as i64, i64::from(event.target_tid), signal)
    } else {
        crate::process::send_signal(event.owner_tgid as i64, signal)
    };
    let _ = result;
    crate::process::wake_poll_waiters();
}

/// Fire every POSIX timer expired at `now_ns`.
///
/// Called from the timer hook without holding `PROCESSES`. Dead owners are
/// pruned from the table; periodic timers advance past `now_ns` and accumulate
/// overrun counts.
pub(super) fn expire_timers(now_ns: u64) {
    loop {
        let event = {
            let mut table = TIMERS.lock();
            let Some(timer) = table
                .entries
                .iter_mut()
                .find(|entry| entry.used && entry.armed && entry.deadline_ns <= now_ns)
            else {
                break;
            };
            let behind = now_ns.saturating_sub(timer.deadline_ns);
            let missed = behind.checked_div(timer.interval_ns).unwrap_or(0);
            let missed_u32 = u32::try_from(missed).unwrap_or(u32::MAX);
            timer.overrun = timer.overrun.saturating_add(missed_u32);
            let event = FiredTimer {
                id: timer.id,
                owner_tgid: timer.owner_tgid,
                notify: timer.notify,
                signal: timer.signal,
                target_tid: timer.target_tid,
                value: timer.value,
                overrun: timer.overrun,
            };
            if timer.interval_ns == 0 {
                timer.armed = false;
                timer.deadline_ns = 0;
            } else {
                let steps = missed.saturating_add(1);
                let advance = timer.interval_ns.saturating_mul(steps);
                timer.deadline_ns = timer.deadline_ns.saturating_add(advance);
                if timer.deadline_ns <= now_ns {
                    timer.deadline_ns = now_ns.saturating_add(timer.interval_ns);
                }
            }
            event
        };
        let Some(info) = crate::process::process_info(event.owner_tgid) else {
            let mut table = TIMERS.lock();
            for entry in &mut table.entries {
                if entry.used && entry.id == event.id && entry.owner_tgid == event.owner_tgid {
                    *entry = EMPTY_TIMER;
                }
            }
            continue;
        };
        deliver(event, info.slot);
    }
}
