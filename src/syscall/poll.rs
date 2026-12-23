//! `poll`, `ppoll` and the basic `epoll` family.
//!
//! Readiness lives in `fd::fd_poll`; this module only validates the user
//! buffers, writes `revents`/`epoll_event` records and blocks through
//! [`crate::process::Pending`] when nothing is ready. `epoll_pwait2` shares the
//! `epoll_pwait` path with a `timespec` deadline instead of milliseconds.
//!
//! Timeouts are approximated by the uncalibrated LAPIC tick counter: one tick
//! is nominally 10 ms (`TIMER_TICKS_PER_SEC = 100`), a positive timeout is
//! rounded up to whole ticks and may expire up to one tick late. A negative
//! timeout waits forever and `0` only probes readiness.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::Timespec;
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;

use crate::fd::{
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EpollEvent, MAX_EPOLL_EVENTS, epoll_collect,
    fd_epoll_create, fd_epoll_ctl, fd_epoll_state, fd_poll,
};

use super::user::{read_user, read_user_u64, user_slice_mut, user_slice_mut_for};
use super::{MAX_POLL_FDS, POLLFD_SIZE, TIMER_TICKS_PER_SEC};

/// Size of `struct epoll_event` on x86_64 (packed: `events` + `data`).
const EPOLL_EVENT_SIZE: u64 = 12;
const _: () = assert!(EPOLL_EVENT_SIZE == size_of::<EpollEvent>() as u64);

/// `O_CLOEXEC` is the only accepted `epoll_create1` flag.
const EPOLL_CLOEXEC: u64 = OpenFlags::CLOEXEC.bits() as u64;

/// Descriptor table slot of the running process (slot 0 before `process::init`).
fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Nominal duration of one timer tick in milliseconds.
const TICK_MS: u64 = 1000 / TIMER_TICKS_PER_SEC;

/// Deadline and immediate flag for a `poll`/`epoll_wait` timeout in ms.
fn timeout_deadline(timeout_ms: i32) -> (bool, Option<u64>) {
    if timeout_ms < 0 {
        (false, None)
    } else if timeout_ms == 0 {
        (true, None)
    } else {
        let ticks = (timeout_ms as u64).div_ceil(TICK_MS.max(1)).max(1);
        (false, Some(timer::ticks().saturating_add(ticks)))
    }
}

/// Deadline and immediate flag for a `ppoll`/`epoll_pwait` `timespec`.
///
/// A null pointer means an infinite wait. `tv_nsec` outside `0..1e9` and a
/// negative `tv_sec` are `EINVAL`; a zero interval only probes readiness.
fn timespec_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let timespec = read_user::<Timespec>(ptr)?;
    if timespec.tv_sec < 0 || !(0..1_000_000_000).contains(&timespec.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    let nanos = (timespec.tv_sec as u128) * 1_000_000_000 + timespec.tv_nsec as u128;
    if nanos == 0 {
        return Ok((true, None));
    }
    let tick_ns = 1_000_000_000u128 / u128::from(TIMER_TICKS_PER_SEC);
    let ticks = nanos.div_ceil(tick_ns.max(1)).max(1);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    Ok((false, Some(timer::ticks().saturating_add(ticks))))
}

/// Scan one `pollfd` array and write every `revents`.
///
/// Returns the number of descriptors with non-zero `revents`. Negative
/// descriptors are ignored and closed descriptors report `POLLNVAL`.
pub(crate) fn poll_scan(slot: usize, fds_ptr: u64, nfds: usize) -> Result<i64, Errno> {
    if nfds == 0 {
        return Ok(0);
    }
    let len = nfds.checked_mul(POLLFD_SIZE).ok_or(Errno::EINVAL)?;
    let Some(buffer) = user_slice_mut(fds_ptr, len) else {
        return Err(Errno::EFAULT);
    };
    poll_scan_buffer(slot, buffer)
}

/// `poll_scan` for completion paths that hold `PROCESSES` and know the root.
pub(crate) fn poll_scan_for(
    root: Frame,
    slot: usize,
    fds_ptr: u64,
    nfds: usize,
) -> Result<i64, Errno> {
    if nfds == 0 {
        return Ok(0);
    }
    let len = nfds.checked_mul(POLLFD_SIZE).ok_or(Errno::EINVAL)?;
    let Some(buffer) = user_slice_mut_for(root, fds_ptr, len) else {
        return Err(Errno::EFAULT);
    };
    poll_scan_buffer(slot, buffer)
}

/// Earliest timerfd deadline among the descriptors of a blocked `poll`.
///
/// Completion and the idle path run with `PROCESSES` held, so the pollfd array
/// is read through the explicit address-space root. Descriptors that are not
/// timerfds contribute no deadline.
pub(crate) fn poll_timerfd_deadline_for(
    root: Frame,
    slot: usize,
    fds_ptr: u64,
    nfds: u64,
) -> Option<u64> {
    // Host tests carry fake roots and do not map the user window, so reading
    // the pollfd array would fault. Timerfd deadlines are exercised directly.
    #[cfg(test)]
    {
        let _ = (root, slot, fds_ptr, nfds);
        None
    }
    #[cfg(not(test))]
    {
        let nfds = usize::try_from(nfds).ok()?.min(MAX_POLL_FDS as usize);
        let len = nfds.checked_mul(POLLFD_SIZE)?;
        // The caller holds `PROCESSES` and may run on behalf of another task
        // (the idle path and the timer hook), so the active CR3 is not
        // necessarily `root`. Validate and read the pollfd array under the
        // owner's address space and restore the previous root afterwards; all
        // roots keep the kernel mappings and the current stack reachable.
        let active = kernel_core::cpu::read_cr3();
        let switching = active != root.start().get();
        if switching && kernel_core::cpu::switch_address_space(root).is_err() {
            return None;
        }
        let earliest = (|| {
            let buffer = super::user::user_slice_for(root, fds_ptr, len)?;
            let mut earliest = None;
            for chunk in buffer.as_chunks::<POLLFD_SIZE>().0 {
                let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if fd < 0 {
                    continue;
                }
                let Some(timerfd) = crate::fd::fd_timerfd_object(slot, fd as u64) else {
                    continue;
                };
                let Some(deadline) = timerfd.next_tick_deadline() else {
                    continue;
                };
                earliest = Some(earliest.map_or(deadline, |current: u64| current.min(deadline)));
            }
            earliest
        })();
        if switching {
            let page = kernel_core::mem::PAGE_SIZE as u64;
            let previous = Frame::from_number((active & !(page - 1)) >> 12);
            let _ = kernel_core::cpu::switch_address_space(previous);
        }
        earliest
    }
}

fn poll_scan_buffer(slot: usize, buffer: &mut [u8]) -> Result<i64, Errno> {
    let nfds = buffer.len() / POLLFD_SIZE;
    let mut ready = 0i64;
    for index in 0..nfds {
        let offset = index * POLLFD_SIZE;
        let fd = i32::from_le_bytes([
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
        ]);
        let events = i16::from_le_bytes([buffer[offset + 4], buffer[offset + 5]]);
        let revents = if fd < 0 {
            0
        } else {
            fd_poll(slot, fd as u64, events)
        };
        buffer[offset + 6..offset + 8].copy_from_slice(&revents.to_le_bytes());
        if revents != 0 {
            ready += 1;
        }
    }
    Ok(ready)
}

/// Shared body of `poll` and `ppoll`.
///
/// Returns the syscall result and whether the caller actually blocked; the
/// latter lets `ppoll` keep its temporary signal mask installed only when the
/// scheduler will finish the operation later.
fn poll_common(fds: u64, nfds: u64, immediate: bool, deadline: Option<u64>) -> (i64, bool) {
    if nfds > MAX_POLL_FDS {
        return (Errno::EINVAL.as_i64(), false);
    }
    let Ok(nfds) = usize::try_from(nfds) else {
        return (Errno::EINVAL.as_i64(), false);
    };
    let slot = active_slot();
    let ready = match poll_scan(slot, fds, nfds) {
        Ok(ready) => ready,
        Err(errno) => return (errno.as_i64(), false),
    };
    if ready > 0 || immediate || deadline.is_some_and(|deadline| timer::ticks() >= deadline) {
        return (ready, false);
    }
    match crate::process::block_on_poll(fds, nfds as u64, deadline) {
        Ok(()) => (0, true),
        Err(error) => (error.as_errno().as_i64(), false),
    }
}

/// `poll(fds, nfds, timeout)`: readiness with an optional tick deadline.
pub(super) fn sys_poll(fds: u64, nfds: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    poll_common(fds, nfds, immediate, deadline).0
}

/// `ppoll(fds, nfds, timeout, sigmask)`: `poll` with a `timespec` timeout.
///
/// A non-null `sigmask` temporarily replaces the caller's blocked mask while
/// waiting, matching Linux. This is how Ninja receives `SIGCHLD` while its
/// ppoll-based event loop has the signal normally blocked.
pub(super) fn sys_ppoll(fds: u64, nfds: u64, timespec: u64, sigmask: u64) -> i64 {
    let (immediate, deadline) = match timespec_deadline(timespec) {
        Ok(timeout) => timeout,
        Err(errno) => return errno.as_i64(),
    };
    if sigmask == 0 {
        return poll_common(fds, nfds, immediate, deadline).0;
    }
    let mask = match read_user_u64(sigmask) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    match crate::process::begin_wait_sigmask(mask) {
        Ok(true) => return Errno::EINTR.as_i64(),
        Ok(false) => {}
        Err(error) => return error.as_errno().as_i64(),
    }
    let (result, blocked) = poll_common(fds, nfds, immediate, deadline);
    if !blocked {
        let _ = crate::process::end_wait_sigmask();
    }
    result
}

/// `epoll_create(size)`: legacy form of `epoll_create1(0)`.
///
/// Linux only requires a positive `int size` and ignores the value otherwise;
/// zero or negative sizes are `EINVAL`.
pub(super) fn sys_epoll_create(size: u64) -> i64 {
    if size as u32 as i32 <= 0 {
        return Errno::EINVAL.as_i64();
    }
    sys_epoll_create1(0)
}

/// `epoll_create1(flags)`: create an epoll descriptor.
pub(super) fn sys_epoll_create1(flags: u64) -> i64 {
    if flags & !EPOLL_CLOEXEC != 0 {
        return Errno::EINVAL.as_i64();
    }
    match fd_epoll_create(active_slot(), flags & EPOLL_CLOEXEC != 0) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `epoll_ctl(epfd, op, fd, event)`: add, remove or modify an interest.
pub(super) fn sys_epoll_ctl(epfd: u64, op: u64, fd: u64, event_ptr: u64) -> i64 {
    if !matches!(op, EPOLL_CTL_ADD | EPOLL_CTL_DEL | EPOLL_CTL_MOD) {
        return Errno::EINVAL.as_i64();
    }
    let (events, data) = if op == EPOLL_CTL_DEL {
        (0, 0)
    } else {
        match read_user::<EpollEvent>(event_ptr) {
            Ok(event) => (event.events, event.data),
            Err(errno) => return errno.as_i64(),
        }
    };
    match fd_epoll_ctl(active_slot(), epfd, op, fd, events, data) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Write up to `maxevents` packed `epoll_event` records into user memory.
pub(crate) fn write_epoll_events(
    events_ptr: u64,
    maxevents: usize,
    events: &[(u32, u64)],
) -> Result<usize, Errno> {
    if events.is_empty() {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE as usize)
        .ok_or(Errno::EINVAL)?;
    let Some(buffer) = user_slice_mut(events_ptr, len) else {
        return Err(Errno::EFAULT);
    };
    Ok(write_epoll_events_buffer(buffer, events))
}

/// `write_epoll_events` for completion paths that hold `PROCESSES`.
pub(crate) fn write_epoll_events_for(
    root: Frame,
    events_ptr: u64,
    maxevents: usize,
    events: &[(u32, u64)],
) -> Result<usize, Errno> {
    if events.is_empty() {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE as usize)
        .ok_or(Errno::EINVAL)?;
    let Some(buffer) = user_slice_mut_for(root, events_ptr, len) else {
        return Err(Errno::EFAULT);
    };
    Ok(write_epoll_events_buffer(buffer, events))
}

fn write_epoll_events_buffer(buffer: &mut [u8], events: &[(u32, u64)]) -> usize {
    for (index, (event_events, data)) in events.iter().enumerate() {
        let offset = index * EPOLL_EVENT_SIZE as usize;
        buffer[offset..offset + 4].copy_from_slice(&event_events.to_le_bytes());
        buffer[offset + 4..offset + 12].copy_from_slice(&data.to_le_bytes());
    }
    events.len()
}

/// Shared body of `epoll_wait` and `epoll_pwait`.
fn epoll_wait_common(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    immediate: bool,
    deadline: Option<u64>,
) -> i64 {
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS as u64 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(maxevents) = usize::try_from(maxevents) else {
        return Errno::EINVAL.as_i64();
    };
    let len = match maxevents.checked_mul(EPOLL_EVENT_SIZE as usize) {
        Some(len) => len,
        None => return Errno::EINVAL.as_i64(),
    };
    if user_slice_mut(events_ptr, len).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let slot = active_slot();
    let state = match fd_epoll_state(slot, epfd) {
        Ok(state) => state,
        Err(error) => return error.as_errno().as_i64(),
    };
    let ready = epoll_collect(slot, &state, maxevents);
    if !ready.is_empty() {
        return match write_epoll_events(events_ptr, maxevents, &ready) {
            Ok(count) => count as i64,
            Err(errno) => errno.as_i64(),
        };
    }
    if immediate || deadline.is_some_and(|deadline| timer::ticks() >= deadline) {
        return 0;
    }
    match crate::process::block_on_epoll(state, events_ptr, maxevents as u64, deadline) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `epoll_wait(epfd, events, maxevents, timeout)`.
pub(super) fn sys_epoll_wait(epfd: u64, events_ptr: u64, maxevents: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}

/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
///
/// The signal mask is ignored; blocked waits still return `EINTR` when a
/// deliverable signal is pending.
pub(super) fn sys_epoll_pwait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> i64 {
    let (immediate, deadline) = timeout_deadline(timeout as u32 as i32);
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}

/// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
///
/// `maxevents`, the event buffer and `epfd` are validated exactly like
/// `epoll_pwait`. The timeout is a user `timespec` pointer: null waits forever,
/// `tv_nsec` must fall in `0..1e9` and a zero interval only probes readiness.
/// The signal mask is ignored.
pub(super) fn sys_epoll_pwait2(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> i64 {
    if maxevents == 0 || maxevents > MAX_EPOLL_EVENTS as u64 {
        return Errno::EINVAL.as_i64();
    }
    let (immediate, deadline) = match timespec_deadline(timeout) {
        Ok(timeout) => timeout,
        Err(errno) => return errno.as_i64(),
    };
    epoll_wait_common(epfd, events_ptr, maxevents, immediate, deadline)
}
