//! Completion of blocked syscalls against the live user context.
//!
//! The scheduler calls [`complete_pending`] after activating the target
//! address space, so user-memory reads/writes happen in the right CR3. A
//! spurious wake-up restores the pending entry and leaves the process
//! `Blocked`; signals cancel the syscall with `-EINTR`.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;
use kernel_core::task::TaskState;

use crate::fd::{EpollState, Eventfd, Inotify};
use crate::pty::{PtyPair, PtySide};
use crate::signals::SIGPIPE;

use super::{Pending, PendingOutcome, set_pending, take_pending};
use crate::process::signal::{pending_deliverable, restore_wait_sigmask_locked, send_signal_in};
use crate::process::table::ProcessTable;

/// Finish the pending operation of `slot` against the live user frame.
///
/// The caller must hold the process table and must already have activated the
/// target address space (`activate_target`). On [`PendingOutcome::Blocked`] the
/// same operation is restored so a later wake-up can retry it; the process
/// state is left [`TaskState::Blocked`](kernel_core::task::TaskState::Blocked).
pub(crate) fn complete_pending(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
) -> PendingOutcome {
    let Some(pending) = take_pending(slot) else {
        return PendingOutcome::Ready;
    };
    let previous = super::enter_completion();
    let outcome = match pending.clone() {
        Pending::Wait {
            status_ptr,
            pid,
            options,
        } => crate::process::wait::complete_wait(table, slot, frame, status_ptr, pid, options),
        Pending::Vfork { child, released } => complete_vfork(table, slot, frame, child, released),
        Pending::ConsoleRead { ptr, len } => complete_console_read(table, slot, frame, ptr, len),
        Pending::Futex {
            deadline_ns, woken, ..
        } => complete_futex(table, slot, frame, deadline_ns, woken),
        Pending::SignalWait {
            mask,
            info_ptr,
            deadline_ns,
        } => super::complete_signal_wait(table, slot, frame, mask, info_ptr, deadline_ns),
        Pending::PipeRead { end, ptr, len } => {
            complete_pipe_read(table, slot, frame, &end, ptr, len)
        }
        Pending::PipeWrite { end, ptr, len } => {
            complete_pipe_write(table, slot, frame, &end, ptr, len)
        }
        Pending::EventfdRead { eventfd, ptr, len } => {
            complete_eventfd_read(table, slot, frame, &eventfd, ptr, len)
        }
        Pending::WaitId {
            infop,
            idtype,
            id,
            options,
        } => {
            crate::process::waitid::complete_waitid(table, slot, frame, infop, idtype, id, options)
        }
        Pending::SignalfdRead { signalfd, ptr, len } => {
            complete_signalfd_read(table, slot, frame, &signalfd, ptr, len)
        }
        Pending::InotifyRead { inotify, ptr, len } => {
            complete_inotify_read(table, slot, frame, &inotify, ptr, len)
        }
        Pending::TimerfdRead { timerfd, ptr, len } => {
            complete_timerfd_read(table, slot, frame, &timerfd, ptr, len)
        }
        Pending::PtyRead {
            pair,
            side,
            ptr,
            len,
        } => complete_pty_read(table, slot, frame, &pair, side, ptr, len),
        Pending::PtyWrite {
            pair,
            side,
            ptr,
            len,
        } => complete_pty_write(table, slot, frame, &pair, side, ptr, len),
        Pending::NetRead {
            socket,
            ptr,
            len,
            from,
        } => complete_net_read(table, slot, frame, &socket, ptr, len, from),
        Pending::NetAccept {
            socket,
            addr,
            addrlen_ptr,
            cloexec,
            nonblock,
        } => complete_net_accept(
            table,
            slot,
            frame,
            &socket,
            (addr, addrlen_ptr),
            cloexec,
            nonblock,
        ),
        Pending::Poll {
            fds_ptr,
            nfds,
            deadline,
        } => complete_poll(table, slot, frame, fds_ptr, nfds, deadline),
        Pending::Epoll {
            state,
            events_ptr,
            maxevents,
            deadline,
        } => complete_epoll(table, slot, frame, &state, events_ptr, maxevents, deadline),
        Pending::Select { state } => complete_select(table, slot, frame, &state),
        Pending::Flock {
            key,
            owner,
            exclusive,
        } => complete_flock(table, slot, frame, key, owner, exclusive),
        Pending::RecordLock {
            key,
            owner,
            pid,
            exclusive,
            start,
            end,
        } => complete_record_lock(table, slot, frame, key, owner, pid, exclusive, start, end),
        Pending::MsgRecv {
            msqid,
            msgp,
            msgsz,
            msgtyp,
            msgflg,
        } => complete_msg_recv(table, slot, frame, (msqid, msgp, msgsz, msgtyp, msgflg)),
        Pending::SemOp { semid, ops } => complete_semop(table, slot, frame, semid, &ops),
    };
    let outcome = if outcome == PendingOutcome::Blocked && !set_pending(slot, pending) {
        // The slot vanished while blocked; nothing can wait for it anymore.
        PendingOutcome::Ready
    } else {
        outcome
    };
    super::leave_completion(previous);
    outcome
}

/// Retry a blocked console read in the target address space.
fn complete_console_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    match crate::syscall::console_try_read(buffer) {
        crate::syscall::ConsoleReadOutcome::Read(read) => {
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        crate::syscall::ConsoleReadOutcome::WouldBlock => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        crate::syscall::ConsoleReadOutcome::Signal(signal) => {
            let pgrp = crate::console::console_pgrp();
            let mut delivered = false;
            if pgrp > 0 && send_signal_in(table, -i64::from(pgrp), signal).is_ok() {
                delivered = true;
            }
            if !delivered
                && let Some(pid) = table
                    .slots
                    .get(slot)
                    .and_then(|slot| slot.as_ref())
                    .map(|process| process.tgid)
                && let Ok(pid) = i64::try_from(pid)
            {
                let _ = send_signal_in(table, pid, signal);
            }
            set_frame_result(frame, Errno::EINTR.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

fn complete_msg_recv(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    args: (i32, u64, u64, i64, i32),
) -> PendingOutcome {
    let (msqid, msgp, msgsz, msgtyp, msgflg) = args;
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let (root, caller) = table.slots.get(slot).and_then(|slot| slot.as_ref()).map_or(
        (Frame::default(), crate::syscall::sysvipc::Caller::default()),
        |process| {
            (
                process.root,
                crate::syscall::sysvipc::Caller {
                    uid: process.cred.euid,
                    gid: process.cred.egid,
                    pid: i32::try_from(process.tgid).unwrap_or(i32::MAX),
                },
            )
        },
    );
    match crate::syscall::sysvipc::try_msg_recv(msqid, msgp, msgsz, msgtyp, msgflg, root, caller) {
        Ok(Some(length)) => {
            set_frame_result(frame, length as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(None) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(errno) => {
            set_frame_result(frame, errno.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

fn complete_semop(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    semid: i32,
    ops: &[crate::syscall::sysvipc::Sembuf],
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let pid = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(0, |process| i32::try_from(process.tgid).unwrap_or(i32::MAX));
    match crate::syscall::sysvipc::try_semop(semid, ops, pid) {
        Ok(()) => {
            super::wake_sem_waiters_locked(table, semid);
            set_frame_result(frame, 0);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(Errno::EAGAIN) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(errno) => {
            set_frame_result(frame, errno.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken `flock` request.
fn complete_flock(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    key: kernel_fs::vfs::CacheId,
    owner: u64,
    exclusive: bool,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    match crate::fd::flock_try_lock(key, owner, exclusive) {
        Ok(()) => {
            set_frame_result(frame, 0);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken `fcntl` record-lock request.
#[allow(clippy::too_many_arguments)]
fn complete_record_lock(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    key: kernel_fs::vfs::CacheId,
    owner: u64,
    pid: i32,
    exclusive: bool,
    start: u64,
    end: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    match crate::fd::record_try_lock(key, owner, pid, exclusive, start, end) {
        Ok(()) => {
            set_frame_result(frame, 0);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken private futex wait.
///
/// A deliverable signal (`SIGKILL` included) cancels the call with `-EINTR`
/// exactly like `wait4` and pipes; otherwise the syscall returns 0. The word is
/// not re-read: a successful wake is authoritative, so userspace must loop.
fn complete_vfork(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    child: u64,
    released: bool,
) -> PendingOutcome {
    if !released {
        let _ = set_pending(
            slot,
            Pending::Vfork {
                child,
                released: false,
            },
        );
        set_slot_state(table, slot, TaskState::Blocked);
        return PendingOutcome::Blocked;
    }
    set_frame_result(frame, child as i64);
    set_slot_state(table, slot, TaskState::Running);
    PendingOutcome::Ready
}

fn complete_futex(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    deadline_ns: Option<u64>,
    woken: bool,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if woken {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if deadline_ns.is_some_and(|deadline| monotonic_nanos() >= deadline) {
        set_frame_result(frame, Errno::ETIMEDOUT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    set_slot_state(table, slot, TaskState::Blocked);
    PendingOutcome::Blocked
}

/// Retry a blocked pipe read in the target address space.
fn complete_pipe_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    end: &crate::fd::PipeReadEnd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    // A deliverable signal (SIGKILL included) cancels the syscall with EINTR
    // before the scheduler hands control to the handler or terminates.
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    match end.read_without_wake(buffer) {
        Ok(read) => {
            if read > 0 {
                super::wake_pipe_waiters_locked(
                    table,
                    end.pipe_arc(),
                    crate::process::PipeWaiter::Write,
                );
            }
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if end.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked pipe write in the target address space.
fn complete_pipe_write(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    end: &crate::fd::PipeWriteEnd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(bytes) = crate::syscall::user_slice_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    match end.write_without_wake(bytes) {
        Ok(written) => {
            if written > 0 {
                super::wake_pipe_waiters_locked(
                    table,
                    end.pipe_arc(),
                    crate::process::PipeWaiter::Read,
                );
            }
            set_frame_result(frame, written as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::Abi(Errno::EPIPE)) => {
            raise_sigpipe(table, slot);
            set_frame_result(frame, Errno::EPIPE.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if end.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked eventfd read in the target address space.
fn complete_eventfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    eventfd: &Arc<Eventfd>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < 8 {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    match eventfd.read_without_wake(buffer) {
        Ok(read) => {
            // Draining the counter can make the descriptor writable again.
            super::wake_eventfd_waiters_locked(table, eventfd);
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if eventfd.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked signalfd read in the target address space.
fn complete_signalfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    signalfd: &crate::fd::Signalfd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < crate::fd::SIGNALFD_SIGINFO_SIZE {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let mask = signalfd.mask();
    match crate::process::signal::take_pending_signal_in(table, slot, mask) {
        Some(signal) => {
            let ready = crate::process::signal::pending_signal_in(table, slot, mask).is_some();
            signalfd.set_ready(ready);
            crate::fd::signalfd_store_siginfo(
                &mut buffer[..crate::fd::SIGNALFD_SIGINFO_SIZE],
                signal,
            );
            set_frame_result(frame, crate::fd::SIGNALFD_SIGINFO_SIZE as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        None => {
            if signalfd.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
    }
}

/// Retry a blocked inotify read in the target address space.
fn complete_inotify_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    inotify: &Arc<Inotify>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < crate::fd::INOTIFY_EVENT_HEADER {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    match inotify.read(buffer) {
        Ok(read) => {
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if inotify.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked timerfd read in the target address space.
fn complete_timerfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    timerfd: &Arc<crate::fd::Timerfd>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < 8 {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    match timerfd.read_without_wake(buffer) {
        Ok(read) => {
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if timerfd.nonblock() {
                set_frame_result(frame, Errno::EAGAIN.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked PTY read in the target address space.
fn complete_pty_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    pair: &Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = match side {
        PtySide::Master => pair.read_master(buffer),
        PtySide::Slave => pair.read_slave(buffer),
    };
    match result {
        Ok(read) => {
            set_frame_result(frame, read as i64);
            set_slot_state(table, slot, TaskState::Running);
            super::wake_pty_waiters_locked(table, pair);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked PTY write in the target address space.
fn complete_pty_write(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    pair: &Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(bytes) = crate::syscall::user_slice_for(root, ptr, len) else {
        set_frame_result(frame, Errno::EFAULT.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = match side {
        PtySide::Master => pair.write_master(bytes),
        PtySide::Slave => pair.write_slave(bytes),
    };
    match result {
        Ok(written) => {
            set_frame_result(frame, written as i64);
            set_slot_state(table, slot, TaskState::Running);
            super::wake_pty_waiters_locked(table, pair);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken socket read in the target address space.
///
/// The completion runs with `PROCESSES` held, so the socket helpers only
/// consume data already queued by the drain that woke the process. A
/// `WouldBlock` means the wake was spurious (activity on another socket) and
/// the task blocks again. `from` writes the UDP source address and its
/// `socklen_t` before returning the byte count.
fn complete_net_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    socket: &Arc<crate::net::NetSocket>,
    ptr: u64,
    len: u64,
    from: Option<(u64, u64)>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let mut empty = [];
    let buffer: &mut [u8] = if len == 0 {
        &mut empty
    } else {
        let Some(buffer) = crate::syscall::user_slice_mut_for(root, ptr, len) else {
            set_frame_result(frame, Errno::EFAULT.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            return PendingOutcome::Ready;
        };
        buffer
    };

    let received = match from {
        Some((addr, addrlen_ptr)) => match socket.recv_from(buffer) {
            Ok(Some((src, src_port, read))) => {
                if store_sockaddr_for(root, addr, addrlen_ptr, src, src_port).is_err() {
                    set_frame_result(frame, Errno::EFAULT.as_i64());
                    set_slot_state(table, slot, TaskState::Running);
                    return PendingOutcome::Ready;
                }
                read
            }
            Ok(None) => {
                set_slot_state(table, slot, TaskState::Blocked);
                return PendingOutcome::Blocked;
            }
            Err(error) => {
                set_frame_result(frame, error.as_errno().as_i64());
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
        },
        None => match socket.read(buffer) {
            Ok(read) => read,
            Err(KernelError::WouldBlock) => {
                set_slot_state(table, slot, TaskState::Blocked);
                return PendingOutcome::Blocked;
            }
            Err(error) => {
                set_frame_result(frame, error.as_errno().as_i64());
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
        },
    };
    set_frame_result(frame, received as i64);
    set_slot_state(table, slot, TaskState::Running);
    PendingOutcome::Ready
}

/// Finish a woken `accept(2)` in the target address space.
///
/// The completion runs with `PROCESSES` held and skips the NIC drain. It pops
/// one established connection, validates the optional `sockaddr_in` pointers
/// again, installs the new descriptor with the validated `accept4` flags and
/// returns its number. An empty queue is a spurious wake and blocks again.
fn complete_net_accept(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    socket: &Arc<crate::net::NetSocket>,
    out: (u64, u64),
    cloexec: bool,
    nonblock: bool,
) -> PendingOutcome {
    let (addr, addrlen_ptr) = out;
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    match socket.accept(nonblock) {
        Ok(Some(accepted)) => {
            let stored = match &accepted {
                crate::net::AcceptedSocket::Unix(unix) => {
                    store_unix_sockaddr_for(root, addr, addrlen_ptr, unix.peer_addr().as_ref())
                }
                crate::net::AcceptedSocket::Tcp(_) => {
                    let Some((ip, port)) = accepted.peer_addr() else {
                        set_frame_result(frame, Errno::EINVAL.as_i64());
                        set_slot_state(table, slot, TaskState::Running);
                        return PendingOutcome::Ready;
                    };
                    store_sockaddr_for(root, addr, addrlen_ptr, ip, port)
                }
            };
            if let Err(errno) = stored {
                set_frame_result(frame, errno.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            let nofile = crate::process::table::rlimit_cur_for_table(
                table,
                slot,
                crate::process::RLIMIT_NOFILE as usize,
            );
            match crate::fd::fd_tcp_accepted_with_limit(slot, accepted, cloexec, nofile) {
                Ok(fd) => {
                    set_frame_result(frame, fd as i64);
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
                Err(error) => {
                    set_frame_result(frame, error.as_errno().as_i64());
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
            }
        }
        Ok(None) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            set_frame_result(frame, error.as_errno().as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Write a `sockaddr_un` and its truncated length for a completed `accept`.
///
/// Completion runs with the target address space active but `PROCESSES` held,
/// so every user range is validated against `root` explicitly. A null `addr`
/// suppresses the peer address; `addrlen_ptr` must name a writable length.
fn store_unix_sockaddr_for(
    root: Frame,
    addr: u64,
    addrlen_ptr: u64,
    name: Option<&kernel_net::unix::UnixAddr>,
) -> Result<(), Errno> {
    use kernel_net::unix;
    if addr == 0 {
        return Ok(());
    }
    if addrlen_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let capacity = {
        let Some(bytes) = crate::syscall::user_slice_mut_for(root, addrlen_ptr, 4) else {
            return Err(Errno::EFAULT);
        };
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        u32::from_ne_bytes(raw) as usize
    };
    if capacity < 2 {
        return Err(Errno::EINVAL);
    }
    let capacity = capacity.min(unix::SOCKADDR_UN_LEN);
    let (bytes, length) = unix::encode_addr(name);
    let written = length.min(capacity);
    if written == 0 {
        return Err(Errno::EINVAL);
    }
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, addr, written) else {
        return Err(Errno::EFAULT);
    };
    buffer.copy_from_slice(&bytes[..written]);
    let Some(length) = crate::syscall::user_slice_mut_for(root, addrlen_ptr, 4) else {
        return Err(Errno::EFAULT);
    };
    length.copy_from_slice(&(written as u32).to_ne_bytes());
    Ok(())
}

/// Write a `sockaddr_in` and its length for a completed `recvfrom`.
///
/// The syscall validated both pointers before blocking; user pages can still
/// be unmapped, so the completion revalidates and reports `EFAULT` instead of
/// trusting the earlier check.
fn store_sockaddr_for(
    root: Frame,
    addr: u64,
    addrlen_ptr: u64,
    ip: crate::net::Ipv4Addr,
    port: u16,
) -> Result<(), Errno> {
    if addr == 0 {
        return Ok(());
    }
    let mut bytes = [0u8; 16];
    bytes[0..2].copy_from_slice(&2u16.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&ip.octets());
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, addr, bytes.len()) else {
        return Err(Errno::EFAULT);
    };
    buffer.copy_from_slice(&bytes);
    if addrlen_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let Some(length) = crate::syscall::user_slice_mut_for(root, addrlen_ptr, 4) else {
        return Err(Errno::EFAULT);
    };
    length.copy_from_slice(&(bytes.len() as u32).to_ne_bytes());
    Ok(())
}

/// Retry a blocked `poll` in the target address space.
///
/// Readiness wins over an expired deadline, matching Linux: data that arrived
/// while the task was being scheduled is still reported. With no ready
/// descriptor an expired deadline returns 0, otherwise the task blocks again.
fn complete_poll(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    fds_ptr: u64,
    nfds: u64,
    deadline: Option<u64>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(nfds) = usize::try_from(nfds) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        restore_wait_sigmask_locked(table, slot);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    match crate::syscall::poll_scan_for(root, fd_slot, fds_ptr, nfds) {
        Ok(ready) if ready > 0 => {
            set_frame_result(frame, ready);
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(_) if deadline_expired(deadline) => {
            set_frame_result(frame, 0);
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(_) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(errno) => {
            set_frame_result(frame, errno.as_i64());
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked `epoll_wait` in the target address space.
fn complete_epoll(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    state: &Arc<EpollState>,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<u64>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(maxevents) = usize::try_from(maxevents) else {
        set_frame_result(frame, Errno::EINVAL.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    let ready = crate::fd::epoll_collect(fd_slot, state, maxevents);
    if !ready.is_empty() {
        match crate::syscall::write_epoll_events_for(root, events_ptr, maxevents, &ready) {
            Ok(count) => {
                set_frame_result(frame, count as i64);
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            }
            Err(errno) => {
                set_frame_result(frame, errno.as_i64());
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            }
        }
    } else if deadline_expired(deadline) {
        set_frame_result(frame, 0);
        set_slot_state(table, slot, TaskState::Running);
        PendingOutcome::Ready
    } else {
        set_slot_state(table, slot, TaskState::Blocked);
        PendingOutcome::Blocked
    }
}

/// Retry a blocked `select`/`pselect6` in the target address space.
fn complete_select(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    state: &Arc<crate::syscall::select::SelectState>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    match state.scan(fd_slot) {
        Ok((ready, read_out, write_out, except_out))
            if ready > 0 || deadline_expired(state.deadline) =>
        {
            let result = if ready > 0 { ready } else { 0 };
            match state.write_sets_for(root, &read_out, &write_out, &except_out) {
                Ok(()) => {
                    set_frame_result(frame, result);
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
                Err(errno) => {
                    set_frame_result(frame, errno.as_i64());
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
            }
        }
        Ok(_) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(errno) => {
            set_frame_result(frame, errno.as_i64());
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// True when the tick deadline has been reached.
fn deadline_expired(deadline: Option<u64>) -> bool {
    deadline.is_some_and(|deadline| timer::ticks() >= deadline)
}

/// Queue `SIGPIPE` for the process that owns `slot`.
fn raise_sigpipe(table: &mut ProcessTable, slot: usize) {
    let pid = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(0, |process| process.pid);
    if let Ok(pid) = i64::try_from(pid) {
        let _ = send_signal_in(table, pid, SIGPIPE);
    }
}

fn set_slot_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}
