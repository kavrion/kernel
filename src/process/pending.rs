//! Pending syscall state for blocked processes.
//!
//! A [`Process`](super::table::Process) is `Copy` and lives inline in the
//! process table, so it cannot own an `Arc` or a dynamically sized wait queue.
//! The operation that blocked a task is therefore stored in a per-slot side
//! table: the scheduler keeps the saved user frame in the process and this
//! module keeps the arguments needed to finish the syscall once the task is
//! selected again with its address space active.
//!
//! Several families exist: `wait4` (a child exit wakes the parent), anonymous
//! pipes (data or EOF wakes readers, free space or `EPIPE` wakes writers),
//! eventfds (a counter write wakes blocked readers), `poll`/`ppoll` (pipe, PTY,
//! eventfd or socket activity or a tick deadline wakes the caller),
//! `epoll_wait`/`epoll_pwait` (same wake-ups over a shared interest list) and
//! blocking socket reads (a processed network frame wakes them and completion
//! retries the receive). Private futexes use the same mechanism: a
//! `FUTEX_WAIT` stores [`Pending::Futex`] and `FUTEX_WAKE` marks matching
//! slots `Runnable`.
//! Completion is dispatched by [`complete_pending`] after `activate_target`
//! switched CR3, so user-memory reads/writes and wait-status writes run in the
//! right address space.
//!
//! Lock order: `PROCESSES -> PENDING -> pipe/PTY/socket state`. Wake-ups run
//! from state transitions only after the object lock is released. A pending
//! pipe or socket operation always keeps an `Arc` to its object alive; the
//! descriptor table keeps another one for the blocked process, so clearing a
//! pending entry does not normally run its `Drop` under `PROCESSES`. A pending
//! epoll operation keeps its shared [`EpollState`] alive even if every epoll
//! descriptor is closed while the task sleeps.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::fd::{EpollState, Eventfd, Inotify, Pipe, PipeReadEnd, PipeWriteEnd, Signalfd, Timerfd};
use crate::net::NetSocket;
use crate::pty::{PtyPair, PtySide};
use crate::syscall::select::SelectState;
use crate::syscall::sysvipc::Sembuf;
use kernel_fs::vfs::CacheId;

use super::MAX_PROCESSES;
use super::futex::FutexKey;
use super::table::{PROCESSES, ProcessTable};

mod accept;
mod complete;
mod deadline;
mod signal_wait;
#[cfg(test)]
mod tests;

pub(crate) use accept::block_on_net_accept;
pub(crate) use complete::complete_pending;
pub(crate) use deadline::{IdleAction, idle_action, next_io_deadline, wait_until, wake_expired_io};
pub(crate) use signal_wait::{complete_signal_wait, signal_wait_siginfo};

/// A syscall waiting for an external event before it can return.
///
/// Every variant must eventually either complete the syscall (set `rax` and
/// drop the pending entry) or ask the scheduler to keep the process blocked.
#[derive(Clone, Debug)]
pub enum Pending {
    /// `wait4` blocked because matching live children exist and no zombie was
    /// ready. `status_ptr == 0` means the caller passed a null status buffer.
    Wait {
        status_ptr: u64,
        pid: i64,
        options: i32,
    },
    /// `waitid` blocked for a matching exited, stopped or continued child.
    WaitId {
        infop: u64,
        idtype: i32,
        id: i64,
        options: i32,
    },
    /// `clone`/`clone3` with `CLONE_VFORK`: the parent sleeps until the child
    /// executes a new image or exits. `released` flips on either event.
    Vfork { child: u64, released: bool },
    /// Blocking `read` of the serial console with no byte ready yet.
    ConsoleRead { ptr: u64, len: u64 },
    /// A private `FUTEX_WAIT`/`FUTEX_WAIT_BITSET` blocked on `key.uaddr`.
    ///
    /// `deadline_ns` is an absolute monotonic nanosecond deadline derived by
    /// the syscall layer, or `None` for an infinite wait. `woken` is set by
    /// `FUTEX_WAKE` so completion can distinguish a wake from timer expiry.
    Futex {
        key: FutexKey,
        deadline_ns: Option<u64>,
        woken: bool,
    },
    /// `rt_sigtimedwait` blocked waiting for one signal from `mask`.
    ///
    /// `deadline_ns` is an absolute monotonic nanosecond deadline or `None`
    /// for an infinite wait; `info_ptr` is an optional user `siginfo_t *`.
    SignalWait {
        mask: u64,
        info_ptr: u64,
        deadline_ns: Option<u64>,
    },
    /// A pipe read blocked because the buffer was empty and a writer existed.
    PipeRead {
        end: Arc<PipeReadEnd>,
        ptr: u64,
        len: u64,
    },
    /// A pipe write blocked because the buffer was full and a reader existed.
    PipeWrite {
        end: Arc<PipeWriteEnd>,
        ptr: u64,
        len: u64,
    },
    /// An eventfd read blocked on a zero counter.
    EventfdRead {
        eventfd: Arc<Eventfd>,
        ptr: u64,
        len: u64,
    },
    /// A signalfd read blocked with no masked signal pending.
    SignalfdRead {
        signalfd: Arc<Signalfd>,
        ptr: u64,
        len: u64,
    },
    /// An inotify read blocked with an empty event queue.
    InotifyRead {
        inotify: Arc<Inotify>,
        ptr: u64,
        len: u64,
    },
    /// A timerfd read blocked until the next expiration.
    TimerfdRead {
        timerfd: Arc<Timerfd>,
        ptr: u64,
        len: u64,
    },
    /// A PTY read blocked because its input queue was empty.
    PtyRead {
        pair: Arc<PtyPair>,
        side: PtySide,
        ptr: u64,
        len: u64,
    },
    /// A PTY write blocked because its output queue was full.
    PtyWrite {
        pair: Arc<PtyPair>,
        side: PtySide,
        ptr: u64,
        len: u64,
    },
    /// A socket read blocked until the next frame with data (or a signal).
    ///
    /// `from` carries `(sockaddr_ptr, addrlen_ptr)` for UDP `recvfrom`;
    /// `None` is `read`/`recv`. The socket `Arc` keeps the descriptor object
    /// alive across `close`/`fork`, like a pending pipe end.
    NetRead {
        socket: Arc<NetSocket>,
        ptr: u64,
        len: u64,
        from: Option<(u64, u64)>,
    },
    /// `accept(2)` wait; `cloexec`/`nonblock` are validated `accept4` flags.
    NetAccept {
        socket: Arc<NetSocket>,
        addr: u64,
        addrlen_ptr: u64,
        cloexec: bool,
        nonblock: bool,
    },
    /// `poll`/`ppoll` blocked with a validated user `pollfd` array.
    ///
    /// `deadline` is an absolute LAPIC tick; `None` waits forever.
    Poll {
        fds_ptr: u64,
        nfds: u64,
        deadline: Option<u64>,
    },
    /// `epoll_wait`/`epoll_pwait` blocked on the shared interest list.
    Epoll {
        state: Arc<EpollState>,
        events_ptr: u64,
        maxevents: u64,
        deadline: Option<u64>,
    },
    /// `select`/`pselect6` blocked until a descriptor is ready or timeouts.
    Select { state: Arc<SelectState> },
    /// `flock` blocked on a conflicting open-file-description lock.
    Flock {
        key: CacheId,
        owner: u64,
        exclusive: bool,
    },
    /// `fcntl` `F_SETLKW`/`F_OFD_SETLKW` blocked on a conflicting record lock.
    RecordLock {
        key: CacheId,
        owner: u64,
        pid: i32,
        exclusive: bool,
        start: u64,
        end: u64,
    },
    /// `msgrcv` blocked until a matching message is enqueued.
    MsgRecv {
        msqid: i32,
        msgp: u64,
        msgsz: u64,
        msgtyp: i64,
        msgflg: i32,
    },
    /// `semop` blocked until its operation array can proceed.
    SemOp { semid: i32, ops: Vec<Sembuf> },
}

impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Wait {
                    status_ptr: left_ptr,
                    pid: left_pid,
                    options: left_options,
                },
                Self::Wait {
                    status_ptr: right_ptr,
                    pid: right_pid,
                    options: right_options,
                },
            ) => left_ptr == right_ptr && left_pid == right_pid && left_options == right_options,
            (
                Self::WaitId {
                    infop: left_infop,
                    idtype: left_idtype,
                    id: left_id,
                    options: left_options,
                },
                Self::WaitId {
                    infop: right_infop,
                    idtype: right_idtype,
                    id: right_id,
                    options: right_options,
                },
            ) => {
                left_infop == right_infop
                    && left_idtype == right_idtype
                    && left_id == right_id
                    && left_options == right_options
            }
            (
                Self::Futex {
                    key: left_key,
                    deadline_ns: left_deadline,
                    woken: left_woken,
                },
                Self::Futex {
                    key: right_key,
                    deadline_ns: right_deadline,
                    woken: right_woken,
                },
            ) => {
                left_key == right_key
                    && left_deadline == right_deadline
                    && left_woken == right_woken
            }
            (
                Self::SignalWait {
                    mask: left_mask,
                    info_ptr: left_info,
                    deadline_ns: left_deadline,
                },
                Self::SignalWait {
                    mask: right_mask,
                    info_ptr: right_info,
                    deadline_ns: right_deadline,
                },
            ) => {
                left_mask == right_mask
                    && left_info == right_info
                    && left_deadline == right_deadline
            }
            (
                Self::Vfork {
                    child: left_child,
                    released: left_released,
                },
                Self::Vfork {
                    child: right_child,
                    released: right_released,
                },
            ) => left_child == right_child && left_released == right_released,
            (
                Self::ConsoleRead {
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::ConsoleRead {
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => left_ptr == right_ptr && left_len == right_len,
            (
                Self::PipeRead {
                    end: left_end,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::PipeRead {
                    end: right_end,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_end.pipe_arc(), right_end.pipe_arc())
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::PipeWrite {
                    end: left_end,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::PipeWrite {
                    end: right_end,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_end.pipe_arc(), right_end.pipe_arc())
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::EventfdRead {
                    eventfd: left_eventfd,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::EventfdRead {
                    eventfd: right_eventfd,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_eventfd, right_eventfd)
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::SignalfdRead {
                    signalfd: left_signalfd,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::SignalfdRead {
                    signalfd: right_signalfd,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_signalfd, right_signalfd)
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::InotifyRead {
                    inotify: left_inotify,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::InotifyRead {
                    inotify: right_inotify,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_inotify, right_inotify)
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::TimerfdRead {
                    timerfd: left_timerfd,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::TimerfdRead {
                    timerfd: right_timerfd,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_timerfd, right_timerfd)
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::PtyRead {
                    pair: left_pair,
                    side: left_side,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::PtyRead {
                    pair: right_pair,
                    side: right_side,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_pair, right_pair)
                    && left_side == right_side
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::PtyWrite {
                    pair: left_pair,
                    side: left_side,
                    ptr: left_ptr,
                    len: left_len,
                },
                Self::PtyWrite {
                    pair: right_pair,
                    side: right_side,
                    ptr: right_ptr,
                    len: right_len,
                },
            ) => {
                Arc::ptr_eq(left_pair, right_pair)
                    && left_side == right_side
                    && left_ptr == right_ptr
                    && left_len == right_len
            }
            (
                Self::NetRead {
                    socket: left_socket,
                    ptr: left_ptr,
                    len: left_len,
                    from: left_from,
                },
                Self::NetRead {
                    socket: right_socket,
                    ptr: right_ptr,
                    len: right_len,
                    from: right_from,
                },
            ) => {
                Arc::ptr_eq(left_socket, right_socket)
                    && left_ptr == right_ptr
                    && left_len == right_len
                    && left_from == right_from
            }
            (
                Self::NetAccept {
                    socket: left_socket,
                    addr: left_addr,
                    addrlen_ptr: left_len,
                    cloexec: left_cloexec,
                    nonblock: left_nonblock,
                },
                Self::NetAccept {
                    socket: right_socket,
                    addr: right_addr,
                    addrlen_ptr: right_len,
                    cloexec: right_cloexec,
                    nonblock: right_nonblock,
                },
            ) => {
                Arc::ptr_eq(left_socket, right_socket)
                    && (left_addr, left_len, left_cloexec, left_nonblock)
                        == (right_addr, right_len, right_cloexec, right_nonblock)
            }
            (
                Self::Poll {
                    fds_ptr: left_ptr,
                    nfds: left_nfds,
                    deadline: left_deadline,
                },
                Self::Poll {
                    fds_ptr: right_ptr,
                    nfds: right_nfds,
                    deadline: right_deadline,
                },
            ) => {
                left_ptr == right_ptr && left_nfds == right_nfds && left_deadline == right_deadline
            }
            (
                Self::Epoll {
                    state: left_state,
                    events_ptr: left_ptr,
                    maxevents: left_maxevents,
                    deadline: left_deadline,
                },
                Self::Epoll {
                    state: right_state,
                    events_ptr: right_ptr,
                    maxevents: right_maxevents,
                    deadline: right_deadline,
                },
            ) => {
                Arc::ptr_eq(left_state, right_state)
                    && left_ptr == right_ptr
                    && left_maxevents == right_maxevents
                    && left_deadline == right_deadline
            }
            (Self::Select { state: left }, Self::Select { state: right }) => {
                Arc::ptr_eq(left, right)
            }
            (
                Self::MsgRecv {
                    msqid: left_id,
                    msgp: left_ptr,
                    msgsz: left_size,
                    msgtyp: left_type,
                    msgflg: left_flags,
                },
                Self::MsgRecv {
                    msqid: right_id,
                    msgp: right_ptr,
                    msgsz: right_size,
                    msgtyp: right_type,
                    msgflg: right_flags,
                },
            ) => {
                left_id == right_id
                    && left_ptr == right_ptr
                    && left_size == right_size
                    && left_type == right_type
                    && left_flags == right_flags
            }
            (
                Self::SemOp {
                    semid: left_id,
                    ops: left_ops,
                },
                Self::SemOp {
                    semid: right_id,
                    ops: right_ops,
                },
            ) => left_id == right_id && left_ops == right_ops,
            _ => false,
        }
    }
}

impl Eq for Pending {}

/// Which pipe endpoint class a wake-up targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PipeWaiter {
    /// Wake readers blocked in [`Pending::PipeRead`].
    Read,
    /// Wake writers blocked in [`Pending::PipeWrite`].
    Write,
}

/// Per-slot pending operations. Indexed by process slot, like the descriptor
/// tables and the signal actions.
pub(super) static PENDING: SpinLock<[Option<Pending>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

/// Number of `u64` words covering every process slot.
const SLOT_WORDS: usize = MAX_PROCESSES.div_ceil(64);

/// Lock-free occupancy summary of [`PENDING`].
///
/// The syscall-exit fast path needs to know whether the running slot has a
/// pending operation and whether any readiness waiter exists without taking
/// `PENDING`. The bitmask and counters are maintained by [`set_pending`],
/// [`take_pending`] and [`clear_pending`], which are the only mutators of the
/// table, so they always match the locked contents.
static PENDING_SLOTS: [AtomicU64; SLOT_WORDS] = [const { AtomicU64::new(0) }; SLOT_WORDS];
/// Total occupied pending slots, maintained with every insert/remove.
static PENDING_TOTAL: AtomicUsize = AtomicUsize::new(0);
/// Slots waiting on `poll`/`epoll_wait`/`select` readiness.
static POLL_WAITERS: AtomicUsize = AtomicUsize::new(0);
/// Slots that can be woken by network activity.
static NET_WAITERS: AtomicUsize = AtomicUsize::new(0);
/// Slots that can be woken by serial-console input.
static CONSOLE_WAITERS: AtomicUsize = AtomicUsize::new(0);

/// Readiness classes a pending operation belongs to.
#[derive(Clone, Copy)]
struct PendingClass {
    poll: bool,
    net: bool,
    console: bool,
}

impl PendingClass {
    const NONE: Self = Self {
        poll: false,
        net: false,
        console: false,
    };

    fn of(pending: &Pending) -> Self {
        match pending {
            Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. } => Self {
                poll: true,
                net: true,
                console: true,
            },
            Pending::NetRead { .. } | Pending::NetAccept { .. } => Self {
                poll: false,
                net: true,
                console: false,
            },
            Pending::ConsoleRead { .. } => Self {
                poll: false,
                net: false,
                console: true,
            },
            Pending::Wait { .. }
            | Pending::WaitId { .. }
            | Pending::Vfork { .. }
            | Pending::Futex { .. }
            | Pending::SignalWait { .. }
            | Pending::PipeRead { .. }
            | Pending::PipeWrite { .. }
            | Pending::EventfdRead { .. }
            | Pending::SignalfdRead { .. }
            | Pending::InotifyRead { .. }
            | Pending::TimerfdRead { .. }
            | Pending::PtyRead { .. }
            | Pending::PtyWrite { .. }
            | Pending::Flock { .. }
            | Pending::RecordLock { .. }
            | Pending::MsgRecv { .. }
            | Pending::SemOp { .. } => Self::NONE,
        }
    }
}

fn adjust_counter(counter: &AtomicUsize, old: bool, new: bool) {
    if old && !new {
        let _ = counter.try_update(Ordering::AcqRel, Ordering::Relaxed, |value| {
            Some(value.saturating_sub(1))
        });
    } else if !old && new {
        counter.fetch_add(1, Ordering::AcqRel);
    }
}

fn set_slot_bit(slot: usize) {
    if slot < MAX_PROCESSES {
        PENDING_SLOTS[slot / 64].fetch_or(1u64 << (slot % 64), Ordering::AcqRel);
    }
}

fn clear_slot_bit(slot: usize) {
    if slot < MAX_PROCESSES {
        PENDING_SLOTS[slot / 64].fetch_and(!(1u64 << (slot % 64)), Ordering::AcqRel);
    }
}

fn note_insert(slot: usize, old: Option<PendingClass>, new: PendingClass) {
    let old_class = old.unwrap_or(PendingClass::NONE);
    if old.is_none() {
        set_slot_bit(slot);
        PENDING_TOTAL.fetch_add(1, Ordering::AcqRel);
    }
    adjust_counter(&POLL_WAITERS, old_class.poll, new.poll);
    adjust_counter(&NET_WAITERS, old_class.net, new.net);
    adjust_counter(&CONSOLE_WAITERS, old_class.console, new.console);
}

fn note_remove(slot: usize, removed: PendingClass) {
    clear_slot_bit(slot);
    let _ = PENDING_TOTAL.try_update(Ordering::AcqRel, Ordering::Relaxed, |value| {
        Some(value.saturating_sub(1))
    });
    adjust_counter(&POLL_WAITERS, removed.poll, false);
    adjust_counter(&NET_WAITERS, removed.net, false);
    adjust_counter(&CONSOLE_WAITERS, removed.console, false);
}

/// Lock-free check for a pending operation on `slot`.
pub(crate) fn has_pending_fast(slot: usize) -> bool {
    if slot >= MAX_PROCESSES {
        return false;
    }
    (PENDING_SLOTS[slot / 64].load(Ordering::Acquire) & (1u64 << (slot % 64))) != 0
}

/// Whether any process waits on `poll`/`epoll`/`select` readiness.
pub(crate) fn any_poll_waiters() -> bool {
    POLL_WAITERS.load(Ordering::Acquire) != 0
}

/// Whether any process can be woken by network activity.
pub(crate) fn any_net_waiters() -> bool {
    NET_WAITERS.load(Ordering::Acquire) != 0
}

/// Whether any process can be woken by serial-console input.
pub(crate) fn any_console_waiters() -> bool {
    CONSOLE_WAITERS.load(Ordering::Acquire) != 0
}

/// Number of occupied pending slots. Test-only observability helper.
#[cfg(test)]
pub(crate) fn pending_total() -> usize {
    PENDING_TOTAL.load(Ordering::Acquire)
}

/// Recompute the lock-free summary from the locked table.
///
/// Test-only recovery hook used when a test resets the table directly.
#[cfg(test)]
pub(crate) fn resync_summary() {
    let table = PENDING.lock();
    let mut total = 0usize;
    let mut poll = 0usize;
    let mut net = 0usize;
    let mut console = 0usize;
    for word in &PENDING_SLOTS {
        word.store(0, Ordering::Release);
    }
    for (slot, entry) in table.iter().enumerate() {
        let Some(pending) = entry.as_ref() else {
            continue;
        };
        total += 1;
        set_slot_bit(slot);
        let class = PendingClass::of(pending);
        poll += usize::from(class.poll);
        net += usize::from(class.net);
        console += usize::from(class.console);
    }
    PENDING_TOTAL.store(total, Ordering::Release);
    POLL_WAITERS.store(poll, Ordering::Release);
    NET_WAITERS.store(net, Ordering::Release);
    CONSOLE_WAITERS.store(console, Ordering::Release);
}

/// Set while [`complete_pending`](complete::complete_pending) holds
/// `PROCESSES`.
///
/// Socket reads and readiness checks normally drain the NIC, which can wake
/// waiters and take `PROCESSES`. Completion already holds that lock, so it
/// must only consume data queued by the drain that woke the process.
static IN_COMPLETION: AtomicBool = AtomicBool::new(false);

/// Whether the scheduler is running a pending completion.
///
/// Network helpers use it to skip a nested `net::poll()` that would otherwise
/// try to take `PROCESSES` a second time.
pub(crate) fn completion_active() -> bool {
    IN_COMPLETION.load(Ordering::Relaxed)
}

pub(super) fn enter_completion() -> bool {
    IN_COMPLETION.swap(true, Ordering::Relaxed)
}

pub(super) fn leave_completion(previous: bool) {
    IN_COMPLETION.store(previous, Ordering::Relaxed);
}

/// Outcome of completing a pending syscall before returning to ring 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingOutcome {
    /// The syscall finished or was cancelled with `-EINTR`; the frame is ready
    /// for signal delivery and `iretq`.
    Ready,
    /// The wake-up was spurious: the process is `Blocked` again and the
    /// scheduler must select another task instead of returning its frame.
    Blocked,
}

/// Store `pending` for `slot`.
///
/// Returns `false` for an out-of-range slot. A previous entry is replaced;
/// callers only set a pending operation while the process is `Blocked`, so no
/// second operation can be lost. Any replaced entry is dropped after the
/// pending lock is released.
pub fn set_pending(slot: usize, pending: Pending) -> bool {
    let new_class = PendingClass::of(&pending);
    let replaced = {
        let mut table = PENDING.lock();
        let Some(entry) = table.get_mut(slot) else {
            return false;
        };
        let old_class = entry.as_ref().map(PendingClass::of);
        let replaced = entry.replace(pending);
        note_insert(slot, old_class, new_class);
        replaced
    };
    drop(replaced);
    true
}

/// Remove and return the pending operation of `slot`.
pub fn take_pending(slot: usize) -> Option<Pending> {
    let mut table = PENDING.lock();
    let entry = table.get_mut(slot)?;
    let removed = entry.take();
    if let Some(pending) = removed.as_ref() {
        note_remove(slot, PendingClass::of(pending));
    }
    removed
}

/// Whether `slot` currently has a pending operation.
pub fn has_pending(slot: usize) -> bool {
    has_pending_fast(slot)
}

/// Copy the pending operation of `slot`, if any.
pub fn pending(slot: usize) -> Option<Pending> {
    PENDING.lock().get(slot).and_then(Option::as_ref).cloned()
}

/// Drop the pending operation of `slot`, if any.
pub fn clear_pending(slot: usize) {
    let removed = {
        let mut table = PENDING.lock();
        let removed = table.get_mut(slot).and_then(Option::take);
        if let Some(pending) = removed.as_ref() {
            note_remove(slot, PendingClass::of(pending));
        }
        removed
    };
    drop(removed);
}

/// Block the current process on a pipe read.
///
/// The syscall has already tried the read and got `WouldBlock`, so the caller
/// only reaches this path with an empty buffer and at least one writer. The
/// process becomes `Blocked` with [`Pending::PipeRead`]; the scheduler hook
/// retries the read after CR3 activation.
pub(crate) fn block_on_pipe_read(end: Arc<PipeReadEnd>, ptr: u64, len: u64) -> KernelResult<()> {
    block_on_io(Pending::PipeRead { end, ptr, len })
}

/// Block the current process on a pipe write.
pub(crate) fn block_on_pipe_write(end: Arc<PipeWriteEnd>, ptr: u64, len: u64) -> KernelResult<()> {
    block_on_io(Pending::PipeWrite { end, ptr, len })
}

/// Block the current process on an eventfd read.
///
/// The syscall already tried the read and got `WouldBlock`, so the counter is
/// zero and the descriptor is blocking. A write wakes the slot and completion
/// retries the read with the target address space active.
pub(crate) fn block_on_eventfd_read(eventfd: Arc<Eventfd>, ptr: u64, len: u64) -> KernelResult<()> {
    let result = block_on_io(Pending::EventfdRead {
        eventfd: Arc::clone(&eventfd),
        ptr,
        len,
    });
    if result.is_ok() && eventfd.poll().0 {
        // A write between the failed read and the block must not be lost.
        wake_eventfd_waiters(&eventfd);
    }
    result
}

/// Block the current process on a signalfd read.
///
/// The descriptor must be blocking and no masked signal pending. A signal
/// queued by `kill`/`tgkill` wakes the slot; completion re-evaluates the mask.
pub(crate) fn block_on_signalfd_read(
    signalfd: Arc<Signalfd>,
    ptr: u64,
    len: u64,
) -> KernelResult<()> {
    let result = block_on_io(Pending::SignalfdRead {
        signalfd: Arc::clone(&signalfd),
        ptr,
        len,
    });
    if result.is_ok() {
        // A signal arriving between the failed read and the block must not be
        // lost.
        let mut table = PROCESSES.lock();
        let slot = table.current;
        let pending = table
            .slots
            .get(slot)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|process| process.sig_pending & signalfd.mask() != 0);
        if pending {
            wake_signalfd_waiters(&mut table);
        }
    }
    result
}

/// Block the current process on an inotify read.
///
/// The descriptor must be blocking and the queue empty. A mutation that
/// queues an event wakes every inotify reader (and poller); completion
/// re-evaluates the queue and serializes the records.
pub(crate) fn block_on_inotify_read(inotify: Arc<Inotify>, ptr: u64, len: u64) -> KernelResult<()> {
    let result = block_on_io(Pending::InotifyRead {
        inotify: Arc::clone(&inotify),
        ptr,
        len,
    });
    if result.is_ok() && inotify.poll().0 {
        // An event queued between the failed read and the block must not be
        // lost.
        wake_inotify_waiters();
    }
    result
}

/// Block the current process on a timerfd read.
pub(crate) fn block_on_timerfd_read(timerfd: Arc<Timerfd>, ptr: u64, len: u64) -> KernelResult<()> {
    block_on_io(Pending::TimerfdRead { timerfd, ptr, len })
}

/// Block the current process on a PTY read.
pub(crate) fn block_on_pty_read(
    pair: Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> KernelResult<()> {
    block_on_io(Pending::PtyRead {
        pair,
        side,
        ptr,
        len,
    })
}

/// Block the current process on a PTY write.
pub(crate) fn block_on_pty_write(
    pair: Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> KernelResult<()> {
    block_on_io(Pending::PtyWrite {
        pair,
        side,
        ptr,
        len,
    })
}

/// Block the current process on a socket read.
///
/// The syscall already tried the read and got `WouldBlock`; the user pointer
/// is only stored, never dereferenced. After the pending entry is installed
/// the socket is checked once more, closing the race with a drain that queued
/// data between the failed read and the block.
pub(crate) fn block_on_net_read(
    socket: Arc<NetSocket>,
    ptr: u64,
    len: u64,
    from: Option<(u64, u64)>,
) -> KernelResult<()> {
    let result = block_on_io(Pending::NetRead {
        socket: Arc::clone(&socket),
        ptr,
        len,
        from,
    });
    if result.is_ok() && socket.readable() {
        wake_net_waiters();
    }
    result
}

/// Block the current process on a conflicting `flock`.
pub(crate) fn block_on_flock(key: CacheId, owner: u64, exclusive: bool) -> KernelResult<()> {
    block_on_io(Pending::Flock {
        key,
        owner,
        exclusive,
    })
}

/// Block the current process on a conflicting record lock.
pub(crate) fn block_on_record_lock(
    key: CacheId,
    owner: u64,
    pid: i32,
    exclusive: bool,
    start: u64,
    end: u64,
) -> KernelResult<()> {
    block_on_io(Pending::RecordLock {
        key,
        owner,
        pid,
        exclusive,
        start,
        end,
    })
}

/// Wake every blocked `flock`/record-lock waiter; completion retries the lock.
pub(crate) fn wake_flock_waiters() {
    let mut table = PROCESSES.lock();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        if !matches!(
            entry,
            Some(Pending::Flock { .. } | Pending::RecordLock { .. })
        ) {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Block the current process on `poll`/`ppoll`.
pub(crate) fn block_on_poll(fds_ptr: u64, nfds: u64, deadline: Option<u64>) -> KernelResult<()> {
    block_on_io(Pending::Poll {
        fds_ptr,
        nfds,
        deadline,
    })
}

/// Block the current process on `select`/`pselect6`.
pub(crate) fn block_on_select(state: Arc<SelectState>) -> KernelResult<()> {
    block_on_io(Pending::Select { state })
}

/// Block the current process on `epoll_wait`/`epoll_pwait`.
pub(crate) fn block_on_epoll(
    state: Arc<EpollState>,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<u64>,
) -> KernelResult<()> {
    block_on_io(Pending::Epoll {
        state,
        events_ptr,
        maxevents,
        deadline,
    })
}

pub(crate) fn block_on_console_read(ptr: u64, len: u64) -> KernelResult<()> {
    block_on_io(Pending::ConsoleRead { ptr, len })
}

/// Wake blocked console readers (UART input arrived).
///
/// Caller must hold the process table.
pub(super) fn wake_console_waiters_locked(table: &mut ProcessTable) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        if !matches!(
            entry,
            Some(Pending::ConsoleRead { .. })
                | Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. })
        ) {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Whether any process is blocked reading the serial console.
pub(crate) fn has_console_waiters(table: &ProcessTable) -> bool {
    if !any_console_waiters() {
        return false;
    }
    let pending = PENDING.lock();
    pending.iter().enumerate().any(|(slot, entry)| {
        matches!(entry, Some(Pending::ConsoleRead { .. }))
            && table
                .slots
                .get(slot)
                .and_then(|slot| slot.as_ref())
                .is_some_and(|process| process.state == TaskState::Blocked)
    })
}

pub(crate) fn block_on_vfork(child: u64) -> KernelResult<()> {
    block_on_io(Pending::Vfork {
        child,
        released: false,
    })
}

/// Mark the parent waiting on `child` runnable after the child execs or exits.
pub(crate) fn wake_vfork_waiters(child: u64) {
    let mut table = PROCESSES.lock();
    wake_vfork_waiters_locked(&mut table, child);
}

/// [`wake_vfork_waiters`] for callers that already hold the process table.
pub(super) fn wake_vfork_waiters_locked(table: &mut ProcessTable, child: u64) {
    let mut pending = PENDING.lock();
    for (slot, entry) in pending.iter_mut().enumerate() {
        let Some(Pending::Vfork {
            child: waiting,
            released,
        }) = entry
        else {
            continue;
        };
        if *waiting != child {
            continue;
        }
        *released = true;
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

pub(crate) fn block_on_msg_recv(
    msqid: i32,
    msgp: u64,
    msgsz: u64,
    msgtyp: i64,
    msgflg: i32,
) -> KernelResult<()> {
    block_on_io(Pending::MsgRecv {
        msqid,
        msgp,
        msgsz,
        msgtyp,
        msgflg,
    })
}

pub(crate) fn block_on_semop(semid: i32, ops: Vec<Sembuf>) -> KernelResult<()> {
    block_on_io(Pending::SemOp { semid, ops })
}

pub(crate) fn wake_msg_waiters(msqid: i32) {
    let mut table = PROCESSES.lock();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        if !matches!(
            entry,
            Some(Pending::MsgRecv { msqid: entry_id, .. }) if *entry_id == msqid
        ) {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

pub(crate) fn wake_sem_waiters(semid: i32) {
    let mut table = PROCESSES.lock();
    wake_sem_waiters_locked(&mut table, semid);
}

pub(super) fn wake_sem_waiters_locked(table: &mut ProcessTable, semid: i32) {
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        if !matches!(
            entry,
            Some(Pending::SemOp { semid: entry_id, .. }) if *entry_id == semid
        ) {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

fn block_on_io(pending: Pending) -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let slot = table.current;
    if table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .is_none()
    {
        return Err(KernelError::WouldBlock);
    }
    if !set_pending(slot, pending) {
        return Err(KernelError::WouldBlock);
    }
    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    process.state = TaskState::Blocked;
    Ok(())
}

/// Mark every `Blocked` process waiting on `pipe` for `waiter` as `Runnable`.
///
/// The pending entries stay in place: the scheduler will retry the operation
/// with the target address space active. Matching uses `Arc::ptr_eq`, so
/// duplicates and `fork` children of the same end wake together. Every
/// `Pending::Poll`/`Pending::Epoll` waiter is also woken because a pipe event
/// can satisfy any descriptor it watches; completion filters spurious wakes.
pub(crate) fn wake_pipe_waiters(pipe: &Arc<Pipe>, waiter: PipeWaiter) {
    let mut table = PROCESSES.lock();
    wake_pipe_waiters_locked(&mut table, pipe, waiter);
}

/// [`wake_pipe_waiters`] for callers that already hold the process table.
///
/// Pending completion runs with `PROCESSES` locked; taking it again inside a
/// pipe read/write would deadlock, so the completion path calls this variant.
fn wake_pipe_waiters_locked(table: &mut ProcessTable, pipe: &Arc<Pipe>, waiter: PipeWaiter) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = match (waiter, entry) {
            (PipeWaiter::Read, Some(Pending::PipeRead { end, .. })) => {
                Arc::ptr_eq(end.pipe_arc(), pipe)
            }
            (PipeWaiter::Write, Some(Pending::PipeWrite { end, .. })) => {
                Arc::ptr_eq(end.pipe_arc(), pipe)
            }
            // Poll and epoll waiters can depend on any descriptor. Waking all
            // of them is cheap at MAX_PROCESSES and their completion
            // re-evaluates readiness before deciding to block again.
            (_, Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. })) => {
                true
            }
            _ => false,
        };
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Mark eventfd readers and readiness waiter slots runnable after a counter
/// update.
///
/// Matching uses `Arc::ptr_eq`, so duplicates and `fork` children of the same
/// eventfd wake together. Every `Poll`/`Epoll` waiter is woken because an
/// eventfd transition can satisfy any readiness set that includes it;
/// completion re-evaluates the condition and filters spurious wakes.
pub(crate) fn wake_eventfd_waiters(eventfd: &Arc<Eventfd>) {
    let mut table = PROCESSES.lock();
    wake_eventfd_waiters_locked(&mut table, eventfd);
}

/// [`wake_eventfd_waiters`] for callers that already hold the process table.
///
/// Pending completion runs with `PROCESSES` locked; taking it again inside a
/// read/write would deadlock, so the completion path calls this variant.
fn wake_eventfd_waiters_locked(table: &mut ProcessTable, eventfd: &Arc<Eventfd>) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = match entry {
            Some(Pending::EventfdRead {
                eventfd: entry_eventfd,
                ..
            }) => Arc::ptr_eq(entry_eventfd, eventfd),
            Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. }) => true,
            _ => false,
        };
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Mark signalfd readers and readiness waiter slots runnable after a signal is
/// queued.
///
/// Any signalfd reader may be satisfied by the new pending bit; completion
/// re-evaluates its mask and consumes a record or blocks again. `poll`/`epoll`
/// waiters are woken too because they may watch the signalfd descriptor.
pub(crate) fn wake_signalfd_waiters(table: &mut ProcessTable) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = matches!(
            entry,
            Some(
                Pending::SignalfdRead { .. }
                    | Pending::Poll { .. }
                    | Pending::Epoll { .. }
                    | Pending::Select { .. }
            )
        );
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Mark inotify readers and readiness waiter slots runnable after an event is
/// queued.
///
/// Any inotify reader may be satisfied by the new record; completion
/// re-evaluates its queue. `poll`/`epoll` waiters are woken too because they
/// may watch the descriptor.
pub(crate) fn wake_inotify_waiters() {
    crate::fd::note_activity();
    let mut table = PROCESSES.lock();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = matches!(
            entry,
            Some(
                Pending::InotifyRead { .. }
                    | Pending::Poll { .. }
                    | Pending::Epoll { .. }
                    | Pending::Select { .. }
            )
        );
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Wake every blocked socket reader and every `poll`/`epoll` waiter.
///
/// A processed frame can satisfy any socket (`NetRead`) and any readiness set
/// that includes one, so all pollers are woken; their completion re-evaluates
/// `fd_poll` and filters spurious wake-ups. Pending entries stay in place.
pub(crate) fn wake_net_waiters() {
    crate::fd::note_activity();
    let mut table = PROCESSES.lock();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = matches!(
            entry,
            Some(Pending::NetRead { .. } | Pending::NetAccept { .. })
                | Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. })
        );
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Wake every blocked `poll`/`epoll` waiter without touching socket readers.
///
/// Used by polled character devices (the virtio-input event node) whose events
/// can satisfy a readiness set. Completion re-evaluates [`crate::fd::fd_poll`]
/// and filters spurious wake-ups, so waking all pollers is safe and keeps the
/// device driver independent from the descriptor set.
pub(crate) fn wake_poll_waiters() {
    let mut table = PROCESSES.lock();
    wake_poll_waiters_locked(&mut table);
}

/// [`wake_poll_waiters`] for callers that already hold the process table.
///
/// Child exit uses this so processes watching pidfds with epoll/poll wake and
/// observe the zombie. Completion filters spurious wake-ups.
pub(super) fn wake_poll_waiters_locked(table: &mut ProcessTable) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        if !matches!(
            entry,
            Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. })
        ) {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Whether a blocked slot could be satisfied by network readiness.
///
/// The scheduler uses this when no task is runnable: instead of halting with
/// network waiters asleep, it idles one tick at a time, polls the NIC and
/// retries completion. `Poll`/`Epoll` are included because they may watch a
/// socket even when their own timeout is absent.
pub(crate) fn has_net_waiters(table: &ProcessTable) -> bool {
    if !any_net_waiters() {
        return false;
    }
    let pending = PENDING.lock();
    pending.iter().enumerate().any(|(slot, entry)| {
        matches!(
            entry,
            Some(Pending::NetRead { .. } | Pending::NetAccept { .. })
                | Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. })
        ) && table
            .slots
            .get(slot)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|process| process.state == TaskState::Blocked)
    })
}

/// Wake every blocked PTY waiter of `pair`.
///
/// PTY activity can satisfy a read, a write or any `poll`/`epoll` watching the
/// terminal, so pollers are woken too and re-evaluate readiness. The pending
/// entries stay in place; completion retries with CR3 active.
pub(crate) fn wake_pty_waiters(pair: &Arc<PtyPair>) {
    let mut table = PROCESSES.lock();
    wake_pty_waiters_locked(&mut table, pair);
}

/// [`wake_pty_waiters`] for callers that already hold `PROCESSES`.
pub(super) fn wake_pty_waiters_locked(table: &mut ProcessTable, pair: &Arc<PtyPair>) {
    crate::fd::note_activity();
    let pending = PENDING.lock();
    for (slot, entry) in pending.iter().enumerate() {
        let matches = match entry {
            Some(Pending::PtyRead {
                pair: entry_pair, ..
            })
            | Some(Pending::PtyWrite {
                pair: entry_pair, ..
            }) => Arc::ptr_eq(entry_pair, pair),
            Some(Pending::Poll { .. } | Pending::Epoll { .. } | Pending::Select { .. }) => true,
            _ => false,
        };
        if !matches {
            continue;
        }
        if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut())
            && process.state == TaskState::Blocked
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// Whether `slot` is blocked in `SignalWait` for the signal whose bit is `bit`.
pub(super) fn signal_wait_matches(slot: usize, bit: u64) -> bool {
    let pending = PENDING.lock();
    matches!(
        pending.get(slot).and_then(Option::as_ref),
        Some(Pending::SignalWait { mask, .. }) if mask & bit != 0
    )
}

#[cfg(test)]
pub(crate) static PENDING_TEST_LOCK: SpinLock<()> = SpinLock::new(());
