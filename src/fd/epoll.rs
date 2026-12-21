//! Basic epoll descriptors: interest list, control operations and readiness.
//!
//! An epoll descriptor is an ordinary [`FdObject::Epoll`] entry backed by a
//! shared [`EpollState`]. `dup`, `dup2`, `dup3` and `fork` clone the `Arc`, so
//! duplicates watch the same interest list, like any other open file.
//!
//! Lock order: the epoll interest lock is taken after the descriptor table and
//! the epoll object lock are released, and above the descriptor table/pipe
//! locks used by [`fd_poll`]. No path takes the interest lock while holding
//! another per-object lock, so the order is acyclic.
//!
//! [`FdObject::Epoll`]: super::table::FdObject::Epoll
//! [`fd_poll`]: super::poll::fd_poll

use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::ops::fd_is_open;
use super::poll::{
    POLLIN, POLLNVAL, POLLOUT, fd_poll_state, is_console_active_path, is_hostname_sysctl_path,
    is_mountinfo_path,
};
use super::table::{FdObject, fd_insert, fd_object, fd_slot_token};

/// Maximum number of events returned by one `epoll_wait`.
pub const MAX_EPOLL_EVENTS: usize = 1024;

/// `epoll_ctl` operations (Linux x86_64).
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

/// Edge-triggered mode (`EPOLLET`) in the user `events` word.
pub const EPOLLET: u32 = 0x8000_0000;
/// One-shot mode (`EPOLLONESHOT`): disarm after one delivery until `MOD`.
pub const EPOLLONESHOT: u32 = 0x4000_0000;

/// One registered descriptor and its per-registration edge state.
#[derive(Clone, Copy)]
struct Interest {
    fd: u64,
    events: u32,
    data: u64,
    token: u32,
    /// Set once an `EPOLLET` event has been reported; cleared when the
    /// descriptor stops being ready or the interest is re-armed.
    edge_seen: bool,
    /// Readiness observed on the last collection for this registration.
    last_revents: i16,
    /// Descriptor counter (pipe bytes/eventfd count) observed last.
    last_counter: Option<u64>,
    /// Socket activity generation observed last.
    last_activity: Option<u64>,
    /// Disarmed by an `EPOLLONESHOT` delivery until `EPOLL_CTL_MOD`.
    oneshot_disabled: bool,
}

/// Retained wake notification hook for callers that only know a wakeup
/// happened. Edge-triggered freshness is tracked per registration in
/// [`epoll_collect`], so unrelated descriptor activity never re-arms it.
pub(crate) fn note_activity() {}

/// A user `struct epoll_event` (packed, 12 bytes on x86_64).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

const _: () = assert!(core::mem::size_of::<EpollEvent>() == 12);

/// Shared interest list of an epoll descriptor.
pub struct EpollState {
    /// `(fd, events, data, token)` entries registered with `epoll_ctl`.
    ///
    /// `token` identifies one lifetime of the descriptor slot; when an fd is
    /// closed and its number is reused, the old token no longer matches and the
    /// stale interest is purged instead of making `ADD` fail with `EEXIST`.
    interests: SpinLock<Vec<Interest>>,
}

impl EpollState {
    pub(crate) fn new() -> Self {
        Self {
            interests: SpinLock::new(Vec::new()),
        }
    }

    /// Number of registered descriptors.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.interests.lock().len()
    }

    /// Copy the current interest list for deadline scans.
    pub(crate) fn interests_snapshot(&self) -> Vec<(u64, u32, u64)> {
        self.interests
            .lock()
            .iter()
            .map(|entry| (entry.fd, entry.events, entry.data))
            .collect()
    }
}

impl core::fmt::Debug for EpollState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let interests = self.interests.lock().len();
        formatter
            .debug_struct("EpollState")
            .field("interests", &interests)
            .finish()
    }
}

/// Install a new epoll descriptor in `slot`.
///
/// `cloexec` records `O_CLOEXEC`. The caller validates the `epoll_create1`
/// flags before this point.
pub fn fd_epoll_create(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(slot, FdObject::Epoll(Arc::new(EpollState::new())), cloexec)
}

/// Clone the shared state behind `epfd`.
///
/// `EBADF` when the descriptor is closed and `EINVAL` when it is not an epoll
/// descriptor.
pub fn fd_epoll_state(slot: usize, epfd: u64) -> KernelResult<Arc<EpollState>> {
    let object = fd_object(slot, epfd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Epoll(state) => Ok(Arc::clone(state)),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Apply an `epoll_ctl` operation.
///
/// `fd` must be open in `slot`; watching the epoll descriptor itself, an
/// unknown operation, adding a duplicate and removing/modifying an unregistered
/// descriptor return `EINVAL`, `EEXIST` and `ENOENT` respectively.
/// Whether `fd` supports `poll` (and therefore `epoll_ctl`).
///
/// Anonymous files created by `memfd_create` are shmem-backed and pollable;
/// named VFS files, directories and `O_PATH` references are not, except the
/// poll-capable procfs files used by systemd (`mountinfo` and the hostname
/// sysctl).
fn epoll_target_is_pollable(slot: usize, fd: u64) -> bool {
    match crate::fd::fd_fs_class(slot, fd) {
        Ok(crate::fd::FdFsClass::File(path)) => match path {
            None => true,
            Some(path) => {
                is_mountinfo_path(&path)
                    || is_hostname_sysctl_path(&path)
                    || is_console_active_path(&path)
                    || crate::fd::fd_is_tty(slot, fd) == Some(true)
            }
        },
        Ok(crate::fd::FdFsClass::Mount | crate::fd::FdFsClass::FsContext) => false,
        Ok(_) => true,
        Err(_) => false,
    }
}

pub fn fd_epoll_ctl(
    slot: usize,
    epfd: u64,
    op: u64,
    fd: u64,
    events: u32,
    data: u64,
) -> KernelResult<()> {
    let state = fd_epoll_state(slot, epfd)?;
    if fd == epfd {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if !fd_is_open(slot, fd) {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    if !epoll_target_is_pollable(slot, fd) {
        // Regular files, directories and O_PATH descriptors have no poll
        // implementation; Linux rejects them with EPERM and callers such as
        // systemd fall back to inotify/timers instead of spinning on an
        // always-ready descriptor.
        return Err(KernelError::Abi(Errno::EPERM));
    }

    if let Ok(target) = fd_epoll_state(slot, fd)
        && (Arc::ptr_eq(&state, &target) || epoll_watches(slot, &target, &state, 6))
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let token = fd_slot_token(slot, fd).ok_or(KernelError::Abi(Errno::EBADF))?;
    let mut interests = state.interests.lock();
    let mut index = interests.iter().position(|entry| entry.fd == fd);
    if let Some(found) = index
        && interests[found].token != token
    {
        // The old descriptor was closed and this number was reused: drop the
        // stale interest just like Linux auto-removes closed fds.
        interests.swap_remove(found);
        index = None;
    }
    match op {
        EPOLL_CTL_ADD => {
            if index.is_some() {
                return Err(KernelError::Abi(Errno::EEXIST));
            }
            interests.push(Interest {
                fd,
                events,
                data,
                token,
                edge_seen: false,
                last_revents: 0,
                last_counter: None,
                last_activity: None,
                oneshot_disabled: false,
            });
            Ok(())
        }
        EPOLL_CTL_DEL => match index {
            Some(index) => {
                interests.swap_remove(index);
                Ok(())
            }
            None => Err(KernelError::Abi(Errno::ENOENT)),
        },
        EPOLL_CTL_MOD => match index {
            Some(index) => {
                interests[index] = Interest {
                    fd,
                    events,
                    data,
                    token,
                    edge_seen: false,
                    last_revents: 0,
                    last_counter: None,
                    last_activity: None,
                    oneshot_disabled: false,
                };
                Ok(())
            }
            None => Err(KernelError::Abi(Errno::ENOENT)),
        },
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// True when `state` watches `needle` directly or transitively.
fn epoll_watches(slot: usize, state: &EpollState, needle: &Arc<EpollState>, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let interests = state.interests.lock().clone();
    for entry in interests {
        let Ok(object) = fd_object(slot, entry.fd) else {
            continue;
        };
        let nested = {
            let locked = object.lock();
            match &*locked {
                FdObject::Epoll(nested) => Some(Arc::clone(nested)),
                _ => None,
            }
        };
        if let Some(nested) = nested
            && (Arc::ptr_eq(&nested, needle) || epoll_watches(slot, &nested, needle, depth - 1))
        {
            return true;
        }
    }
    false
}

/// Readiness of an epoll descriptor itself when polled directly or watched
/// through another epoll instance.
///
/// Linux epoll descriptors are pollable: they report `POLLIN` while the
/// interest list has at least one ready descriptor. This is how libinput's
/// epoll fd (registered in the Wayland event loop's own epoll) wakes the
/// compositor when an evdev node becomes readable. The readiness probe is
/// non-destructive: it never consumes edge state of the inner interests, so
/// the real `epoll_wait` on the inner descriptor still observes the event.
/// Recursion is bounded so a pathological cyclic registration cannot exhaust
/// the kernel stack.
pub(crate) fn epoll_fd_poll(slot: usize, state: &EpollState, events: i16) -> i16 {
    if events & POLLIN == 0 {
        return 0;
    }
    epoll_ready(slot, state, 4)
}

fn epoll_ready(slot: usize, state: &EpollState, depth: usize) -> i16 {
    let interests = state.interests.lock().clone();
    for entry in interests {
        if entry.oneshot_disabled || fd_slot_token(slot, entry.fd) != Some(entry.token) {
            continue;
        }
        let mask = entry.events as i16;
        let object = match fd_object(slot, entry.fd) {
            Ok(object) => object,
            Err(_) => continue,
        };
        let revents = {
            let locked = object.lock();
            match &*locked {
                FdObject::Epoll(nested) => {
                    let nested = Arc::clone(nested);
                    drop(locked);
                    if depth == 0 {
                        continue;
                    }
                    epoll_ready(slot, &nested, depth - 1) & mask
                }
                FdObject::File(file) if file.path().is_some_and(is_mountinfo_path) => {
                    if mask & POLLIN != 0 && file.mountinfo_seen != crate::vfs::mount_generation() {
                        POLLIN
                    } else {
                        0
                    }
                }
                _ => {
                    drop(locked);
                    fd_poll_state(slot, entry.fd, mask).revents
                }
            }
        };
        if revents == 0 || revents & POLLNVAL != 0 {
            continue;
        }
        if entry.events & EPOLLET != 0 && entry.edge_seen && revents == entry.last_revents {
            continue;
        }
        return POLLIN;
    }
    0
}

/// Collect up to `maxevents` ready events from `state`.
///
/// The caller must run with the address space of `slot` active. Stale entries
/// whose descriptor was closed are removed from the interest list; a closed
/// descriptor is never reported to userspace (Linux also drops it).
pub(crate) fn epoll_collect(slot: usize, state: &EpollState, maxevents: usize) -> Vec<(u32, u64)> {
    let mut ready = Vec::new();
    let mut interests = state.interests.lock();
    let mut index = 0;
    while index < interests.len() {
        let entry = interests[index];
        if fd_slot_token(slot, entry.fd) != Some(entry.token) {
            interests.swap_remove(index);
            continue;
        }
        if entry.oneshot_disabled {
            index += 1;
            continue;
        }
        let polled = fd_poll_state(slot, entry.fd, entry.events as i16);
        let revents = polled.revents;
        if revents & POLLNVAL != 0 {
            interests.swap_remove(index);
            continue;
        }
        let edge = entry.events & EPOLLET != 0;
        let oneshot = entry.events & EPOLLONESHOT != 0;
        if revents == 0 {
            // Readiness went away: re-arm an edge-triggered interest so the
            // next transition is reported again. EPOLLONESHOT stays disarmed
            // until EPOLL_CTL_MOD even if readiness cycles.
            if edge {
                interests[index].edge_seen = false;
            }
            interests[index].last_revents = 0;
            interests[index].last_counter = polled.counter;
            interests[index].last_activity = polled.edge_activity;
            index += 1;
            continue;
        }
        if ready.len() >= maxevents {
            index += 1;
            continue;
        }
        if edge {
            let revents_changed = revents != entry.last_revents;
            let counter_fresh = match (entry.last_counter, polled.counter) {
                (Some(previous), Some(current)) => {
                    let grew = current > previous;
                    let shrank = current < previous;
                    (grew && revents & POLLIN != 0) || (shrank && revents & POLLOUT != 0)
                }
                _ => false,
            };
            let activity_fresh = match (entry.last_activity, polled.edge_activity) {
                (Some(previous), Some(current)) => current != previous,
                _ => false,
            };
            let fresh = !entry.edge_seen || revents_changed || counter_fresh || activity_fresh;
            // Always record what this registration observed so a counter that
            // only decreased (for example a pipe read that left bytes behind)
            // does not look like new data later.
            interests[index].last_revents = revents;
            interests[index].last_counter = polled.counter;
            interests[index].last_activity = polled.edge_activity;
            if !fresh {
                index += 1;
                continue;
            }
            interests[index].edge_seen = true;
            if oneshot {
                interests[index].oneshot_disabled = true;
            }
            ready.push((revents as u32, entry.data));
        } else {
            if oneshot {
                interests[index].oneshot_disabled = true;
            }
            ready.push((revents as u32, entry.data));
        }
        index += 1;
    }
    ready
}

#[cfg(test)]
mod nested_tests;
#[cfg(test)]
mod tests;
