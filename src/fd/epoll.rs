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
                    oneshot_disabled: false,
                };
                Ok(())
            }
            None => Err(KernelError::Abi(Errno::ENOENT)),
        },
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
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
            let fresh = !entry.edge_seen || revents_changed || counter_fresh;
            // Always record what this registration observed so a counter that
            // only decreased (for example a pipe read that left bytes behind)
            // does not look like new data later.
            interests[index].last_revents = revents;
            interests[index].last_counter = polled.counter;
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
mod tests {
    use super::*;
    use crate::fd::{
        POLLIN, fd_close, fd_close_all, fd_init, fd_lseek, fd_memfd_alloc, fd_open, fd_pipe,
        fd_read, fd_write,
    };
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::types::{Mode, seek};

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_ctl_add_mod_del_and_errors() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, true).unwrap();
        assert!(crate::fd::fd_get_cloexec(SLOT, epfd).unwrap());
        assert_eq!(
            fd_read(SLOT, epfd, &mut [0u8; 4]).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_write(SLOT, epfd, b"x").unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_lseek(SLOT, epfd, 0, seek::SET).unwrap_err(),
            KernelError::Abi(Errno::ESPIPE)
        );
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();

        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0x11).unwrap();
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0).unwrap_err(),
            KernelError::Abi(Errno::EEXIST)
        );
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_MOD, read_fd, POLLIN as u32, 0x22).unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_DEL, read_fd, 0, 0).unwrap();
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_DEL, read_fd, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::ENOENT)
        );
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_MOD, read_fd, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::ENOENT)
        );
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, 9, read_fd, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, 63, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::EBADF)
        );
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, epfd, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_epoll_ctl(SLOT, read_fd, EPOLL_CTL_ADD, write_fd, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );

        fd_close(SLOT, write_fd).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_ctl_rejects_regular_files_and_accepts_memfd() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let file = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, file, POLLIN as u32, 0).unwrap_err(),
            KernelError::Abi(Errno::EPERM)
        );
        fd_close(SLOT, file).unwrap();

        // Anonymous memfd files are shmem-backed and support poll.
        let memfd = fd_memfd_alloc(SLOT, false, false).unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, memfd, POLLIN as u32, 1).unwrap();
        assert!(!epoll_collect(SLOT, &fd_epoll_state(SLOT, epfd).unwrap(), 8).is_empty());
        fd_close(SLOT, memfd).unwrap();
    }

    #[test]
    fn epoll_ctl_accepts_hostname_sysctl_without_spurious_events() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let _ = crate::vfs::umount("/proc");
        crate::vfs::mount("/proc", "proc", "proc", 0).unwrap();
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let hostname = fd_open(
            SLOT,
            "/proc/sys/kernel/hostname",
            OpenFlags::RDONLY,
            Mode::new(0o644),
        )
        .unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, hostname, 0x0002, 0x73).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        assert!(epoll_collect(SLOT, &state, 4).is_empty());
        fd_close(SLOT, hostname).unwrap();
        fd_close(SLOT, epfd).unwrap();
        crate::vfs::umount("/proc").unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_et_reports_one_edge_until_readiness_cycles() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, true).unwrap();
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            read_fd,
            POLLIN as u32 | EPOLLET,
            0xee,
        )
        .unwrap();

        // Not ready yet: the first write produces exactly one edge.
        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        fd_write(SLOT, write_fd, b"a").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);
        // Still readable with no new activity: no duplicate report.
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        // New data arriving while the pipe is still readable is a fresh
        // wakeup and reports again, as Linux EPOLLET does.
        fd_write(SLOT, write_fd, b"b").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        // Draining to empty re-arms the interest; new data reports again.
        let mut bytes = [0u8; 2];
        assert_eq!(fd_read(SLOT, read_fd, &mut bytes).unwrap(), 2);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        fd_write(SLOT, write_fd, b"c").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);

        // Re-arming through EPOLL_CTL_MOD forgets the previous edge; the
        // descriptor is still readable so it is reported once more.
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_MOD,
            read_fd,
            POLLIN as u32 | EPOLLET,
            0xef,
        )
        .unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xef)]);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        fd_close(SLOT, read_fd).unwrap();
        fd_close(SLOT, write_fd).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_collect_reports_pipe_readiness_and_data() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0xabc).unwrap();

        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        fd_write(SLOT, write_fd, b"x").unwrap();
        let ready = epoll_collect(SLOT, &state, 8);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].0 & POLLIN as u32, POLLIN as u32);
        assert_eq!(ready[0].1, 0xabc);

        // Closing the watched descriptor removes the stale interest.
        fd_close(SLOT, read_fd).unwrap();
        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        assert_eq!(state.len(), 0);

        fd_close(SLOT, write_fd).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn mountinfo_epoll_reports_one_edge_per_mount_change() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let _ = crate::vfs::umount("/proc");
        crate::vfs::mount("/proc", "proc", "proc", 0).unwrap();
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let mountinfo = fd_open(
            SLOT,
            "/proc/self/mountinfo",
            OpenFlags::RDONLY,
            Mode::new(0o444),
        )
        .unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, mountinfo, POLLIN as u32, 0x42).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        // Opening the file snapshots the current generation: no initial edge.
        assert!(epoll_collect(SLOT, &state, 4).is_empty());

        crate::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x42)]);
        // Edge-triggered: the same generation is not reported twice.
        assert!(epoll_collect(SLOT, &state, 4).is_empty());

        crate::vfs::umount("/tmp").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x42)]);

        // Other regular files remain rejected with EPERM.
        let hello = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
        assert_eq!(
            fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, hello, POLLIN as u32, 0).unwrap_err(),
            KernelError::Abi(Errno::EPERM)
        );
        fd_close(SLOT, hello).unwrap();
        fd_close(SLOT, mountinfo).unwrap();
        fd_close(SLOT, epfd).unwrap();
        crate::vfs::umount("/proc").unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_et_ignores_unrelated_descriptor_activity() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, true).unwrap();
        let (read_a, write_a) = fd_pipe(SLOT, false, false).unwrap();
        let (read_b, write_b) = fd_pipe(SLOT, false, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            read_a,
            POLLIN as u32 | EPOLLET,
            0xa,
        )
        .unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            read_b,
            POLLIN as u32 | EPOLLET,
            0xb,
        )
        .unwrap();

        fd_write(SLOT, write_a, b"one").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xa)]);
        // Activity on B must not re-arm the still-ready A.
        fd_write(SLOT, write_b, b"two").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xb)]);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        // A partial read on A leaves it ready with fewer bytes: that is not
        // new data and must not produce an edge on its own.
        let mut byte = [0u8; 1];
        assert_eq!(fd_read(SLOT, read_a, &mut byte).unwrap(), 1);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        // New bytes arriving while A stays readable do form a new edge.
        fd_write(SLOT, write_a, b"more").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xa)]);

        fd_close(SLOT, read_a).unwrap();
        fd_close(SLOT, write_a).unwrap();
        fd_close(SLOT, read_b).unwrap();
        fd_close(SLOT, write_b).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_oneshot_disarms_until_mod() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, true).unwrap();
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            read_fd,
            POLLIN as u32 | EPOLLONESHOT,
            0x55,
        )
        .unwrap();

        assert!(epoll_collect(SLOT, &state, 8).is_empty());
        fd_write(SLOT, write_fd, b"x").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x55)]);
        // Still readable, but disarmed after the one-shot delivery.
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        // A readiness cycle does not rearm a one-shot registration.
        let mut byte = [0u8; 1];
        assert_eq!(fd_read(SLOT, read_fd, &mut byte).unwrap(), 1);
        fd_write(SLOT, write_fd, b"y").unwrap();
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        // MOD rearms it and reports the current readiness once.
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_MOD,
            read_fd,
            POLLIN as u32 | EPOLLONESHOT,
            0x66,
        )
        .unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x66)]);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        fd_close(SLOT, read_fd).unwrap();
        fd_close(SLOT, write_fd).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_eventfd_counter_edges_are_per_registration() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, true).unwrap();
        let first = crate::fd::fd_eventfd(SLOT, 0, 0).unwrap();
        let second = crate::fd::fd_eventfd(SLOT, 0, 0).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            first,
            POLLIN as u32 | EPOLLET,
            0x1,
        )
        .unwrap();
        fd_epoll_ctl(
            SLOT,
            epfd,
            EPOLL_CTL_ADD,
            second,
            POLLIN as u32 | EPOLLET,
            0x2,
        )
        .unwrap();
        let one = 1u64.to_le_bytes();
        fd_write(SLOT, first, &one).unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x1)]);
        let two = 2u64.to_le_bytes();
        fd_write(SLOT, second, &two).unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x2)]);
        // More counter data on the first eventfd is a fresh edge.
        fd_write(SLOT, first, &one).unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x1)]);
        assert!(epoll_collect(SLOT, &state, 8).is_empty());

        fd_close(SLOT, first).unwrap();
        fd_close(SLOT, second).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn epoll_drops_stale_interest_when_fd_number_is_reused() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0x11).unwrap();

        fd_close(SLOT, read_fd).unwrap();
        fd_close(SLOT, write_fd).unwrap();
        let (new_read, new_write) = fd_pipe(SLOT, false, false).unwrap();
        assert_eq!(new_read, read_fd);
        // The closed descriptor's interest must not make ADD fail with EEXIST.
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, new_read, POLLIN as u32, 0x22).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        assert!(epoll_collect(SLOT, &state, 4).is_empty());
        fd_write(SLOT, new_write, b"x").unwrap();
        assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x22)]);

        // A closed and reused descriptor is dropped during collection too.
        fd_close(SLOT, new_read).unwrap();
        fd_close(SLOT, new_write).unwrap();
        let (third_read, third_write) = fd_pipe(SLOT, false, false).unwrap();
        assert_eq!(third_read, new_read);
        assert!(epoll_collect(SLOT, &state, 4).is_empty());
        fd_close(SLOT, third_read).unwrap();
        fd_close(SLOT, third_write).unwrap();
        fd_close(SLOT, epfd).unwrap();
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }
}
