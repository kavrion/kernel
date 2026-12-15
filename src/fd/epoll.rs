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
use super::poll::{POLLNVAL, fd_poll, is_hostname_sysctl_path, is_mountinfo_path};
use super::table::{FdObject, fd_insert, fd_object, fd_slot_token};

/// Maximum number of events returned by one `epoll_wait`.
pub const MAX_EPOLL_EVENTS: usize = 1024;

/// `epoll_ctl` operations (Linux x86_64).
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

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
    interests: SpinLock<Vec<(u64, u32, u64, u32)>>,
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
            .map(|(fd, events, data, _)| (*fd, *events, *data))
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
            Some(path) => is_mountinfo_path(&path) || is_hostname_sysctl_path(&path),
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
    let mut index = interests.iter().position(|entry| entry.0 == fd);
    if let Some(found) = index
        && interests[found].3 != token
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
            interests.push((fd, events, data, token));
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
                interests[index] = (fd, events, data, token);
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
        let (fd, events, data, token) = interests[index];
        if fd_slot_token(slot, fd) != Some(token) {
            interests.swap_remove(index);
            continue;
        }
        let revents = fd_poll(slot, fd, events as i16);
        if revents & POLLNVAL != 0 {
            interests.swap_remove(index);
            continue;
        }
        if revents != 0 && ready.len() < maxevents {
            ready.push((revents as u32, data));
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
