//! Inotify objects: filesystem event queues as a readable descriptor.
//!
//! An inotify instance is one open file description shared by every duplicate
//! of its descriptor. It owns a `wd -> watch` table and a bounded event queue.
//! Reads serialize `struct inotify_event` records (`wd`, `mask`, `cookie`,
//! padded `name`) and dequeue as many complete records as fit; an empty queue
//! returns `EAGAIN` for `O_NONBLOCK` descriptors and otherwise blocks through
//! `Pending::InotifyRead`.
//!
//! Watches are keyed by the canonical VFS path of the watched object because
//! the mutation hooks in [`crate::vfs`] know paths, not inodes. A directory
//! watch reports events for direct children with the child basename; an inode
//! watch reports the same event without a name. The path is the canonical
//! (chroot-aware) path returned by the `*at` resolver, so it stays consistent
//! with the hooks.
//!
//! Lock order: [`FD_TABLES`] is taken to collect the live instances, then each
//! per-file object lock; both are released before the watch/queue locks are
//! taken. Wake-ups run last because they take `PROCESSES -> PENDING`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use kernel_abi::Errno;
use kernel_abi::syscall::inotify::{
    ALL_EVENTS, CREATE, DELETE, IGNORED, ISDIR, MASK_ADD, MASK_CREATE, MODIFY, MOVED_FROM,
    MOVED_TO, ONESHOT, ONLYDIR, Q_OVERFLOW, UNMOUNT,
};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::S_IFDIR;
use kernel_fs::vfs::S_IFMT as MODE_TYPE_MASK;

use super::table::{FD_TABLES, FdObject, fd_insert, fd_object};

/// Size of the fixed `struct inotify_event` header.
pub const INOTIFY_EVENT_HEADER: usize = 16;
/// Maximum number of queued events per descriptor.
pub const INOTIFY_QUEUE_CAPACITY: usize = 256;

/// One registered watch.
#[derive(Clone, Debug)]
struct InotifyWatch {
    wd: i32,
    path: String,
    mask: u32,
    is_dir: bool,
    oneshot: bool,
}

/// One queued event, serialized on read.
#[derive(Clone, Debug)]
struct InotifyEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Option<String>,
}

/// Bounded event queue with a single overflow marker.
struct EventQueue {
    events: VecDeque<InotifyEvent>,
    overflow: bool,
}

impl EventQueue {
    const fn new() -> Self {
        Self {
            events: VecDeque::new(),
            overflow: false,
        }
    }

    fn push(&mut self, event: InotifyEvent) {
        if self.events.len() >= INOTIFY_QUEUE_CAPACITY {
            if !self.overflow {
                self.events.pop_front();
                self.events.push_back(InotifyEvent {
                    wd: -1,
                    mask: Q_OVERFLOW,
                    cookie: 0,
                    name: None,
                });
                self.overflow = true;
            }
            return;
        }
        self.events.push_back(event);
    }

    fn drained(&mut self) {
        if self.events.is_empty() {
            self.overflow = false;
        }
    }
}

/// Shared inotify state.
pub struct Inotify {
    watches: SpinLock<BTreeMap<i32, InotifyWatch>>,
    queue: SpinLock<EventQueue>,
    next_wd: AtomicU32,
    nonblock: AtomicBool,
}

impl Inotify {
    fn new(nonblock: bool) -> Self {
        Self {
            watches: SpinLock::new(BTreeMap::new()),
            queue: SpinLock::new(EventQueue::new()),
            next_wd: AtomicU32::new(1),
            nonblock: AtomicBool::new(nonblock),
        }
    }

    /// Whether an empty queue makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Event bits currently watched for `wd` (host tests).
    #[cfg(test)]
    pub(crate) fn watch_mask(&self, wd: i32) -> Option<u32> {
        self.watches.lock().get(&wd).map(|watch| watch.mask)
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    pub(crate) fn poll(&self) -> (bool, bool) {
        (!self.queue.lock().events.is_empty(), false)
    }

    fn allocate_wd(&self) -> i32 {
        let raw = self.next_wd.fetch_add(1, Ordering::Relaxed);
        if raw == 0 || raw > i32::MAX as u32 {
            self.next_wd.store(2, Ordering::Relaxed);
            1
        } else {
            raw as i32
        }
    }

    /// Register or update a watch for `path`.
    ///
    /// `mask` must select at least one event. An existing watch is merged with
    /// `IN_MASK_ADD`, replaced otherwise and reported as `EEXIST` under
    /// `IN_MASK_CREATE`; in every case the original `wd` is returned.
    fn add_watch(&self, path: String, is_dir: bool, mask: u32) -> KernelResult<i32> {
        let event_mask = mask & (ALL_EVENTS | UNMOUNT | Q_OVERFLOW | IGNORED);
        if event_mask & ALL_EVENTS == 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if mask & ONLYDIR != 0 && !is_dir {
            return Err(KernelError::Abi(Errno::ENOTDIR));
        }
        let mut watches = self.watches.lock();
        if let Some(watch) = watches.values_mut().find(|watch| watch.path == path) {
            if mask & MASK_CREATE != 0 {
                return Err(KernelError::AlreadyExists);
            }
            if mask & MASK_ADD != 0 {
                watch.mask |= event_mask;
            } else {
                watch.mask = event_mask;
                watch.is_dir = is_dir;
            }
            watch.oneshot = mask & ONESHOT != 0;
            return Ok(watch.wd);
        }
        let wd = self.allocate_wd();
        watches.insert(
            wd,
            InotifyWatch {
                wd,
                path,
                mask: event_mask,
                is_dir,
                oneshot: mask & ONESHOT != 0,
            },
        );
        Ok(wd)
    }

    /// Remove `wd` and queue its `IN_IGNORED` notification.
    fn rm_watch(&self, wd: i32) -> KernelResult<()> {
        let removed = self
            .watches
            .lock()
            .remove(&wd)
            .ok_or(KernelError::Abi(Errno::EINVAL))?;
        self.queue.lock().push(InotifyEvent {
            wd: removed.wd,
            mask: IGNORED,
            cookie: 0,
            name: None,
        });
        Ok(())
    }

    /// Serialize as many complete records as fit in `buffer`.
    ///
    /// A buffer that cannot hold the first record is `EINVAL`; an empty queue
    /// is `WouldBlock`. The fixed header is validated before the queue so a
    /// short buffer keeps the Linux result even when no event is pending.
    pub(crate) fn read(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.len() < INOTIFY_EVENT_HEADER {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let mut queue = self.queue.lock();
        let Some(first) = queue.events.front() else {
            queue.drained();
            return Err(KernelError::WouldBlock);
        };
        if buffer.len() < event_wire_len(first) {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let mut written = 0;
        while let Some(event) = queue.events.front() {
            let required = event_wire_len(event);
            if buffer.len() - written < required {
                break;
            }
            let Some(event) = queue.events.pop_front() else {
                break;
            };
            written += serialize_event(&mut buffer[written..written + required], &event);
        }
        queue.drained();
        Ok(written)
    }

    /// Deliver one mutation to every watch that selects it.
    fn deliver(&self, path: &str, parent: &str, name: &str, mask: u32, cookie: u32) -> bool {
        let mut pending: Vec<InotifyEvent> = Vec::new();
        let mut remove: Vec<i32> = Vec::new();
        {
            let mut watches = self.watches.lock();
            for watch in watches.values() {
                let event_name = if watch.path == path {
                    None
                } else if watch.is_dir && watch.path == parent {
                    Some(name)
                } else {
                    continue;
                };
                let mut event_mask = mask & watch.mask;
                if mask & ISDIR != 0 {
                    event_mask |= ISDIR;
                }
                if event_mask & (ALL_EVENTS | ISDIR) == 0 {
                    continue;
                }
                pending.push(InotifyEvent {
                    wd: watch.wd,
                    mask: event_mask,
                    cookie,
                    name: event_name.map(String::from),
                });
                if watch.oneshot {
                    remove.push(watch.wd);
                }
            }
            for wd in &remove {
                watches.remove(wd);
            }
        }
        let mut queue = self.queue.lock();
        let queued = !pending.is_empty() || !remove.is_empty();
        for event in pending {
            queue.push(event);
        }
        for wd in remove {
            queue.push(InotifyEvent {
                wd,
                mask: IGNORED,
                cookie: 0,
                name: None,
            });
        }
        drop(queue);
        queued
    }
}

impl core::fmt::Debug for Inotify {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Inotify").finish_non_exhaustive()
    }
}

fn name_wire_len(name: Option<&str>) -> usize {
    match name {
        Some(name) => (name.len() + 1 + 3) & !3,
        None => 0,
    }
}

fn event_wire_len(event: &InotifyEvent) -> usize {
    INOTIFY_EVENT_HEADER + name_wire_len(event.name.as_deref())
}

fn serialize_event(buffer: &mut [u8], event: &InotifyEvent) -> usize {
    let length = event_wire_len(event);
    buffer.fill(0);
    buffer[0..4].copy_from_slice(&event.wd.to_le_bytes());
    buffer[4..8].copy_from_slice(&event.mask.to_le_bytes());
    buffer[8..12].copy_from_slice(&event.cookie.to_le_bytes());
    let name_length = name_wire_len(event.name.as_deref());
    buffer[12..16].copy_from_slice(&(name_length as u32).to_le_bytes());
    if let Some(name) = event.name.as_deref() {
        buffer[16..16 + name.len()].copy_from_slice(name.as_bytes());
    }
    length
}

fn next_cookie() -> u32 {
    let cookie = COOKIE.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if cookie == 0 { 1 } else { cookie }
}

static COOKIE: AtomicU32 = AtomicU32::new(0);

fn live_objects() -> Vec<Arc<Inotify>> {
    let tables = FD_TABLES.lock();
    let mut objects: Vec<Arc<Inotify>> = Vec::new();
    for table in tables.iter() {
        for slot in table.slots.iter().flatten() {
            let entry = slot.object.lock();
            if let FdObject::Inotify(object) = &*entry
                && !objects.iter().any(|known| Arc::ptr_eq(known, object))
            {
                objects.push(Arc::clone(object));
            }
        }
    }
    objects
}

/// Emit one event for the object at `path`.
///
/// `path` is normalized against `/`; the chroot-aware `*at` resolver already
/// returns canonical absolute paths, so this is a no-op for syscall callers
/// and keeps direct VFS callers coherent. A directory watch of the parent
/// receives the event with the child basename, and a watch on the object
/// itself receives it without a name.
pub(crate) fn notify_path(path: &str, mask: u32, cookie: u32) {
    if mask == 0 {
        return;
    }
    let absolute = kernel_fs::path::resolve_at("/", path).unwrap_or_else(|_| String::from(path));
    let (parent, name) = match kernel_fs::path::split_parent(&absolute) {
        Ok((parent, name)) => (parent, name),
        Err(_) => ("/", absolute.trim_start_matches('/')),
    };
    if name.is_empty() {
        return;
    }
    let mut queued = false;
    for object in live_objects() {
        queued |= object.deliver(&absolute, parent, name, mask, cookie);
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit `IN_CREATE` for a new child, plus `IN_ISDIR` for directories.
pub(crate) fn notify_create(path: &str, is_dir: bool) {
    let mask = if is_dir { CREATE | ISDIR } else { CREATE };
    notify_path(path, mask, 0);
}

/// Emit `IN_DELETE` for a removed child, plus `IN_ISDIR` for directories.
pub(crate) fn notify_delete(path: &str, is_dir: bool) {
    let mask = if is_dir { DELETE | ISDIR } else { DELETE };
    notify_path(path, mask, 0);
}

/// Emit `IN_MODIFY` for a data change.
pub(crate) fn notify_modify(path: &str) {
    notify_path(path, MODIFY, 0);
}

/// Emit `IN_ATTRIB` for a metadata change.
pub(crate) fn notify_attrib(path: &str) {
    notify_path(path, kernel_abi::syscall::inotify::ATTRIB, 0);
}

/// Emit `IN_CLOSE_WRITE` when the last writable description is closed.
pub(crate) fn notify_close_write(path: &str) {
    notify_path(path, kernel_abi::syscall::inotify::CLOSE_WRITE, 0);
}

/// Emit a matched `IN_MOVED_FROM`/`IN_MOVED_TO` pair with one cookie.
pub(crate) fn notify_move(old_path: &str, new_path: &str, is_dir: bool) {
    let cookie = next_cookie();
    let from = if is_dir {
        MOVED_FROM | ISDIR
    } else {
        MOVED_FROM
    };
    let to = if is_dir { MOVED_TO | ISDIR } else { MOVED_TO };
    notify_path(old_path, from, cookie);
    notify_path(new_path, to, cookie);
}

/// Install a new inotify descriptor in `slot`.
pub fn fd_inotify_init(slot: usize, nonblock: bool, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Inotify(Arc::new(Inotify::new(nonblock))),
        cloexec,
    )
}

/// Clone the inotify instance behind `fd`, if it is one.
pub fn fd_inotify_object(slot: usize, fd: u64) -> Option<Arc<Inotify>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Inotify(inotify) => Some(Arc::clone(inotify)),
        _ => None,
    }
}

/// Resolve `fd` to an inotify instance with the Linux error mapping.
///
/// A closed descriptor keeps `EBADF`; an open descriptor of another type is
/// `EINVAL`, matching `inotify_add_watch`/`inotify_rm_watch`.
pub fn fd_inotify_state(slot: usize, fd: u64) -> KernelResult<Arc<Inotify>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Inotify(inotify) => Ok(Arc::clone(inotify)),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Add or update a watch on the canonical `path`.
///
/// The path is resolved by the syscall layer with the `*at` rules (cwd,
/// `AT_FDCWD` and chroot). The VFS stat decides whether it is a directory and
/// supplies `ENOENT`; `IN_ONLYDIR` is enforced by [`Inotify::add_watch`].
pub fn fd_inotify_add_watch(slot: usize, fd: u64, path: &str, mask: u32) -> KernelResult<i32> {
    if mask & ALL_EVENTS == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let inotify = fd_inotify_state(slot, fd)?;
    let absolute = kernel_fs::path::resolve_at("/", path)?;
    let metadata = if mask & kernel_abi::syscall::inotify::DONT_FOLLOW != 0 {
        crate::vfs::lstat_path(&absolute)?
    } else {
        crate::vfs::stat_path(&absolute)?
    };
    let is_dir = metadata.mode & MODE_TYPE_MASK == S_IFDIR;
    inotify.add_watch(absolute, is_dir, mask)
}

/// Remove `wd` and queue `IN_IGNORED`.
pub fn fd_inotify_rm_watch(slot: usize, fd: u64, wd: i32) -> KernelResult<()> {
    let inotify = fd_inotify_state(slot, fd)?;
    inotify.rm_watch(wd)?;
    crate::process::wake_inotify_waiters();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        POLLIN, POLLOUT, fd_close, fd_close_all, fd_get_cloexec, fd_init, fd_lseek, fd_poll,
        fd_read, fd_stat, fd_status_flags, fd_write,
    };
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::types::Mode;
    use kernel_core::task::TaskState;
    use kernel_fs::vfs::S_IFREG;

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn fresh_dir(path: &str) {
        let _ = crate::vfs::rmdir(path);
        crate::vfs::mkdir(path, Mode::new(0o755)).unwrap();
    }

    fn drain(fd: u64) -> Vec<(i32, u32, u32, Option<String>)> {
        let mut events = Vec::new();
        loop {
            let mut buffer = [0u8; 512];
            let read = match fd_read(SLOT, fd, &mut buffer) {
                Ok(read) => read,
                Err(KernelError::WouldBlock) => break,
                Err(error) => panic!("read failed: {error:?}"),
            };
            let mut offset = 0;
            while offset < read {
                let wd = i32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap());
                let mask = u32::from_le_bytes(buffer[offset + 4..offset + 8].try_into().unwrap());
                let cookie =
                    u32::from_le_bytes(buffer[offset + 8..offset + 12].try_into().unwrap());
                let len = u32::from_le_bytes(buffer[offset + 12..offset + 16].try_into().unwrap())
                    as usize;
                let name = if len == 0 {
                    None
                } else {
                    let bytes = &buffer[offset + 16..offset + 16 + len];
                    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(len);
                    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
                };
                events.push((wd, mask, cookie, name));
                offset += INOTIFY_EVENT_HEADER + len;
            }
        }
        events
    }

    #[test]
    fn init_flags_and_descriptor_behavior() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let blocking = fd_inotify_init(SLOT, false, false).unwrap();
        assert_eq!(fd_status_flags(SLOT, blocking).unwrap(), 0);
        assert!(!fd_get_cloexec(SLOT, blocking).unwrap());
        assert_eq!(fd_stat(SLOT, blocking).unwrap().mode, S_IFREG | 0o600);

        let nonblock = fd_inotify_init(SLOT, true, true).unwrap();
        assert_ne!(
            fd_status_flags(SLOT, nonblock).unwrap() & OpenFlags::NONBLOCK.bits(),
            0
        );
        assert!(fd_get_cloexec(SLOT, nonblock).unwrap());
        assert_eq!(
            fd_lseek(SLOT, nonblock, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::ESPIPE)
        );
        assert_eq!(
            fd_write(SLOT, nonblock, b"x").unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(fd_poll(SLOT, nonblock, POLLIN | POLLOUT), 0);

        fd_close(SLOT, blocking).unwrap();
        fd_close(SLOT, nonblock).unwrap();
        cleanup();
    }

    #[test]
    fn watch_add_merge_and_remove() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        fresh_dir("/ino-merge");

        let fd = fd_inotify_init(SLOT, true, false).unwrap();
        let wd = fd_inotify_add_watch(SLOT, fd, "/ino-merge", CREATE | DELETE).unwrap();
        assert!(wd > 0);
        assert_eq!(
            fd_inotify_add_watch(SLOT, fd, "/ino-merge", CREATE).unwrap(),
            wd
        );
        assert_eq!(
            fd_inotify_add_watch(SLOT, fd, "/ino-merge", MASK_CREATE | CREATE).unwrap_err(),
            KernelError::AlreadyExists
        );
        // The second call without IN_MASK_ADD replaced the mask with CREATE.
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", MASK_ADD | MODIFY).unwrap();
        let inotify = fd_inotify_object(SLOT, fd).unwrap();
        assert_eq!(inotify.watch_mask(wd), Some(CREATE | MODIFY));

        // Replacement drops the previous mask.
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", MODIFY).unwrap();
        assert_eq!(inotify.watch_mask(wd), Some(MODIFY));

        assert_eq!(
            fd_inotify_add_watch(SLOT, fd, "/ino-merge", 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_inotify_add_watch(SLOT, fd, "/ino-missing", CREATE).unwrap_err(),
            KernelError::NotFound
        );

        let file = crate::vfs::open(
            "/ino-merge/file",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o644),
        )
        .unwrap();
        crate::vfs::close(file).unwrap();
        assert_eq!(
            fd_inotify_add_watch(SLOT, fd, "/ino-merge/file", ONLYDIR | CREATE).unwrap_err(),
            KernelError::Abi(Errno::ENOTDIR)
        );

        fd_inotify_rm_watch(SLOT, fd, wd).unwrap();
        let events = drain(fd);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, wd);
        assert_eq!(events[0].1, IGNORED);
        assert_eq!(
            fd_inotify_rm_watch(SLOT, fd, wd).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn reads_serialize_padded_events_and_honor_nonblock() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        fresh_dir("/ino-read");

        let fd = fd_inotify_init(SLOT, true, false).unwrap();
        let wd = fd_inotify_add_watch(SLOT, fd, "/ino-read", ALL_EVENTS).unwrap();
        assert_eq!(
            fd_read(SLOT, fd, &mut [0u8; INOTIFY_EVENT_HEADER - 1]).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_read(SLOT, fd, &mut [0u8; 64]).unwrap_err(),
            KernelError::WouldBlock
        );

        let file = crate::vfs::open(
            "/ino-read/g",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o644),
        )
        .unwrap();
        crate::vfs::close(file).unwrap();
        assert_eq!(fd_poll(SLOT, fd, POLLIN | POLLOUT), POLLIN);

        let mut buffer = [0xffu8; 32];
        let read = fd_read(SLOT, fd, &mut buffer).unwrap();
        assert_eq!(read, INOTIFY_EVENT_HEADER + 4);
        assert_eq!(i32::from_le_bytes(buffer[0..4].try_into().unwrap()), wd);
        assert_eq!(u32::from_le_bytes(buffer[4..8].try_into().unwrap()), CREATE);
        assert_eq!(u32::from_le_bytes(buffer[8..12].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(buffer[12..16].try_into().unwrap()), 4);
        assert_eq!(&buffer[16..20], b"g\0\0\0");

        // Closing the writable description queued IN_CLOSE_WRITE after the
        // create, so the queue still has one record.
        assert_eq!(fd_poll(SLOT, fd, POLLIN), POLLIN);
        let closing = drain(fd);
        assert_eq!(closing.len(), 1);
        assert_eq!(closing[0].1, kernel_abi::syscall::inotify::CLOSE_WRITE);
        assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);

        crate::vfs::mkdir("/ino-read/sub", Mode::new(0o755)).unwrap();
        let events = drain(fd);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1, CREATE | ISDIR);
        assert_eq!(events[0].3.as_deref(), Some("sub"));

        assert_eq!(
            fd_read(SLOT, fd, &mut [0u8; 20]).unwrap_err(),
            KernelError::WouldBlock
        );
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn mutations_emit_create_modify_attrib_move_and_delete() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        fresh_dir("/ino-events");

        let fd = fd_inotify_init(SLOT, true, false).unwrap();
        let wd = fd_inotify_add_watch(SLOT, fd, "/ino-events", ALL_EVENTS).unwrap();
        let file = crate::vfs::open(
            "/ino-events/a",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o644),
        )
        .unwrap();
        assert_eq!(crate::vfs::write(file, b"data").unwrap(), 4);
        crate::vfs::chmod("/ino-events/a", Mode::new(0o600)).unwrap();
        crate::vfs::rename("/ino-events/a", "/ino-events/b").unwrap();
        crate::vfs::close(file).unwrap();
        crate::vfs::unlink("/ino-events/b").unwrap();

        let events = drain(fd);
        let mut masks = Vec::new();
        let mut cookies = Vec::new();
        for (event_wd, mask, cookie, name) in &events {
            assert_eq!(*event_wd, wd);
            masks.push(*mask);
            if *mask & (MOVED_FROM | MOVED_TO) != 0 {
                cookies.push((*mask & ALL_EVENTS, *cookie));
            }
            if *mask & (MODIFY | kernel_abi::syscall::inotify::ATTRIB | CREATE | DELETE) != 0 {
                let expected = if *mask & (DELETE | MOVED_TO) != 0 {
                    "b"
                } else {
                    "a"
                };
                assert_eq!(name.as_deref(), Some(expected));
            }
        }
        assert!(masks.contains(&CREATE));
        assert!(masks.contains(&MODIFY));
        assert!(masks.contains(&kernel_abi::syscall::inotify::ATTRIB));
        assert!(masks.contains(&MOVED_FROM));
        assert!(masks.contains(&MOVED_TO));
        assert!(masks.contains(&DELETE));
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].0, MOVED_FROM);
        assert_eq!(cookies[1].0, MOVED_TO);
        assert_eq!(cookies[0].1, cookies[1].1);
        assert_ne!(cookies[0].1, 0);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn file_watch_reports_without_name_and_close_clears_state() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        fresh_dir("/ino-file");

        let file = crate::vfs::open(
            "/ino-file/a",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o644),
        )
        .unwrap();
        crate::vfs::close(file).unwrap();
        let fd = fd_inotify_init(SLOT, true, false).unwrap();
        let wd = fd_inotify_add_watch(SLOT, fd, "/ino-file/a", ALL_EVENTS).unwrap();
        let file = crate::vfs::open("/ino-file/a", OpenFlags::WRONLY, Mode::new(0)).unwrap();
        crate::vfs::write(file, b"x").unwrap();
        crate::vfs::close(file).unwrap();

        let events = drain(fd);
        assert!(events.iter().any(|(event_wd, mask, _, name)| {
            *event_wd == wd && *mask == MODIFY && name.is_none()
        }));

        fd_close(SLOT, fd).unwrap();
        assert!(fd_inotify_object(SLOT, fd).is_none());
        let fresh = fd_inotify_init(SLOT, false, false).unwrap();
        let wd = fd_inotify_add_watch(SLOT, fresh, "/ino-file", CREATE).unwrap();
        assert_eq!(wd, 1);
        fd_close(SLOT, fresh).unwrap();
        cleanup();
    }

    #[test]
    fn blocking_read_installs_pending_and_event_wakes_it() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        crate::process::test_support::clear();
        crate::process::test_support::install(1, 80, TaskState::Running);
        crate::process::test_support::set_current(1);
        setup();
        crate::process::clear_pending(1);
        fresh_dir("/ino-block");

        let fd = fd_inotify_init(1, false, true).unwrap();
        fd_inotify_add_watch(1, fd, "/ino-block", CREATE).unwrap();
        let inotify = fd_inotify_object(1, fd).unwrap();
        crate::process::block_on_inotify_read(inotify, 0x1000, 128).unwrap();
        assert_eq!(
            crate::process::test_support::state(1),
            Some(TaskState::Blocked)
        );
        assert!(crate::process::has_pending(1));

        crate::vfs::mkdir("/ino-block/x", Mode::new(0o755)).unwrap();
        assert_eq!(
            crate::process::test_support::state(1),
            Some(TaskState::Runnable)
        );

        crate::process::clear_pending(1);
        fd_close(1, fd).unwrap();
        crate::process::test_support::clear();
        cleanup();
    }
}
