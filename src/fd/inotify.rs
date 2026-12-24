//! Inotify objects: filesystem event queues as a readable descriptor.
//!
//! An inotify instance is one open file description shared by every duplicate
//! of its descriptor. It owns a `wd -> watch` table and a bounded event queue.
//! Reads serialize `struct inotify_event` records (`wd`, `mask`, `cookie`,
//! padded `name`) and dequeue as many complete records as fit; an empty queue
//! returns `EAGAIN` for `O_NONBLOCK` descriptors and otherwise blocks through
//! `Pending::InotifyRead`.
//!
//! Watches are keyed by the stable inode identity `(filesystem_key, ino)`
//! resolved by [`crate::vfs`], not by path strings. A directory watch reports
//! events for direct children by matching the parent directory identity, so a
//! renamed directory keeps receiving child events; an object watch reports
//! events for the inode itself without a name. `IN_EXCL_UNLINK` suppresses
//! child events for entries that were already removed from the directory.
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
    ALL_EVENTS, ATTRIB, CLOSE_WRITE, CREATE, DELETE, DELETE_SELF, DONT_FOLLOW, EXCL_UNLINK,
    IGNORED, ISDIR, MASK_ADD, MASK_CREATE, MODIFY, MOVE_SELF, MOVED_FROM, MOVED_TO, ONESHOT,
    ONLYDIR, Q_OVERFLOW, UNMOUNT,
};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::S_IFDIR;
use kernel_fs::vfs::S_IFMT as MODE_TYPE_MASK;

use crate::vfs::{InodeIdentity, InodeKey};

use super::table::{FD_TABLES, FdObject, fd_insert, fd_object};

/// Size of the fixed `struct inotify_event` header.
pub const INOTIFY_EVENT_HEADER: usize = 16;
/// Maximum number of queued events per descriptor.
pub const INOTIFY_QUEUE_CAPACITY: usize = 256;
/// Event and control bits stored in a watch mask.
const WATCH_EVENT_MASK: u32 = ALL_EVENTS | UNMOUNT | Q_OVERFLOW | IGNORED;

/// One registered watch.
#[derive(Clone, Debug)]
struct InotifyWatch {
    wd: i32,
    key: InodeKey,
    mount_id: u64,
    mask: u32,
    is_dir: bool,
    excl_unlink: bool,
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

/// Relation between a stored descriptor path and the inode it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkState {
    /// The path still resolves to the same inode.
    Linked,
    /// The path no longer exists but its parent directory does.
    Unlinked,
    /// The path was reused by another inode or the parent disappeared.
    Detached,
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

    /// Total serialized bytes currently queued for `read(2)`.
    ///
    /// `ioctl(FIONREAD)` on an inotify descriptor reports this value; Qt's
    /// `QFileSystemWatcher` and `inotifywait` call it before reading events.
    pub(crate) fn queued_bytes(&self) -> usize {
        self.queue.lock().events.iter().map(event_wire_len).sum()
    }

    fn allocate_wd(&self, watches: &BTreeMap<i32, InotifyWatch>) -> i32 {
        loop {
            let raw = self.next_wd.fetch_add(1, Ordering::Relaxed);
            if raw == 0 || raw > i32::MAX as u32 {
                self.next_wd.store(2, Ordering::Relaxed);
                continue;
            }
            let wd = raw as i32;
            if !watches.contains_key(&wd) {
                return wd;
            }
        }
    }

    /// Register or update a watch for `key`.
    ///
    /// `mask` must select at least one event. An existing watch is merged with
    /// `IN_MASK_ADD`, replaced otherwise and reported as `EEXIST` under
    /// `IN_MASK_CREATE`; in every case the original `wd` is returned.
    fn add_watch(
        &self,
        key: InodeKey,
        mount_id: u64,
        is_dir: bool,
        mask: u32,
    ) -> KernelResult<i32> {
        if mask & MASK_ADD != 0 && mask & MASK_CREATE != 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let event_mask = mask & WATCH_EVENT_MASK;
        if event_mask & ALL_EVENTS == 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        if mask & ONLYDIR != 0 && !is_dir {
            return Err(KernelError::Abi(Errno::ENOTDIR));
        }
        let mut watches = self.watches.lock();
        if let Some(watch) = watches.values_mut().find(|watch| watch.key == key) {
            if mask & MASK_CREATE != 0 {
                return Err(KernelError::AlreadyExists);
            }
            if mask & MASK_ADD != 0 {
                watch.mask |= event_mask;
            } else {
                watch.mask = event_mask;
            }
            watch.is_dir = is_dir;
            watch.mount_id = mount_id;
            watch.oneshot = mask & ONESHOT != 0;
            watch.excl_unlink = mask & EXCL_UNLINK != 0;
            return Ok(watch.wd);
        }
        let wd = self.allocate_wd(&watches);
        watches.insert(
            wd,
            InotifyWatch {
                wd,
                key,
                mount_id,
                mask: event_mask,
                is_dir,
                excl_unlink: mask & EXCL_UNLINK != 0,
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
        let events = alloc::vec![InotifyEvent {
            wd: removed.wd,
            mask: IGNORED,
            cookie: 0,
            name: None,
        }];
        self.push_events(events);
        Ok(())
    }

    fn push_events(&self, events: Vec<InotifyEvent>) -> bool {
        if events.is_empty() {
            return false;
        }
        let mut queue = self.queue.lock();
        for event in events {
            queue.push(event);
        }
        true
    }

    /// Deliver a child event to directory watches keyed by `parent`.
    fn deliver_child(
        &self,
        parent: InodeKey,
        name: &str,
        mask: u32,
        cookie: u32,
        is_dir: bool,
        unlinked: bool,
    ) -> bool {
        let mut pending = Vec::new();
        let mut removed = Vec::new();
        {
            let mut watches = self.watches.lock();
            for watch in watches.values() {
                if !watch.is_dir || watch.key != parent || (unlinked && watch.excl_unlink) {
                    continue;
                }
                let mut event_mask = mask & watch.mask & ALL_EVENTS;
                if event_mask == 0 {
                    continue;
                }
                if is_dir {
                    event_mask |= ISDIR;
                }
                pending.push(InotifyEvent {
                    wd: watch.wd,
                    mask: event_mask,
                    cookie,
                    name: Some(String::from(name)),
                });
                if watch.oneshot {
                    removed.push(watch.wd);
                }
            }
            for wd in &removed {
                watches.remove(wd);
            }
        }
        for wd in removed {
            pending.push(InotifyEvent {
                wd,
                mask: IGNORED,
                cookie: 0,
                name: None,
            });
        }
        self.push_events(pending)
    }

    /// Deliver an event about the watched inode itself (no name).
    fn deliver_object(&self, key: InodeKey, mask: u32, cookie: u32, is_dir: bool) -> bool {
        let mut pending = Vec::new();
        let mut removed = Vec::new();
        {
            let mut watches = self.watches.lock();
            for watch in watches.values() {
                if watch.key != key {
                    continue;
                }
                let mut event_mask = mask & watch.mask & ALL_EVENTS;
                if event_mask == 0 {
                    continue;
                }
                if is_dir {
                    event_mask |= ISDIR;
                }
                pending.push(InotifyEvent {
                    wd: watch.wd,
                    mask: event_mask,
                    cookie,
                    name: None,
                });
                if watch.oneshot {
                    removed.push(watch.wd);
                }
            }
            for wd in &removed {
                watches.remove(wd);
            }
        }
        for wd in removed {
            pending.push(InotifyEvent {
                wd,
                mask: IGNORED,
                cookie: 0,
                name: None,
            });
        }
        self.push_events(pending)
    }

    /// Destroy every watch on `key` after the object was unlinked/removed.
    ///
    /// The watch receives `IN_DELETE_SELF` when requested and always its final
    /// `IN_IGNORED`.
    fn remove_for_key(&self, key: InodeKey, is_dir: bool) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let wds: Vec<i32> = watches
                .values()
                .filter(|watch| watch.key == key)
                .map(|watch| watch.wd)
                .collect();
            for wd in wds {
                let Some(watch) = watches.remove(&wd) else {
                    continue;
                };
                let mut mask = DELETE_SELF & watch.mask;
                if mask != 0 {
                    if is_dir {
                        mask |= ISDIR;
                    }
                    pending.push(InotifyEvent {
                        wd,
                        mask,
                        cookie: 0,
                        name: None,
                    });
                }
                pending.push(InotifyEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
        }
        self.push_events(pending)
    }

    /// Remove watches on a filesystem that was unmounted.
    fn handle_unmount(&self, mount_ids: &[u64]) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let wds: Vec<i32> = watches
                .values()
                .filter(|watch| mount_ids.contains(&watch.mount_id))
                .map(|watch| watch.wd)
                .collect();
            for wd in wds {
                let Some(watch) = watches.remove(&wd) else {
                    continue;
                };
                let mut mask = UNMOUNT;
                if watch.is_dir {
                    mask |= ISDIR;
                }
                pending.push(InotifyEvent {
                    wd,
                    mask,
                    cookie: 0,
                    name: None,
                });
                pending.push(InotifyEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
        }
        self.push_events(pending)
    }

    /// Queue `IN_UNMOUNT`/`IN_IGNORED` for every watch on `mount_ids`.
    pub(crate) fn notify_unmount(mount_ids: &[u64]) {
        if mount_ids.is_empty() {
            return;
        }
        let mut queued = false;
        for object in live_objects() {
            queued |= object.handle_unmount(mount_ids);
        }
        if queued {
            crate::process::wake_inotify_waiters();
        }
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
    for table in tables.iter().flatten() {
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

fn absolute_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    kernel_fs::path::resolve_at("/", path).ok()
}

fn normalized_path(path: &str) -> String {
    match absolute_path(path) {
        Some(absolute) => absolute,
        None => String::from(path),
    }
}

/// Emit a deferred `cgroup.events` change queued while a descriptor lock was
/// held, then clear the queue. The caller must not hold descriptor or VFS
/// locks.
fn flush_pending_paths() {
    loop {
        let pending = crate::vfs::take_pending_notify_paths();
        if pending.is_empty() {
            return;
        }
        for path in pending {
            if let Ok(identity) = crate::vfs::identity_at(&path, true) {
                send_inode_event(&path, identity, MODIFY);
            }
        }
    }
}

/// Emit `mask` for the inode `identity` at `path`, matching object watches by
/// inode identity and directory watches by the parent directory identity.
fn send_inode_event(path: &str, identity: InodeIdentity, mask: u32) {
    if mask == 0 {
        return;
    }
    let absolute = normalized_path(path);
    let is_dir = identity.mode & MODE_TYPE_MASK == S_IFDIR;
    let parent = crate::vfs::parent_identity(&absolute).ok();
    let state = match &parent {
        Some((_, _)) => match crate::vfs::identity_at(&absolute, true) {
            Ok(current) if current.key == identity.key => LinkState::Linked,
            Ok(_) => LinkState::Detached,
            Err(KernelError::NotFound) => LinkState::Unlinked,
            Err(_) => LinkState::Detached,
        },
        None => LinkState::Detached,
    };
    let mut queued = false;
    for object in live_objects() {
        queued |= object.deliver_object(identity.key, mask, 0, is_dir);
        if let Some((parent, name)) = &parent
            && state != LinkState::Detached
        {
            queued |= object.deliver_child(
                parent.key,
                name,
                mask,
                0,
                is_dir,
                state == LinkState::Unlinked,
            );
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit `IN_CREATE` for a new child, plus `IN_ISDIR` for directories.
///
/// Resolved after the object exists; only directory watches on the parent
/// receive the event, with the child basename in `name`.
pub(crate) fn notify_create(path: &str, is_dir: bool) {
    flush_pending_paths();
    let Some(absolute) = absolute_path(path) else {
        return;
    };
    let Ok((parent, name)) = crate::vfs::parent_identity(&absolute) else {
        return;
    };
    let child_is_dir = is_dir
        || crate::vfs::identity_at(&absolute, false)
            .map(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR)
            .unwrap_or(false);
    let mut queued = false;
    for object in live_objects() {
        queued |= object.deliver_child(parent.key, &name, CREATE, 0, child_is_dir, false);
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit `IN_DELETE` for a removed child and `IN_DELETE_SELF`/`IN_IGNORED` for
/// watches on the removed object.
///
/// Both identities are captured before the namespace mutation because the path
/// no longer resolves once the entry is gone.
pub(crate) fn notify_delete(
    parent: Option<InodeIdentity>,
    target: Option<InodeIdentity>,
    name: &str,
) {
    flush_pending_paths();
    if name.is_empty() {
        return;
    }
    let is_dir = target.is_some_and(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR);
    let mut queued = false;
    for object in live_objects() {
        if let Some(parent) = parent {
            queued |= object.deliver_child(parent.key, name, DELETE, 0, is_dir, false);
        }
        if let Some(target) = target {
            if is_dir || target.nlink <= 1 {
                queued |= object.remove_for_key(target.key, is_dir);
            } else {
                queued |= object.deliver_object(target.key, ATTRIB, 0, is_dir);
            }
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit a matched `IN_MOVED_FROM`/`IN_MOVED_TO` pair with one cookie.
///
/// Parent watches receive the named child events; a watch on the moved inode
/// receives `IN_MOVE_SELF` and keeps following the inode. An overwritten
/// destination inode receives `IN_DELETE_SELF`/`IN_IGNORED` when it differs
/// from the moved inode.
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_move(
    old_parent: Option<InodeIdentity>,
    new_parent: Option<InodeIdentity>,
    old_target: Option<InodeIdentity>,
    old_name: &str,
    new_name: &str,
    replaced: Option<InodeIdentity>,
) {
    flush_pending_paths();
    if let (Some(old), Some(new)) = (old_target, replaced)
        && old.key == new.key
    {
        return;
    }
    let is_dir = old_target.is_some_and(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR);
    let cookie = next_cookie();
    let mut queued = false;
    for object in live_objects() {
        if let Some(parent) = old_parent
            && !old_name.is_empty()
        {
            queued |= object.deliver_child(parent.key, old_name, MOVED_FROM, cookie, is_dir, false);
        }
        if let Some(parent) = new_parent
            && !new_name.is_empty()
        {
            queued |= object.deliver_child(parent.key, new_name, MOVED_TO, cookie, is_dir, false);
        }
        if let Some(target) = old_target {
            queued |= object.deliver_object(target.key, MOVE_SELF, cookie, is_dir);
        }
        if let Some(replaced) = replaced {
            let replaced_dir = replaced.mode & MODE_TYPE_MASK == S_IFDIR;
            queued |= object.remove_for_key(replaced.key, replaced_dir);
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit `IN_MODIFY` for a data change at `path`.
pub(crate) fn notify_modify(path: &str) {
    flush_pending_paths();
    let absolute = normalized_path(path);
    if let Ok(identity) = crate::vfs::identity_at(&absolute, true) {
        send_inode_event(&absolute, identity, MODIFY);
    }
}

/// Emit `IN_MODIFY` using an inode identity captured from an open descriptor.
pub(crate) fn notify_modify_inode(path: &str, identity: InodeIdentity) {
    flush_pending_paths();
    send_inode_event(path, identity, MODIFY);
}

/// Emit `IN_ATTRIB` for a metadata change at `path`.
pub(crate) fn notify_attrib(path: &str) {
    flush_pending_paths();
    let absolute = normalized_path(path);
    if let Ok(identity) = crate::vfs::identity_at(&absolute, true) {
        send_inode_event(&absolute, identity, ATTRIB);
    }
}

/// Emit `IN_CLOSE_WRITE` when the last description of a writable open file
/// closes, using the identity captured from the descriptor.
pub(crate) fn notify_close_write_inode(path: &str, identity: InodeIdentity) {
    flush_pending_paths();
    send_inode_event(path, identity, CLOSE_WRITE);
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

/// Add or update a watch on `path`.
///
/// The path is resolved with the `*at` rules (cwd, `AT_FDCWD` and chroot) by
/// the syscall layer. The watch identity comes from the VFS metadata lookup,
/// following a final symlink unless `IN_DONT_FOLLOW` is set. `IN_ONLYDIR`
/// requires a directory and `IN_MASK_ADD`/`IN_MASK_CREATE` control merging with
/// existing watches for the same inode.
pub fn fd_inotify_add_watch(slot: usize, fd: u64, path: &str, mask: u32) -> KernelResult<i32> {
    if mask & ALL_EVENTS == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let inotify = fd_inotify_state(slot, fd)?;
    let absolute = kernel_fs::path::resolve_at("/", path)?;
    let follow = mask & DONT_FOLLOW == 0;
    let identity = crate::vfs::identity_at(&absolute, follow)?;
    let is_dir = identity.mode & MODE_TYPE_MASK == S_IFDIR;
    inotify.add_watch(identity.key, identity.mount_id, is_dir, mask)
}

/// Remove `wd` and queue `IN_IGNORED`.
pub fn fd_inotify_rm_watch(slot: usize, fd: u64, wd: i32) -> KernelResult<()> {
    let inotify = fd_inotify_state(slot, fd)?;
    inotify.rm_watch(wd)?;
    crate::process::wake_inotify_waiters();
    Ok(())
}
