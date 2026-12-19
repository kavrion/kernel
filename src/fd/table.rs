//! Per-process descriptor tables, slot objects and lookup helpers.
//!
//! The table is a fixed array indexed by process slot. Objects are shared
//! through `Arc<SpinLock<FdObject>>` so `fork` and the `dup` family can refer to
//! the same open file or pipe end without copying it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::CharDevice;
use kernel_fs::vfs::{CacheId, File};

use crate::net::NetSocket;
use crate::process::MAX_PROCESSES;
use crate::pty::PtyEnd;

use super::dma_buf::DmaBufObject;
use super::epoll::EpollState;
use super::eventfd::Eventfd;
use super::inotify::Inotify;
use super::mount::{FsContext, MountFd};
use super::namespace::NamespaceFd;
use super::pipe::{PipeDualEnd, PipeReadEnd, PipeWriteEnd};
use super::signalfd::Signalfd;
use super::timerfd::Timerfd;

/// Maximum number of descriptors per process.
///
/// The previous limit of 64 descriptors was too small for systemd services
/// that keep unit files, journal sockets, timers and pidfds open at the same
/// time, which surfaced as `Too many open files` during boot. 512 leaves room
/// for those workloads. The descriptor tables themselves are heap-backed and
/// allocated lazily per process slot (`FD_MAX * size_of::<Option<FdSlot>>()` =
/// 8 KiB each), so the static footprint is only the array of nullable boxes
/// for `MAX_PROCESSES` slots; an unused slot costs no table allocation.
pub const FD_MAX: usize = 512;

const _: () = assert!(FD_MAX > 64);

/// `F_SEAL_*` bits accepted by `F_ADD_SEALS`/`F_GET_SEALS`.
pub const F_SEAL_SEAL: u32 = 0x1;
pub const F_SEAL_SHRINK: u32 = 0x2;
pub const F_SEAL_GROW: u32 = 0x4;
pub const F_SEAL_WRITE: u32 = 0x8;
pub const F_SEAL_FUTURE_WRITE: u32 = 0x10;
/// Every seal bit defined on x86_64 Linux.
pub const F_SEAL_ALL: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;

/// An open file plus the path it was opened through.
///
/// The descriptor table wraps every VFS file so `*at` syscalls can resolve a
/// relative path against the directory a descriptor names. Duplicates share
/// the same [`FileObject`] through their `Arc`, so they also share the path and
/// the offset. The path is `None` only for files created by internal tests
/// without going through [`super::ops::fd_open`].
pub struct FileObject {
    pub(super) file: Box<dyn File>,
    pub(super) path: Option<String>,
    /// `O_PATH` descriptor: a reference without read/write access.
    pub(super) path_only: bool,
    /// Access mode bits (`O_RDONLY`/`O_WRONLY`/`O_RDWR`) reported by `F_GETFL`.
    pub(super) access: u32,
    /// Owner token of the open file description's advisory `flock`.
    pub(super) flock_owner: Option<u64>,
    /// Stable inode lock key recorded at open time, when derivable.
    pub(super) flock_key: Option<CacheId>,
    /// `memfd_create(MFD_ALLOW_SEALING)` descriptor: seals may be added.
    pub(super) allow_sealing: bool,
    /// Applied `F_SEAL_*` mask.
    pub(super) seals: u32,
    /// `O_NONBLOCK` status flag stored on the open file description.
    pub(super) nonblock: bool,
    /// Last mount-table generation observed when polled (mountinfo fd).
    pub(super) mountinfo_seen: u64,
}

impl FileObject {
    /// Wrap an open file; `path` must be absolute and normalized.
    #[cfg(test)]
    pub(super) fn new(file: Box<dyn File>, path: Option<String>) -> Self {
        Self::with_access(file, path, 0, false)
    }

    /// Wrap an open file opened with the given access mode bits.
    pub(super) fn new_open(file: Box<dyn File>, path: Option<String>, access: u32) -> Self {
        Self::with_access(file, path, access, false)
    }

    /// Wrap an `O_PATH` reference; `path` must be absolute and normalized.
    pub(super) fn new_path_only(file: Box<dyn File>, path: Option<String>) -> Self {
        Self::with_access(file, path, 0, true)
    }

    /// Wrap a memfd file that may receive `F_ADD_SEALS`.
    pub(super) fn new_memfd(file: Box<dyn File>, access: u32, allow_sealing: bool) -> Self {
        let mut object = Self::with_access(file, None, access, false);
        object.allow_sealing = allow_sealing;
        object
    }

    fn with_access(
        file: Box<dyn File>,
        path: Option<String>,
        access: u32,
        path_only: bool,
    ) -> Self {
        Self {
            file,
            path,
            path_only,
            access: access & 0o3,
            flock_owner: None,
            flock_key: None,
            allow_sealing: false,
            seals: 0,
            nonblock: false,
            mountinfo_seen: crate::vfs::mount_generation(),
        }
    }

    /// Absolute path this descriptor was opened through, when known.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// True when the descriptor only references a path (`O_PATH`).
    pub fn path_only(&self) -> bool {
        self.path_only
    }

    /// Access mode bits reported by `fcntl(F_GETFL)`.
    pub fn access_flags(&self) -> u32 {
        self.access
    }

    /// Whether `O_NONBLOCK` is set on this open file description.
    pub fn nonblock(&self) -> bool {
        self.nonblock
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&mut self, nonblock: bool) {
        self.nonblock = nonblock;
    }

    /// Current advisory-lock owner token, or `None` when unlocked.
    pub fn flock_owner(&self) -> Option<u64> {
        self.flock_owner
    }

    /// Record the advisory-lock owner token of this open file description.
    pub fn set_flock_owner(&mut self, owner: Option<u64>) {
        self.flock_owner = owner;
    }

    /// Stable inode lock key stored when the descriptor was opened.
    pub fn flock_key(&self) -> Option<CacheId> {
        self.flock_key
    }

    /// Record the stable inode lock key used by `flock`.
    pub fn set_flock_key(&mut self, key: CacheId) {
        self.flock_key = Some(key);
    }

    /// Applied `F_SEAL_*` mask.
    pub fn seals(&self) -> u32 {
        self.seals
    }

    /// Add `F_SEAL_*` bits, following the memfd seal rules.
    ///
    /// Files opened without `MFD_ALLOW_SEALING` are `EINVAL`; once
    /// `F_SEAL_SEAL` is set every further request is `EPERM`.
    pub fn add_seals(&mut self, mask: u32) -> Result<(), Errno> {
        if !self.allow_sealing || mask & !F_SEAL_ALL != 0 {
            return Err(Errno::EINVAL);
        }
        if self.seals & F_SEAL_SEAL != 0 {
            return Err(Errno::EPERM);
        }
        self.seals |= mask;
        Ok(())
    }
}

impl Drop for FileObject {
    fn drop(&mut self) {
        if let Some(owner) = self.flock_owner {
            super::flock::release_owner(owner);
        }
    }
}

impl Deref for FileObject {
    type Target = dyn File;

    fn deref(&self) -> &Self::Target {
        &*self.file
    }
}

impl DerefMut for FileObject {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.file
    }
}

/// Per-open state of a dynamically registered character device.
///
/// `device` is the object returned by [`CharDevice::open`] (or the registered
/// node itself when the driver keeps no per-file state). The cached `ino` and
/// `mode` preserve the devtmpfs metadata for `fstat` after the path has been
/// dropped.
pub struct CharObject {
    pub device: Arc<dyn CharDevice>,
    pub ino: u64,
    pub mode: u32,
    /// Device major/minor numbers (`st_rdev`) for this node.
    pub rdev: u64,
    pub read: bool,
    pub write: bool,
    /// `O_NONBLOCK` is honoured by stream-like devices such as evdev.
    pub nonblock: bool,
    /// Stable inode lock key of the devtmpfs node, when known.
    pub flock_key: Option<CacheId>,
    /// Owner token of the open description's advisory `flock`.
    pub flock_owner: Option<u64>,
}

/// Object behind an open descriptor.
pub enum FdObject {
    /// The serial console, with the directions and `O_NONBLOCK` state.
    Console {
        read: bool,
        write: bool,
        nonblock: bool,
    },
    /// An open VFS file with its own offset.
    File(FileObject),
    /// Dynamic character device with per-open driver state.
    CharDevice(CharObject),
    /// Read end of an anonymous pipe or named FIFO.
    PipeRead(Arc<PipeReadEnd>),
    /// Write end of an anonymous pipe or named FIFO.
    PipeWrite(Arc<PipeWriteEnd>),
    /// Named FIFO opened `O_RDWR`: both ends of the same pipe.
    PipeDual(Arc<PipeDualEnd>),
    /// An epoll instance shared by every duplicate of this descriptor.
    Epoll(Arc<EpollState>),
    /// Eventfd counter shared by every duplicate of this descriptor.
    Eventfd(Arc<Eventfd>),
    /// Inotify watch table and event queue shared by every duplicate.
    Inotify(Arc<Inotify>),
    /// Signalfd mask shared by every duplicate of this descriptor.
    Signalfd(Arc<Signalfd>),
    /// Timerfd timer shared by every duplicate of this descriptor.
    Timerfd(Arc<Timerfd>),
    /// Master end of a pseudo-terminal.
    PtyMaster(PtyEnd),
    /// Slave end of a pseudo-terminal.
    PtySlave(PtyEnd),
    /// Socket UDP/TCP compartido por cada duplicado de este descriptor.
    Socket(Arc<NetSocket>),
    /// Filesystem context created by `fsopen(2)`.
    FsContext(FsContext),
    /// Detached mount created by `fsmount(2)` or `open_tree(2)`.
    Mount(MountFd),
    /// Mount namespace descriptor from `/proc/.../ns/mnt`.
    Namespace(NamespaceFd),
    /// DRM dma-buf descriptor exported through PRIME.
    DmaBuf(Arc<dyn DmaBufObject>),
}

impl Drop for FdObject {
    fn drop(&mut self) {
        let owner = match self {
            Self::CharDevice(object) => object.flock_owner.take(),
            Self::PipeRead(end) => end.take_flock_owner(),
            Self::PipeWrite(end) => end.take_flock_owner(),
            Self::PipeDual(end) => end.take_flock_owner(),
            _ => None,
        };
        if let Some(owner) = owner {
            super::flock::release_owner(owner);
        }
    }
}

/// Monotonic token identifying one lifetime of a descriptor slot.
static NEXT_SLOT_TOKEN: AtomicU32 = AtomicU32::new(1);

pub(super) fn next_slot_token() -> u32 {
    loop {
        let token = NEXT_SLOT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token != 0 {
            return token;
        }
    }
}

/// One descriptor table entry.
pub struct FdSlot {
    pub(super) object: Arc<SpinLock<FdObject>>,
    pub(super) cloexec: bool,
    /// Lifetime token for this descriptor number; epoll interests compare it
    /// to drop entries that refer to a closed and reused descriptor.
    pub(super) token: u32,
}

/// Heap footprint of one per-process descriptor table.
///
/// `Option<FdSlot>` has the same size as `FdSlot` (the `Arc` pointer provides
/// the null niche), so each table is `FD_MAX * 16` bytes on the heap.
const FD_TABLE_BYTES: usize = FD_MAX * core::mem::size_of::<Option<FdSlot>>();
const _: () = assert!(FD_TABLE_BYTES == 8 * 1024);

/// Static footprint of the slot-to-table index in BSS.
pub(crate) const FD_TABLE_STATIC_BYTES: usize =
    MAX_PROCESSES * core::mem::size_of::<Option<Box<FdTable>>>();
const _: () = assert!(FD_TABLE_STATIC_BYTES <= 4 * 1024);

impl FdSlot {
    pub(super) fn console(read: bool, write: bool) -> Self {
        Self {
            object: Arc::new(SpinLock::new(FdObject::Console {
                read,
                write,
                nonblock: false,
            })),
            cloexec: false,
            token: next_slot_token(),
        }
    }
}

pub(super) struct FdTable {
    pub(super) slots: [Option<FdSlot>; FD_MAX],
}

impl FdTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { None }; FD_MAX],
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }
}

/// Heap-backed descriptor tables, one nullable box per process slot.
pub(super) type FdTables = [Option<Box<FdTable>>; MAX_PROCESSES];

pub(super) static FD_TABLES: SpinLock<FdTables> = SpinLock::new([const { None }; MAX_PROCESSES]);

/// Slot used by the slot-less wrappers when no process table exists.
///
/// Threads share the descriptor table of their group leader, so this resolves
/// through [`crate::process::current_resource_slot`] first. The host tests
/// exercise the wrappers after [`crate::vfs::init`] without creating PID 1, and
/// early console users run before `process::init`; those fall back to the
/// running slot and finally to slot 0.
pub(super) fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Borrow `slot`'s descriptor table for mutation, allocating it on first use.
///
/// Out-of-range slots are `InvalidArgument`. A valid slot without a table yet
/// is equivalent to an empty table, so callers that install descriptors get a
/// fresh boxed table transparently.
pub(super) fn table_mut(tables: &mut FdTables, slot: usize) -> KernelResult<&mut FdTable> {
    let entry = tables.get_mut(slot).ok_or(KernelError::InvalidArgument)?;
    Ok(entry.get_or_insert_with(|| Box::new(FdTable::new())))
}

/// Borrow `slot`'s descriptor table for reading.
///
/// Out-of-range slots are `InvalidArgument`; a valid slot that never allocated
/// a table is reported as `Ok(None)`.
pub(super) fn table_ref(tables: &FdTables, slot: usize) -> KernelResult<Option<&FdTable>> {
    let entry = tables.get(slot).ok_or(KernelError::InvalidArgument)?;
    Ok(entry.as_deref())
}

pub(super) fn fd_index(fd: u64) -> KernelResult<usize> {
    let index = usize::try_from(fd).map_err(|_| KernelError::Abi(Errno::EBADF))?;
    if index >= FD_MAX {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    Ok(index)
}

/// Clone the object behind `fd` and release the table lock.
pub(super) fn fd_object(slot: usize, fd: u64) -> KernelResult<Arc<SpinLock<FdObject>>> {
    let index = fd_index(fd)?;
    let tables = FD_TABLES.lock();
    let table = table_ref(&tables, slot)?;
    table
        .and_then(|table| table.slots.get(index))
        .and_then(|entry| entry.as_ref())
        .map(|entry| Arc::clone(&entry.object))
        .ok_or(KernelError::Abi(Errno::EBADF))
}

/// Whether `fd_a` and `fd_b` name the same open-file description in `slot`.
///
/// Duplicates, `fork` copies and `SCM_RIGHTS` deliveries share the same
/// `Arc<SpinLock<FdObject>>`, so pointer equality matches Linux's
/// open-file-description comparison used by `kcmp(KCMP_FILE)`.
pub(crate) fn same_open_file(slot: usize, fd_a: u64, fd_b: u64) -> KernelResult<bool> {
    let first = fd_object(slot, fd_a)?;
    let second = fd_object(slot, fd_b)?;
    Ok(Arc::ptr_eq(&first, &second))
}

/// Lifetime token of the descriptor currently installed at `fd`.
pub(super) fn fd_slot_token(slot: usize, fd: u64) -> Option<u32> {
    let index = fd_index(fd).ok()?;
    let tables = FD_TABLES.lock();
    let table = table_ref(&tables, slot).ok()??;
    table.slots.get(index)?.as_ref().map(|entry| entry.token)
}

/// Install `object` in the lowest free descriptor of `slot`.
pub(super) fn fd_insert(slot: usize, object: FdObject, cloexec: bool) -> KernelResult<u64> {
    let mut tables = FD_TABLES.lock();
    let table = table_mut(&mut tables, slot)?;
    let Some(index) = table.slots.iter().position(Option::is_none) else {
        drop(tables);
        return Err(KernelError::Abi(Errno::EMFILE));
    };
    table.slots[index] = Some(FdSlot {
        object: Arc::new(SpinLock::new(object)),
        cloexec,
        token: next_slot_token(),
    });
    Ok(index as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::ops;

    const SLOT: usize = 0;

    #[test]
    fn table_holds_more_than_64_descriptors_and_reports_emfile() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        ops::fd_init(SLOT).unwrap();

        for expected in 3..FD_MAX as u64 {
            let fd = fd_insert(
                SLOT,
                FdObject::Console {
                    read: true,
                    write: false,
                    nonblock: false,
                },
                false,
            )
            .unwrap();
            assert_eq!(fd, expected);
        }
        assert!(fd_object(SLOT, 3).is_ok());
        assert!(fd_object(SLOT, FD_MAX as u64 - 1).is_ok());
        assert_eq!(
            fd_insert(
                SLOT,
                FdObject::Console {
                    read: true,
                    write: false,
                    nonblock: false,
                },
                false
            )
            .unwrap_err(),
            KernelError::Abi(Errno::EMFILE)
        );
        assert_eq!(
            fd_index(FD_MAX as u64).unwrap_err(),
            KernelError::Abi(Errno::EBADF)
        );

        ops::fd_close_all(SLOT);
        ops::fd_init(SLOT).unwrap();
    }
}
