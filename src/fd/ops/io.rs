//! File and stream I/O: read, write, positional I/O, seek and read-through.

use alloc::string::String;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::types::{Off, seek};
use kernel_core::console::Console;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{CacheId, FileType, InodeRef};

use crate::signals::SIGPIPE;

use super::super::table::{FdObject, FileObject, fd_object};
use super::meta::blocking_char_read;

/// Read length from which `read(2)`/`pread(2)` bypass the page cache.
///
/// Large streaming buffers are served by one batched `Inode::read` so they do
/// not churn the bounded cache with one-off pages; `mmap` and small reads keep
/// using the read-through cache with adaptive read-ahead windows.
pub const LARGE_READ_BYPASS: usize = 128 * 1024;

/// Pages needed by one small read buffer for adaptive read-ahead.
fn read_pages_for(count: usize) -> usize {
    let pages = count.div_ceil(crate::page_cache::PAGE);
    pages.clamp(1, crate::page_cache::READAHEAD_PAGES)
}

/// Read-ahead window used after a file shows a sequential small-read pattern.
const SEQUENTIAL_READAHEAD_PAGES: usize = 32;
/// Per-inode cursors tracked for sequential detection (LRU replacement).
const SEQUENTIAL_TRACKERS: usize = 64;

#[derive(Clone, Copy)]
struct SequentialCursor {
    id: CacheId,
    next_offset: u64,
    tick: u64,
    used: bool,
}

const EMPTY_CURSOR: SequentialCursor = SequentialCursor {
    id: (0, 0),
    next_offset: 0,
    tick: 0,
    used: false,
};

struct SequentialTable {
    cursors: [SequentialCursor; SEQUENTIAL_TRACKERS],
    tick: u64,
}

static SEQUENTIAL_READS: SpinLock<SequentialTable> = SpinLock::new(SequentialTable {
    cursors: [EMPTY_CURSOR; SEQUENTIAL_TRACKERS],
    tick: 0,
});

/// Return the read-ahead window for one small read and advance its cursor.
///
/// The first read of an inode (or a non-sequential offset) only fetches the
/// pages needed by the buffer, so random 4 KiB readers do not churn the cache.
/// Once an offset exactly follows the previous read of the same inode the
/// window expands to [`SEQUENTIAL_READAHEAD_PAGES`] so a 4 KiB stream turns
/// into one batched filesystem read per 128 KiB.
fn readahead_pages_for(id: CacheId, offset: u64, count: usize) -> usize {
    let next_offset = offset.saturating_add(count as u64);
    let mut table = SEQUENTIAL_READS.lock();
    table.tick = table.tick.wrapping_add(1);
    let tick = table.tick;
    let mut found = None;
    let mut free = None;
    let mut victim = 0usize;
    let mut victim_tick = u64::MAX;
    for (index, cursor) in table.cursors.iter().enumerate() {
        if cursor.used {
            if cursor.id == id {
                found = Some(index);
                break;
            }
            if cursor.tick < victim_tick {
                victim = index;
                victim_tick = cursor.tick;
            }
        } else if free.is_none() {
            free = Some(index);
        }
    }
    if let Some(index) = found {
        let cursor = &mut table.cursors[index];
        let sequential = cursor.next_offset == offset;
        cursor.next_offset = next_offset;
        cursor.tick = tick;
        if sequential {
            SEQUENTIAL_READAHEAD_PAGES
        } else {
            read_pages_for(count)
        }
    } else {
        let index = free.unwrap_or(victim);
        table.cursors[index] = SequentialCursor {
            id,
            next_offset,
            tick,
            used: true,
        };
        read_pages_for(count)
    }
}

/// Read regular file bytes through the page cache.
///
/// Only `min(buffer.len(), size - offset)` bytes are requested; pages beyond
/// EOF are never fetched. The global page cache fills aligned read-ahead
/// windows on a miss, limited to the pages needed by small buffers; mmap keeps
/// the full 512 KiB window while large `read` buffers take the direct path. EOF, partial reads and signed `off_t` bounds are preserved, and
/// errors from [`kernel_fs::vfs::Inode::read`] propagate unchanged.
fn read_paged(
    inode: &InodeRef,
    id: CacheId,
    offset: u64,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let size = inode.size();
    if offset >= size {
        return Ok(0);
    }
    let requested = u64::try_from(buffer.len()).map_err(|_| KernelError::InvalidArgument)?;
    let count = usize::try_from(core::cmp::min(size - offset, requested))
        .map_err(|_| KernelError::InvalidArgument)?;
    let count64 = u64::try_from(count).map_err(|_| KernelError::InvalidArgument)?;
    let end = offset
        .checked_add(count64)
        .ok_or(KernelError::InvalidArgument)?;
    if offset > i64::MAX as u64 || end > i64::MAX as u64 {
        return Err(KernelError::InvalidArgument);
    }
    if buffer.len() >= LARGE_READ_BYPASS {
        let destination = buffer
            .get_mut(..count)
            .ok_or(KernelError::InvalidArgument)?;
        let read = inode.read(offset, destination)?;
        if read > count {
            return Err(KernelError::Corrupted);
        }
        return Ok(read);
    }
    let readahead_pages = readahead_pages_for(id, offset, count);
    let mut done = 0usize;
    let mut position = offset;
    while done < count {
        let page_index = position / crate::page_cache::PAGE as u64;
        let within = (position % crate::page_cache::PAGE as u64) as usize;
        let take = core::cmp::min(crate::page_cache::PAGE - within, count - done);
        let page = crate::page_cache::read_page_limited(id, inode, page_index, readahead_pages)?;
        let source = page
            .as_slice()
            .get(within..within + take)
            .ok_or(KernelError::Corrupted)?;
        let destination = buffer
            .get_mut(done..done + take)
            .ok_or(KernelError::InvalidArgument)?;
        destination.copy_from_slice(source);
        done += take;
        position = position
            .checked_add(take as u64)
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(done)
}

/// Read bytes from an open [`FileObject`].
///
/// Regular files with a cache identity use the read-through page cache and
/// advance the file cursor by the returned count. Write-only descriptors, inodes without a cache id, directories,
/// symlinks and character/device inodes keep the generic
/// [`kernel_fs::vfs::File::read`] path.
fn read_file(file: &mut FileObject, buffer: &mut [u8]) -> KernelResult<usize> {
    if file.access_flags() & 0o3 == 0o1 {
        return file.read(buffer);
    }
    let inode = Arc::clone(file.inode());
    if inode.file_type() == FileType::File
        && let Some(id) = inode.cache_id()
    {
        let offset = file.offset();
        let length = u64::try_from(buffer.len()).map_err(|_| KernelError::InvalidArgument)?;
        let end = offset.checked_add(length);
        if offset <= i64::MAX as u64 && end.is_some_and(|end| end <= i64::MAX as u64) {
            let read = read_paged(&inode, id, offset, buffer)?;
            if read > 0 {
                let next = offset
                    .checked_add(read as u64)
                    .ok_or(KernelError::InvalidArgument)?;
                let next_off = i64::try_from(next).map_err(|_| KernelError::InvalidArgument)?;
                file.seek(Off::new(next_off), seek::SET)?;
            }
            return Ok(read);
        }
    }
    file.read(buffer)
}

/// Read from `fd` respecting the console direction flags.
///
/// Pipes are tried once: `WouldBlock` means the buffer is empty and a writer
/// still exists. The syscall layer turns that into `EAGAIN` or a blocking
/// [`crate::process::Pending::PipeRead`]; non-syscall callers that cannot sleep
/// see `EAGAIN`.
pub fn fd_read(slot: usize, fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::Console {
            read: true,
            nonblock,
            ..
        } => {
            let nonblock = *nonblock;
            match crate::syscall::console_read(buffer) {
                Err(KernelError::WouldBlock) if nonblock => Err(KernelError::Abi(Errno::EAGAIN)),
                result => result,
            }
        }
        FdObject::Console { .. } => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            read_file(file, buffer)
        }
        FdObject::CharDevice(object) => {
            if !object.read {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let device = Arc::clone(&object.device);
            let nonblock = object.nonblock;
            drop(entry);
            if device.is_tty() {
                return match crate::syscall::console_read(buffer) {
                    Ok(read) => Ok(read),
                    Err(KernelError::WouldBlock) if nonblock => {
                        Err(KernelError::Abi(Errno::EAGAIN))
                    }
                    Err(error) => Err(error),
                };
            }
            if nonblock {
                device.read(0, buffer)
            } else {
                blocking_char_read(device.as_ref(), buffer)
            }
        }
        FdObject::PipeRead(end) => {
            let end = Arc::clone(end);
            drop(entry);
            end.read(buffer)
        }
        FdObject::PipeDual(end) => {
            let end = end.clone_read();
            drop(entry);
            end.read(buffer)
        }
        FdObject::PipeWrite(_) => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::Epoll(_) | FdObject::Namespace(_) => Err(KernelError::Abi(Errno::EINVAL)),
        FdObject::Eventfd(eventfd) => {
            let eventfd = Arc::clone(eventfd);
            drop(entry);
            eventfd.read(buffer)
        }
        FdObject::Inotify(inotify) => {
            let inotify = Arc::clone(inotify);
            drop(entry);
            inotify.read(buffer)
        }
        FdObject::Signalfd(signalfd) => {
            let signalfd = Arc::clone(signalfd);
            drop(entry);
            signalfd.read(slot, buffer)
        }
        FdObject::Timerfd(timerfd) => {
            let timerfd = Arc::clone(timerfd);
            drop(entry);
            timerfd.read(buffer)
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.read(buffer),
        FdObject::Socket(socket) => {
            let socket = Arc::clone(socket);
            drop(entry);
            socket.read(buffer)
        }
        FdObject::FsContext(_) | FdObject::Mount(_) | FdObject::DmaBuf(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
    }
}

/// Read from `fd` at an explicit offset without moving the descriptor cursor.
///
/// Only regular files support positional reads. Regular files with a cache id
/// use the same page-cache path as [`read_file`]. Console and pipe descriptors
/// are streams and report `ESPIPE`;
/// epoll descriptors are not readable files and report `EINVAL`. Invalid slots
/// and closed descriptors keep the errors from [`fd_object`], so a missing
/// descriptor stays `EBADF`.
pub fn fd_pread(slot: usize, fd: u64, buffer: &mut [u8], offset: u64) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let inode = file.inode();
            if inode.file_type() == FileType::File
                && let Some(id) = inode.cache_id()
            {
                return read_paged(inode, id, offset, buffer);
            }
            inode.read(offset, buffer)
        }
        FdObject::CharDevice(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Console { .. }
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Epoll(_)
        | FdObject::FsContext(_)
        | FdObject::Mount(_)
        | FdObject::Namespace(_)
        | FdObject::DmaBuf(_) => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Write to `fd` at an explicit offset without moving the descriptor cursor.
///
/// Only regular files support positional writes. Console, pipe and other
/// stream descriptors report `ESPIPE`; epoll and mount objects report
/// `EINVAL`; invalid slots and closed descriptors keep the errors from
/// [`fd_object`]. The caller must hold a writable descriptor or the request
/// fails with `EBADF`.
pub fn fd_pwrite(slot: usize, fd: u64, data: &[u8], offset: u64) -> KernelResult<usize> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => {
            if file.path_only() || file.access_flags() == 0 {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            if file.seals() & super::super::table::F_SEAL_WRITE != 0 {
                return Err(KernelError::Abi(Errno::EPERM));
            }
            let path = file.path().map(String::from);
            let inode = Arc::clone(file.inode());
            let result = file.inode().write(offset, data);
            drop(entry);
            if let Ok(written) = &result
                && *written > 0
                && let Some(path) = path
            {
                let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
                super::super::inotify::notify_modify_inode(&path, identity);
            }
            result
        }
        FdObject::CharDevice(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Console { .. }
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::Epoll(_)
        | FdObject::FsContext(_)
        | FdObject::Mount(_)
        | FdObject::Namespace(_)
        | FdObject::DmaBuf(_) => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Deliver `SIGPIPE` after a pipe write failed with `EPIPE`.
fn pipe_write_result(result: KernelResult<usize>) -> KernelResult<usize> {
    if matches!(result, Err(KernelError::Abi(Errno::EPIPE))) {
        let pid = crate::process::current_pid();
        if let Ok(pid) = i64::try_from(pid) {
            let _ = crate::process::send_signal(pid, SIGPIPE);
        }
    }
    result
}

/// Write to `fd` respecting the console direction flags.
///
/// A pipe write that fails with `EPIPE` also queues `SIGPIPE` for the current
/// process, as Linux does. The signal is queued after the pipe lock is released
/// and delivered by the syscall-exit hook.
pub fn fd_write(slot: usize, fd: u64, data: &[u8]) -> KernelResult<usize> {
    // Enforce RLIMIT_FSIZE for regular files before taking the object lock.
    // lseek fails with ESPIPE on pipes/char devices and EBADF for O_PATH, so
    // only seekable regular-file descriptors receive a position.
    let fsize = crate::process::rlimit_cur_for_slot(slot, crate::process::RLIMIT_FSIZE as usize);
    let position = if fsize == u64::MAX {
        None
    } else {
        crate::vfs::fd_lseek(slot, fd, 0, kernel_abi::types::seek::CUR).ok()
    };
    let mut allowed = data.len();
    if fsize != u64::MAX
        && let Some(position) = position
    {
        let remaining = fsize.saturating_sub(position);
        if (data.len() as u64) > remaining {
            allowed = usize::try_from(remaining).unwrap_or(0);
        }
    }
    if allowed == 0 && !data.is_empty() {
        let pid = crate::process::current_pid();
        if let Ok(pid) = i64::try_from(pid) {
            let _ = crate::process::send_signal(pid, 25);
        }
        return Err(KernelError::Abi(Errno::EFBIG));
    }
    let full_len = data.len();
    let data = &data[..allowed];
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    // Regular-file writes emit `IN_MODIFY` after the data was accepted. The
    // path is cloned before the object lock is released so the notification
    // runs outside the descriptor state.
    if let FdObject::File(file) = &mut *entry {
        if file.path_only() || file.access_flags() == 0 {
            return Err(KernelError::Abi(Errno::EBADF));
        }
        if file.seals() & super::super::table::F_SEAL_WRITE != 0 {
            return Err(KernelError::Abi(Errno::EPERM));
        }
        let path = file.path().map(String::from);
        let inode = Arc::clone(file.inode());
        let result = file.write(data);
        drop(entry);
        if allowed < full_len {
            let pid = crate::process::current_pid();
            if let Ok(pid) = i64::try_from(pid) {
                let _ = crate::process::send_signal(pid, 25);
            }
        }
        if let Ok(written) = &result
            && *written > 0
            && let Some(path) = path
        {
            let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
            super::super::inotify::notify_modify_inode(&path, identity);
        }
        return result;
    }
    match &mut *entry {
        FdObject::Console { write: true, .. } => {
            crate::console::EARLY_CONSOLE.write(data);
            Ok(data.len())
        }
        FdObject::Console { .. } => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            if file.seals() & super::super::table::F_SEAL_WRITE != 0 {
                return Err(KernelError::Abi(Errno::EPERM));
            }
            file.write(data)
        }
        FdObject::CharDevice(object) => {
            if !object.write {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            let device = Arc::clone(&object.device);
            drop(entry);
            device.write(0, data)
        }
        FdObject::PipeWrite(end) => {
            let end = Arc::clone(end);
            drop(entry);
            pipe_write_result(end.write(data))
        }
        FdObject::PipeDual(end) => {
            let end = end.clone_write();
            drop(entry);
            pipe_write_result(end.write(data))
        }
        FdObject::PipeRead(_) => Err(KernelError::Abi(Errno::EBADF)),
        FdObject::Epoll(_) | FdObject::Namespace(_) => Err(KernelError::Abi(Errno::EINVAL)),
        FdObject::Eventfd(eventfd) => {
            let eventfd = Arc::clone(eventfd);
            drop(entry);
            eventfd.write(data)
        }
        FdObject::Inotify(_) | FdObject::Signalfd(_) | FdObject::Timerfd(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => end.write(data),
        FdObject::Socket(socket) => {
            let socket = Arc::clone(socket);
            drop(entry);
            socket.write(data)
        }
        FdObject::FsContext(_) | FdObject::Mount(_) | FdObject::DmaBuf(_) => {
            Err(KernelError::Abi(Errno::EINVAL))
        }
    }
}

/// Reposition a file descriptor. Console, pipe and PTY descriptors report
/// `ESPIPE`.
pub fn fd_lseek(slot: usize, fd: u64, offset: i64, whence: i32) -> KernelResult<u64> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::Console { .. }
        | FdObject::CharDevice(_)
        | FdObject::PipeRead(_)
        | FdObject::PipeWrite(_)
        | FdObject::PipeDual(_)
        | FdObject::Epoll(_)
        | FdObject::Eventfd(_)
        | FdObject::Inotify(_)
        | FdObject::Signalfd(_)
        | FdObject::Timerfd(_)
        | FdObject::PtyMaster(_)
        | FdObject::PtySlave(_)
        | FdObject::Socket(_)
        | FdObject::FsContext(_)
        | FdObject::Mount(_)
        | FdObject::Namespace(_) => Err(KernelError::Abi(Errno::ESPIPE)),
        FdObject::DmaBuf(object) => match whence {
            // Linux dma-buf supports only a zero-offset cursor and SEEK_END
            // reporting the buffer size (Mesa kms_swrast queries it).
            0 if offset == 0 => Ok(0),
            1 if offset == 0 => Ok(0),
            2 if offset == 0 => Ok(object.size()),
            _ => Err(KernelError::Abi(Errno::EINVAL)),
        },
        FdObject::File(file) => {
            if file.path_only() {
                return Err(KernelError::Abi(Errno::EBADF));
            }
            file.seek(Off::new(offset), whence)
        }
    }
}
