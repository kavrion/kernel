//! Anonymous pipes: a shared 4 KiB buffer, read/write ends and wake-ups.
//!
//! A [`Pipe`] is shared by every duplicate of its two ends. `readers` and
//! `writers` count the live end objects, not the descriptors: `dup`, `dup2`,
//! `dup3` and `fork` clone the same `Arc<PipeReadEnd>`/`Arc<PipeWriteEnd>`, and
//! the counters drop only when the last `Arc` of an end disappears. Closing an
//! end wakes the peers blocked on the other side.
//!
//! A named FIFO opened with `O_RDWR` owns a [`PipeDualEnd`], a single open
//! file description that is both a reader and a writer of the same pipe. It
//! holds one reference to each end, so closing every other descriptor can
//! never make it observe EOF or `EPIPE` while the dual descriptor stays open.
//!
//! The pipe state lock is strictly below `PROCESSES` and above the pending
//! table in the kernel lock order. `Drop` therefore releases the pipe state
//! lock before calling [`wake_pipe_waiters`](crate::process::wake_pipe_waiters),
//! and read/write do the same before marking waiters runnable.
//!
//! The non-blocking flag belongs to the open end (the equivalent of an open
//! file description): duplicates share it, matching Linux. Named FIFO ends
//! also carry the inode lock key (`flock_key`) and the open-description lock
//! owner; the descriptor object releases the owner when the last duplicate
//! closes.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::CacheId;

use crate::process::PipeWaiter;
use crate::process::wake_pipe_waiters;

/// Capacity of the pipe buffer in bytes.
pub const PIPE_CAPACITY: usize = 4096;

/// Shared pipe state.
pub struct Pipe {
    state: SpinLock<PipeState>,
}

struct PipeState {
    buffer: VecDeque<u8>,
    readers: usize,
    writers: usize,
    closed: bool,
}

impl Pipe {
    /// Create a pipe with one read end and one write end.
    pub(crate) fn create(nonblock: bool) -> (Arc<PipeReadEnd>, Arc<PipeWriteEnd>) {
        let pipe = Arc::new(Self {
            state: SpinLock::new(PipeState {
                buffer: VecDeque::with_capacity(PIPE_CAPACITY),
                readers: 1,
                writers: 1,
                closed: false,
            }),
        });
        let read = Arc::new(PipeReadEnd::new(Arc::clone(&pipe), nonblock, None));
        let write = Arc::new(PipeWriteEnd::new(pipe, nonblock, None));
        (read, write)
    }

    /// Attach a plain read end in host tests.
    ///
    /// Increments the reader counter before the end becomes visible;
    /// `O_NONBLOCK` belongs to the new open end. The counter saturates only to
    /// avoid a theoretical `usize` overflow and the matching `Drop` balances
    /// the increment.
    #[cfg(test)]
    pub(crate) fn attach_read(pipe: Arc<Pipe>, nonblock: bool) -> Arc<PipeReadEnd> {
        Self::attach_read_key(pipe, nonblock, None)
    }

    /// Attach a named-FIFO read end carrying its inode lock key.
    pub(crate) fn attach_read_fifo(
        pipe: Arc<Pipe>,
        nonblock: bool,
        key: CacheId,
    ) -> Arc<PipeReadEnd> {
        Self::attach_read_key(pipe, nonblock, Some(key))
    }

    fn attach_read_key(
        pipe: Arc<Pipe>,
        nonblock: bool,
        flock_key: Option<CacheId>,
    ) -> Arc<PipeReadEnd> {
        {
            let mut state = pipe.state.lock();
            state.readers = state.readers.saturating_add(1);
        }
        Arc::new(PipeReadEnd::new(pipe, nonblock, flock_key))
    }

    /// Attach a plain write end in host tests.
    ///
    /// Counter and flag rules match [`attach_read`](Self::attach_read).
    #[cfg(test)]
    pub(crate) fn attach_write(pipe: Arc<Pipe>, nonblock: bool) -> Arc<PipeWriteEnd> {
        Self::attach_write_key(pipe, nonblock, None)
    }

    /// Attach a named-FIFO write end carrying its inode lock key.
    pub(crate) fn attach_write_fifo(
        pipe: Arc<Pipe>,
        nonblock: bool,
        key: CacheId,
    ) -> Arc<PipeWriteEnd> {
        Self::attach_write_key(pipe, nonblock, Some(key))
    }

    fn attach_write_key(
        pipe: Arc<Pipe>,
        nonblock: bool,
        flock_key: Option<CacheId>,
    ) -> Arc<PipeWriteEnd> {
        {
            let mut state = pipe.state.lock();
            state.writers = state.writers.saturating_add(1);
        }
        Arc::new(PipeWriteEnd::new(pipe, nonblock, flock_key))
    }

    /// Attach a named-FIFO dual (`O_RDWR`) end to an existing pipe.
    ///
    /// Both counters are incremented before the object is visible, so the
    /// descriptor is a reader and a writer simultaneously from creation.
    pub(crate) fn attach_dual_fifo(
        pipe: Arc<Pipe>,
        nonblock: bool,
        key: CacheId,
    ) -> Arc<PipeDualEnd> {
        let read = Self::attach_read_key(Arc::clone(&pipe), nonblock, Some(key));
        let write = Self::attach_write_key(pipe, nonblock, Some(key));
        Arc::new(PipeDualEnd { read, write })
    }

    /// Number of live read ends (descriptors including duplicates).
    #[cfg(test)]
    pub(crate) fn readers(&self) -> usize {
        self.state.lock().readers
    }

    /// Number of live write ends (descriptors including duplicates).
    #[cfg(test)]
    pub(crate) fn writers(&self) -> usize {
        self.state.lock().writers
    }

    /// Bytes currently buffered.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        self.state.lock().buffer.len()
    }

    /// True once both end counters reached zero.
    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    /// `(readable, hangup)` readiness of the read side.
    ///
    /// A non-empty buffer is readable; an empty buffer whose writers are all
    /// gone is a readable EOF (`read` returns 0) and reports `POLLHUP`.
    pub(crate) fn poll_read(&self) -> (bool, bool) {
        let state = self.state.lock();
        (
            !state.buffer.is_empty() || state.writers == 0,
            state.writers == 0,
        )
    }

    /// `(writable, error)` readiness of the write side.
    ///
    /// Free space with a live reader is writable. Without readers the write
    /// fails with `EPIPE`, so callers see `POLLERR|POLLHUP` instead.
    pub(crate) fn poll_write(&self) -> (bool, bool) {
        let state = self.state.lock();
        (
            state.readers > 0 && state.buffer.len() < PIPE_CAPACITY,
            state.readers == 0,
        )
    }

    /// Shared non-blocking read of the pipe buffer.
    fn read_into(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.buffer.is_empty() {
            if state.writers == 0 {
                return Ok(0);
            }
            return Err(KernelError::WouldBlock);
        }
        let count = buffer.len().min(state.buffer.len());
        for (destination, byte) in buffer[..count].iter_mut().zip(state.buffer.drain(..count)) {
            *destination = byte;
        }
        Ok(count)
    }

    /// Shared non-blocking write into the pipe buffer.
    fn write_from(&self, data: &[u8]) -> KernelResult<usize> {
        let mut state = self.state.lock();
        if data.is_empty() {
            return Ok(0);
        }
        if state.readers == 0 {
            return Err(KernelError::Abi(Errno::EPIPE));
        }
        if state.buffer.len() == PIPE_CAPACITY {
            return Err(KernelError::WouldBlock);
        }
        let count = data.len().min(PIPE_CAPACITY - state.buffer.len());
        state.buffer.extend(data[..count].iter().copied());
        Ok(count)
    }
}

impl core::fmt::Debug for Pipe {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state = self.state.lock();
        formatter
            .debug_struct("Pipe")
            .field("buffered", &state.buffer.len())
            .field("readers", &state.readers)
            .field("writers", &state.writers)
            .field("closed", &state.closed)
            .finish()
    }
}

/// Read end of an anonymous pipe or named FIFO.
#[derive(Debug)]
pub struct PipeReadEnd {
    pipe: Arc<Pipe>,
    nonblock: AtomicBool,
    flock_key: Option<CacheId>,
    flock_owner: AtomicU64,
}

/// Write end of an anonymous pipe or named FIFO.
#[derive(Debug)]
pub struct PipeWriteEnd {
    pipe: Arc<Pipe>,
    nonblock: AtomicBool,
    flock_key: Option<CacheId>,
    flock_owner: AtomicU64,
}

/// Dual end of a named FIFO opened with `O_RDWR`.
///
/// The object owns one read end and one write end of the same pipe, so the
/// pipe counters keep both directions alive for as long as the descriptor
/// exists. `dup`/`fork` share the same `Arc<PipeDualEnd>` through the
/// descriptor slot object.
#[derive(Debug)]
pub struct PipeDualEnd {
    read: Arc<PipeReadEnd>,
    write: Arc<PipeWriteEnd>,
}

impl PipeReadEnd {
    fn new(pipe: Arc<Pipe>, nonblock: bool, flock_key: Option<CacheId>) -> Self {
        Self {
            pipe,
            nonblock: AtomicBool::new(nonblock),
            flock_key,
            flock_owner: AtomicU64::new(0),
        }
    }

    /// Shared pipe behind this end.
    pub(crate) fn pipe_arc(&self) -> &Arc<Pipe> {
        &self.pipe
    }

    /// Whether `O_NONBLOCK` was requested on this open end.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open end.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Stable inode lock key of a named FIFO end, if any.
    pub(crate) fn flock_key(&self) -> Option<CacheId> {
        self.flock_key
    }

    /// Lazily allocate the open-file-description lock owner token.
    pub(crate) fn ensure_flock_owner(&self) -> u64 {
        ensure_owner(&self.flock_owner)
    }

    /// Detach and return the lock owner token when it exists.
    pub(crate) fn take_flock_owner(&self) -> Option<u64> {
        let owner = self.flock_owner.swap(0, Ordering::Relaxed);
        (owner != 0).then_some(owner)
    }

    /// `(readable, hangup)` readiness of this read end.
    pub(crate) fn poll_read(&self) -> (bool, bool) {
        self.pipe.poll_read()
    }

    /// Try to read up to `buffer.len()` bytes without sleeping.
    ///
    /// Returns the bytes copied, `Ok(0)` at EOF (no writers left) or
    /// [`KernelError::WouldBlock`] when the buffer is empty but a writer still
    /// exists. The caller decides between `EAGAIN` and a [`Pending`] block;
    /// `fd_read` callers that cannot sleep map it to `EAGAIN`.
    ///
    /// [`Pending`]: crate::process::Pending
    pub(crate) fn read(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        let read = self.read_without_wake(buffer);
        if matches!(read, Ok(count) if count > 0) {
            // Freeing space may let a blocked writer make progress.
            wake_pipe_waiters(&self.pipe, PipeWaiter::Write);
        }
        read
    }

    /// Like [`read`](Self::read) but never calls the scheduler wake helper.
    ///
    /// The pending-completion path already holds `PROCESSES`; it uses this to
    /// avoid taking the process lock recursively and wake waiters through the
    /// process module's locked helper instead.
    pub(crate) fn read_without_wake(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        self.pipe.read_into(buffer)
    }
}

impl PipeWriteEnd {
    fn new(pipe: Arc<Pipe>, nonblock: bool, flock_key: Option<CacheId>) -> Self {
        Self {
            pipe,
            nonblock: AtomicBool::new(nonblock),
            flock_key,
            flock_owner: AtomicU64::new(0),
        }
    }

    /// Shared pipe behind this end.
    pub(crate) fn pipe_arc(&self) -> &Arc<Pipe> {
        &self.pipe
    }

    /// Whether `O_NONBLOCK` was requested on this open end.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open end.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Stable inode lock key of a named FIFO end, if any.
    pub(crate) fn flock_key(&self) -> Option<CacheId> {
        self.flock_key
    }

    /// Lazily allocate the open-file-description lock owner token.
    pub(crate) fn ensure_flock_owner(&self) -> u64 {
        ensure_owner(&self.flock_owner)
    }

    /// Detach and return the lock owner token when it exists.
    pub(crate) fn take_flock_owner(&self) -> Option<u64> {
        let owner = self.flock_owner.swap(0, Ordering::Relaxed);
        (owner != 0).then_some(owner)
    }

    /// `(writable, error)` readiness of this write end.
    pub(crate) fn poll_write(&self) -> (bool, bool) {
        self.pipe.poll_write()
    }

    /// Try to write `data` without sleeping.
    ///
    /// Returns the bytes copied (a short write when the buffer fills),
    /// [`KernelError::WouldBlock`] when the buffer is full and readers still
    /// exist, or `EPIPE` when every read end is closed. The caller owns the
    /// `SIGPIPE` delivery so it can run without the pipe lock and, in the
    /// scheduler completion path, under the process table lock.
    pub(crate) fn write(&self, data: &[u8]) -> KernelResult<usize> {
        let written = self.write_without_wake(data);
        if matches!(written, Ok(count) if count > 0) {
            // New data may let a blocked reader make progress.
            wake_pipe_waiters(&self.pipe, PipeWaiter::Read);
        }
        written
    }

    /// Like [`write`](Self::write) but never calls the scheduler wake helper.
    ///
    /// See [`PipeReadEnd::read_without_wake`] for the lock-order reason.
    pub(crate) fn write_without_wake(&self, data: &[u8]) -> KernelResult<usize> {
        self.pipe.write_from(data)
    }
}

impl PipeDualEnd {
    /// Clone the read side for `fd_read`/`fd_pipe_read`.
    pub(crate) fn clone_read(&self) -> Arc<PipeReadEnd> {
        Arc::clone(&self.read)
    }

    /// Clone the write side for `fd_write`/`fd_pipe_write`.
    pub(crate) fn clone_write(&self) -> Arc<PipeWriteEnd> {
        Arc::clone(&self.write)
    }

    /// Whether `O_NONBLOCK` applies to this open description.
    pub fn nonblock(&self) -> bool {
        self.read.nonblock()
    }

    /// Update `O_NONBLOCK` on both directions of the open description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.read.set_nonblock(nonblock);
        self.write.set_nonblock(nonblock);
    }

    /// Stable inode lock key of the FIFO.
    pub(crate) fn flock_key(&self) -> Option<CacheId> {
        self.read.flock_key()
    }

    /// Lazily allocate the open-file-description lock owner token.
    pub(crate) fn ensure_flock_owner(&self) -> u64 {
        self.read.ensure_flock_owner()
    }

    /// Detach and return the lock owner token when it exists.
    pub(crate) fn take_flock_owner(&self) -> Option<u64> {
        self.read.take_flock_owner()
    }

    /// `(readable, hangup)` readiness of the read side.
    pub(crate) fn poll_read(&self) -> (bool, bool) {
        self.read.poll_read()
    }

    /// `(writable, error)` readiness of the write side.
    pub(crate) fn poll_write(&self) -> (bool, bool) {
        self.write.poll_write()
    }
}

fn ensure_owner(cell: &AtomicU64) -> u64 {
    let current = cell.load(Ordering::Relaxed);
    if current != 0 {
        return current;
    }
    let fresh = super::flock::new_owner();
    match cell.compare_exchange(0, fresh, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => fresh,
        Err(existing) => existing,
    }
}

impl Drop for PipeReadEnd {
    fn drop(&mut self) {
        let last = {
            let mut state = self.pipe.state.lock();
            state.readers = state.readers.saturating_sub(1);
            if state.readers == 0 && state.writers == 0 {
                state.closed = true;
            }
            state.readers == 0
        };
        if last {
            // Writers only see EPIPE; wake them so completion can report it.
            wake_pipe_waiters(&self.pipe, PipeWaiter::Write);
        }
    }
}

impl Drop for PipeWriteEnd {
    fn drop(&mut self) {
        let last = {
            let mut state = self.pipe.state.lock();
            state.writers = state.writers.saturating_sub(1);
            if state.readers == 0 && state.writers == 0 {
                state.closed = true;
            }
            state.writers == 0
        };
        if last {
            // Readers see EOF once the buffer is drained.
            wake_pipe_waiters(&self.pipe, PipeWaiter::Read);
        }
    }
}
