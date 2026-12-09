//! Anonymous pipes: a shared 4 KiB buffer, read/write ends and wake-ups.
//!
//! A [`Pipe`] is shared by every duplicate of its two ends. `readers` and
//! `writers` count the live end objects, not the descriptors: `dup`, `dup2`,
//! `dup3` and `fork` clone the same `Arc<PipeReadEnd>`/`Arc<PipeWriteEnd>`, and
//! the counters drop only when the last `Arc` of an end disappears. Closing an
//! end wakes the peers blocked on the other side.
//!
//! The pipe state lock is strictly below `PROCESSES` and above the pending
//! table in the kernel lock order. `Drop` therefore releases the pipe state
//! lock before calling [`wake_pipe_waiters`](crate::process::wake_pipe_waiters),
//! and read/write do the same before marking waiters runnable.
//!
//! The non-blocking flag belongs to the open end (the equivalent of an open
//! file description): duplicates share it, matching Linux.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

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
        let read = Arc::new(PipeReadEnd {
            pipe: Arc::clone(&pipe),
            nonblock: AtomicBool::new(nonblock),
        });
        let write = Arc::new(PipeWriteEnd {
            pipe,
            nonblock: AtomicBool::new(nonblock),
        });
        (read, write)
    }

    /// Adjunta un extremo de lectura nuevo a un pipe existente.
    ///
    /// Incrementa el contador de lectores antes de que el extremo sea visible.
    /// `O_NONBLOCK` pertenece a la apertura nueva, así que dos `open` del mismo
    /// FIFO conservan banderas independientes. El contador se satura sólo para
    /// evitar un desbordamiento teórico de `usize`; el `Drop` correspondiente
    /// lo equilibra igualmente.
    pub(crate) fn attach_read(pipe: Arc<Pipe>, nonblock: bool) -> Arc<PipeReadEnd> {
        {
            let mut state = pipe.state.lock();
            state.readers = state.readers.saturating_add(1);
        }
        Arc::new(PipeReadEnd {
            pipe,
            nonblock: AtomicBool::new(nonblock),
        })
    }

    /// Adjunta un extremo de escritura nuevo a un pipe existente.
    ///
    /// Las reglas de contador y banderas son las de
    /// [`attach_read`](Self::attach_read).
    pub(crate) fn attach_write(pipe: Arc<Pipe>, nonblock: bool) -> Arc<PipeWriteEnd> {
        {
            let mut state = pipe.state.lock();
            state.writers = state.writers.saturating_add(1);
        }
        Arc::new(PipeWriteEnd {
            pipe,
            nonblock: AtomicBool::new(nonblock),
        })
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

/// Read end of an anonymous pipe.
#[derive(Debug)]
pub struct PipeReadEnd {
    pipe: Arc<Pipe>,
    nonblock: AtomicBool,
}

/// Write end of an anonymous pipe.
#[derive(Debug)]
pub struct PipeWriteEnd {
    pipe: Arc<Pipe>,
    nonblock: AtomicBool,
}

impl PipeReadEnd {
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
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.pipe.state.lock();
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
}

impl PipeWriteEnd {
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
        let mut state = self.pipe.state.lock();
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
