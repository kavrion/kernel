//! Slot-less descriptor wrappers resolving the running process slot.

use alloc::sync::Arc;

use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelResult;

use crate::vfs::Metadata;

use super::dup::{fd_dup, fd_dup_min, fd_dup2, fd_dup3};
use super::eventfd::Eventfd;
use super::ops::{
    fd_access, fd_close, fd_get_cloexec, fd_getdents, fd_getdents_classic, fd_is_console,
    fd_is_open, fd_is_tty, fd_lseek, fd_open, fd_pipe, fd_pipe_read, fd_pipe_write, fd_pread,
    fd_pwrite, fd_read, fd_set_cloexec, fd_set_status_flags, fd_stat, fd_status_flags, fd_write,
};
use super::pipe::{PipeReadEnd, PipeWriteEnd};
use super::signalfd::Signalfd;
use super::table::active_slot;
use super::timerfd::Timerfd;

/// Slot-less [`fd_open`] using the running process.
pub fn open(path: &str, flags: OpenFlags, mode: Mode) -> KernelResult<u64> {
    fd_open(active_slot(), path, flags, mode)
}

/// Slot-less [`fd_pipe`] using the running process.
pub fn pipe(nonblock: bool, cloexec: bool) -> KernelResult<(u64, u64)> {
    fd_pipe(active_slot(), nonblock, cloexec)
}

/// Slot-less [`fd_close`] using the running process.
pub fn close(fd: u64) -> KernelResult<()> {
    fd_close(active_slot(), fd)
}

/// Slot-less [`fd_is_open`] using the running process.
pub fn is_open(fd: u64) -> bool {
    fd_is_open(active_slot(), fd)
}

/// Slot-less [`fd_read`] using the running process.
pub fn read(fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    fd_read(active_slot(), fd, buffer)
}

/// Slot-less [`fd_pread`] using the running process.
pub fn pread(fd: u64, buffer: &mut [u8], offset: u64) -> KernelResult<usize> {
    fd_pread(active_slot(), fd, buffer, offset)
}

/// Slot-less [`fd_pwrite`] using the running process.
pub fn pwrite(fd: u64, data: &[u8], offset: u64) -> KernelResult<usize> {
    fd_pwrite(active_slot(), fd, data, offset)
}

/// Slot-less [`fd_write`] using the running process.
pub fn write(fd: u64, data: &[u8]) -> KernelResult<usize> {
    fd_write(active_slot(), fd, data)
}

/// Slot-less [`fd_lseek`] using the running process.
pub fn lseek(fd: u64, offset: i64, whence: i32) -> KernelResult<u64> {
    fd_lseek(active_slot(), fd, offset, whence)
}

/// Slot-less [`fd_getdents`] using the running process.
pub fn getdents64(fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    fd_getdents(active_slot(), fd, buffer)
}

/// Slot-less [`fd_getdents_classic`] using the running process.
pub fn getdents(fd: u64, buffer: &mut [u8]) -> KernelResult<usize> {
    fd_getdents_classic(active_slot(), fd, buffer)
}

/// Slot-less [`fd_stat`] using the running process.
pub fn stat_fd(fd: u64) -> KernelResult<Metadata> {
    fd_stat(active_slot(), fd)
}

/// Slot-less [`fd_dup`] using the running process.
pub fn dup(fd: u64) -> KernelResult<u64> {
    fd_dup(active_slot(), fd, 0)
}

/// Slot-less `dup` for `fcntl(F_DUPFD)`.
pub fn dup_min(fd: u64, min: u64, cloexec: bool) -> KernelResult<u64> {
    fd_dup_min(active_slot(), fd, min, cloexec)
}

/// Slot-less [`fd_dup2`] using the running process.
pub fn dup2(old: u64, new: u64) -> KernelResult<u64> {
    fd_dup2(active_slot(), old, new)
}

/// Slot-less [`fd_dup3`] using the running process.
pub fn dup3(old: u64, new: u64, cloexec: bool) -> KernelResult<u64> {
    fd_dup3(active_slot(), old, new, cloexec)
}

/// Slot-less [`fd_get_cloexec`] using the running process.
pub fn get_cloexec(fd: u64) -> KernelResult<bool> {
    fd_get_cloexec(active_slot(), fd)
}

/// Slot-less [`fd_set_cloexec`] using the running process.
pub fn set_cloexec(fd: u64, cloexec: bool) -> KernelResult<()> {
    fd_set_cloexec(active_slot(), fd, cloexec)
}

/// Slot-less [`fd_status_flags`] using the running process.
pub fn status_flags(fd: u64) -> KernelResult<u32> {
    fd_status_flags(active_slot(), fd)
}

/// Slot-less [`fd_set_status_flags`] using the running process.
pub fn set_status_flags(fd: u64, flags: u32) -> KernelResult<()> {
    fd_set_status_flags(active_slot(), fd, flags)
}

/// Slot-less [`fd_is_console`] using the running process.
pub fn is_console(fd: u64) -> Option<bool> {
    fd_is_console(active_slot(), fd)
}

/// Slot-less [`fd_is_tty`] using the running process.
pub fn is_tty(fd: u64) -> Option<bool> {
    fd_is_tty(active_slot(), fd)
}

/// Slot-less [`fd_access`] using the running process.
pub fn access(fd: u64) -> Option<(bool, bool)> {
    fd_access(active_slot(), fd)
}

/// Slot-less eventfd lookup using the running process.
pub fn eventfd(fd: u64) -> Option<Arc<Eventfd>> {
    super::eventfd::fd_eventfd_object(active_slot(), fd)
}

/// Slot-less signalfd lookup using the running process.
pub fn signalfd(fd: u64) -> Option<Arc<Signalfd>> {
    super::signalfd::fd_signalfd_object(active_slot(), fd)
}

/// Slot-less timerfd lookup using the running process.
pub fn timerfd(fd: u64) -> Option<Arc<Timerfd>> {
    super::timerfd::fd_timerfd_object(active_slot(), fd)
}

/// Slot-less pipe read-end lookup using the running process.
pub fn pipe_read_end(fd: u64) -> Option<Arc<PipeReadEnd>> {
    fd_pipe_read(active_slot(), fd)
}

/// Slot-less pipe write-end lookup using the running process.
pub fn pipe_write_end(fd: u64) -> Option<Arc<PipeWriteEnd>> {
    fd_pipe_write(active_slot(), fd)
}
