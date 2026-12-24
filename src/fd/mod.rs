//! Per-process file descriptor tables and pipe objects.
//!
//! Each process slot owns a fixed table of [`FD_MAX`] descriptors. The table
//! stores [`FdSlot`] entries whose object is shared through an `Arc` so `fork`
//! and the `dup` family can reference the same open file (and therefore the
//! same offset), pipe end, eventfd counter, PTY endpoint or UDP/TCP socket
//! without copying it. Cross-slot `SCM_RIGHTS` delivery uses [`fd_install_shared`] to
//! install the same reference in the receiver table, preserving the shared open
//! file description. `/dev/ptmx` and `/dev/pts/N` are intercepted in
//! [`fd_open`] and become [`FdObject::PtyMaster`]/[`FdObject::PtySlave`]
//! objects instead of VFS files; `socket(2)` descriptors become
//! [`FdObject::Socket`] (UDP or TCP), `eventfd(2)` descriptors become
//! [`FdObject::Eventfd`] and openings of a dynamic devtmpfs character node
//! become [`FdObject::CharDevice`] with its per-open driver object.
//!
//! Lock order is strict:
//!
//! 1. `PROCESSES` is taken only to answer [`crate::process::current_index`],
//!    to finish a pending pipe operation or to wake waiters, and is released
//!    before the descriptor table is touched (except for completion, which is
//!    documented in `process::pending`).
//! 2. `FD_TABLES` is taken to look up, clone, replace or remove a descriptor.
//! 3. The per-object `SpinLock<FdObject>` is taken after the table guard is
//!    released. Pipe operations clone the end `Arc`, release the object lock
//!    and only then take the pipe state lock.
//! 4. The pipe state lock is below the object lock; wake-ups run after it is
//!    released because they take `PROCESSES -> PENDING`.
//! 5. El registro de FIFOs con nombre (`fifo`) queda por encima del estado de
//!    los pipes y sólo guarda `Weak`, así que nunca mantiene vivo un pipe.
//! 6. VFS and inode locks are only ever taken while a file operation runs.
//!
//! The table guard is never held while a blocking read or write runs: the
//! object `Arc` is cloned and the guard dropped first. Console descriptors 0, 1
//! and 2 start as read-only stdin and write-only stdout/stderr; they are
//! ordinary descriptors and may be closed, duplicated or redirected.
//!
//! Removing a descriptor may drop the last `Arc` of a pipe end, whose `Drop`
//! wakes blocked pipe, `poll` and `epoll` waiters through `PROCESSES`. Table removals therefore detach the
//! removed slots and drop them after `FD_TABLES` is unlocked, preserving the
//! lock order above.

mod char;
mod dirent;
mod dma_buf;
mod dup;
mod epoll;
mod eventfd;
mod fifo;
mod flock;
mod inotify;
mod mount;
mod namespace;
mod ops;
mod pidfd;
mod pipe;
mod poll;
mod range;
mod signalfd;
mod socket;
mod table;
mod timerfd;
mod wrappers;

#[cfg(test)]
mod tests;

pub use char::{fd_block_ioctl, fd_char_ioctl, fd_char_mmap};
#[cfg(test)]
pub(crate) use dirent::{DIRENT_ALIGN, DIRENT_HEADER, DIRENT64_ALIGN, DIRENT64_HEADER};
pub(crate) use dma_buf::{DmaBufObject, fd_dma_buf_get_active, fd_dma_buf_install_active};
pub use dma_buf::{fd_dma_buf_get, fd_dma_buf_install, fd_is_dma_buf};
pub use dup::{fd_dup, fd_dup_from, fd_dup2, fd_dup3};
pub use epoll::{
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EpollEvent, EpollState, MAX_EPOLL_EVENTS,
    fd_epoll_create, fd_epoll_ctl, fd_epoll_state,
};
pub(crate) use epoll::{epoll_collect, note_activity};
pub use eventfd::{
    EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, Eventfd, fd_eventfd, fd_eventfd_object,
};
pub(crate) use flock::{
    flock_range, posix_record_owner, record_query, record_release_process, record_try_lock,
    record_unlock, try_lock as flock_try_lock,
};
pub use inotify::{
    INOTIFY_EVENT_HEADER, INOTIFY_QUEUE_CAPACITY, Inotify, fd_inotify_add_watch, fd_inotify_init,
    fd_inotify_object, fd_inotify_rm_watch, fd_inotify_state,
};
pub(crate) use inotify::{notify_attrib, notify_create, notify_delete, notify_modify, notify_move};
pub use mount::{
    FsConfigCommand, fd_fs_check_context, fd_fsconfig, fd_fsmount, fd_fsopen, fd_is_mount_object,
    fd_mount_fd_path, fd_mount_setattr, fd_move_mount_to, fd_open_tree_detached,
    fd_open_tree_reference,
};
pub use namespace::{CLONE_NEWNS, CLONE_NEWUTS, NamespaceFd, fd_setns};
pub(crate) use ops::parse_proc_fd_path;
pub use ops::{
    FdFsClass, LARGE_READ_BYPASS, fd_access, fd_add_seals, fd_close, fd_close_all,
    fd_close_cloexec, fd_console_readable, fd_copy, fd_dir_path, fd_fallocate, fd_flock_target,
    fd_flock_unlock, fd_fs_class, fd_get_cloexec, fd_get_seals, fd_getdents, fd_getdents_classic,
    fd_icmp_socket_alloc, fd_init, fd_inode, fd_install_pty_slave, fd_is_console, fd_is_nonblock,
    fd_is_open, fd_is_tty, fd_lseek, fd_memfd_alloc, fd_open, fd_pipe, fd_pipe_read, fd_pipe_write,
    fd_pread, fd_pty, fd_pty_nonblock, fd_pwrite, fd_read, fd_recorded_path, fd_set_cloexec,
    fd_set_status_flags, fd_socket, fd_socket_alloc, fd_stat, fd_status_flags, fd_tcp_socket_alloc,
    fd_truncate, fd_unix_socket_alloc, fd_write,
};
pub use pidfd::{fd_pidfd_open, fd_pidfd_pid};
pub use pipe::{PIPE_CAPACITY, Pipe, PipeReadEnd, PipeWriteEnd};
pub use poll::{POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, fd_poll};
pub use range::{close_range as fd_close_range, set_cloexec_range as fd_set_cloexec_range};
pub(crate) use signalfd::store_siginfo as signalfd_store_siginfo;
pub(crate) use signalfd::{
    QueuedSiginfo, notify_signalfd_signal, store_queued_siginfo, take_queued_siginfo,
};
pub use signalfd::{
    SFD_CLOEXEC, SFD_NONBLOCK, SIGNALFD_SIGINFO_SIZE, Signalfd, fd_signalfd, fd_signalfd_object,
    fd_signalfd_update,
};
pub use socket::{fd_socket_install, fd_tcp_accepted, fd_tcp_accepted_with_limit};
#[cfg(test)]
pub(crate) use table::FD_TABLE_STATIC_BYTES;
pub use table::{CharObject, FD_MAX, FdObject, FdSlot, FileObject};
pub(crate) use table::{fd_install_shared, fd_object, same_open_file};
pub(crate) use timerfd::epoll_next_deadline as timerfd_epoll_next_deadline;
pub use timerfd::{
    TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET, Timerfd,
    fd_timerfd_create, fd_timerfd_object, fd_timerfd_state,
};
pub use wrappers::{
    access, close, dup, dup_min, dup2, dup3, eventfd, get_cloexec, getdents, getdents64,
    is_console, is_open, is_tty, lseek, open, pipe, pipe_read_end, pipe_write_end, pread, pwrite,
    read, set_cloexec, set_status_flags, signalfd, stat_fd, status_flags, timerfd, write,
};
