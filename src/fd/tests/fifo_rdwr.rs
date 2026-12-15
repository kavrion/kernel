//! Host tests for named FIFOs opened with `O_RDWR`.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Mode, seek};
use kernel_core::KernelError;
use kernel_fs::vfs::{S_IFIFO, S_IFMT};

use crate::fd::{
    EPOLL_CTL_ADD, PIPE_CAPACITY, POLLHUP, POLLIN, POLLOUT, epoll_collect, fd_access, fd_close,
    fd_close_all, fd_epoll_create, fd_epoll_ctl, fd_epoll_state, fd_getdents, fd_init, fd_is_tty,
    fd_lseek, fd_open, fd_pipe_read, fd_pipe_write, fd_poll, fd_read, fd_set_status_flags, fd_stat,
    fd_status_flags, fd_write,
};

use super::{PARENT, setup};

fn make_fifo(path: &str) {
    let _ = crate::vfs::unlink(path);
    crate::vfs::mknod(path, Mode::new(S_IFIFO | 0o600), 0).unwrap();
}

fn cleanup(path: &str) {
    let _ = crate::vfs::unlink(path);
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn fifo_rdwr_open_reads_writes_and_keeps_both_directions_alive() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);
    let path = "/tmp/fifo-rdwr-basic";
    make_fifo(path);

    let fd = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let metadata = fd_stat(PARENT, fd).unwrap();
    assert_eq!(metadata.mode, S_IFIFO | 0o600);
    assert_eq!(metadata.mode & S_IFMT, S_IFIFO);
    assert_eq!(fd_access(PARENT, fd), Some((true, true)));
    assert_eq!(fd_is_tty(PARENT, fd), Some(false));
    assert_eq!(
        fd_status_flags(PARENT, fd).unwrap(),
        OpenFlags::RDWR.bits() | OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_getdents(PARENT, fd, &mut [0u8; 64]).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );

    // No peer exists, yet the dual end is both reader and writer: an empty
    // read reports WouldBlock instead of EOF and writes succeed.
    let mut buffer = [0u8; 8];
    assert_eq!(
        fd_read(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );
    assert_eq!(fd_poll(PARENT, fd, POLLIN), 0);
    assert_eq!(fd_poll(PARENT, fd, POLLOUT), POLLOUT);
    assert_eq!(fd_write(PARENT, fd, b"hello").unwrap(), 5);
    assert_eq!(fd_poll(PARENT, fd, POLLIN), POLLIN);
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), 5);
    assert_eq!(&buffer[..5], b"hello");
    assert_eq!(
        fd_read(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );

    // The internal ends share one pipe and each direction can fill or empty.
    let read_end = fd_pipe_read(PARENT, fd).unwrap();
    let write_end = fd_pipe_write(PARENT, fd).unwrap();
    assert!(Arc::ptr_eq(read_end.pipe_arc(), write_end.pipe_arc()));
    assert_eq!(read_end.pipe_arc().readers(), 1);
    assert_eq!(read_end.pipe_arc().writers(), 1);
    assert!(read_end.nonblock());
    assert!(write_end.nonblock());
    drop(read_end);
    drop(write_end);

    let full = [0x5a; PIPE_CAPACITY];
    assert_eq!(fd_write(PARENT, fd, &full).unwrap(), PIPE_CAPACITY);
    assert_eq!(
        fd_write(PARENT, fd, b"x").unwrap_err(),
        KernelError::WouldBlock
    );
    assert_eq!(fd_poll(PARENT, fd, POLLOUT), 0);
    let mut drain = [0u8; PIPE_CAPACITY];
    assert_eq!(fd_read(PARENT, fd, &mut drain).unwrap(), PIPE_CAPACITY);
    assert_eq!(fd_write(PARENT, fd, b"x").unwrap(), 1);

    // F_SETFL updates both directions of the shared open description.
    let read_end = fd_pipe_read(PARENT, fd).unwrap();
    let write_end = fd_pipe_write(PARENT, fd).unwrap();
    fd_set_status_flags(PARENT, fd, OpenFlags::RDWR.bits()).unwrap();
    assert!(!read_end.nonblock());
    assert!(!write_end.nonblock());
    assert_eq!(fd_status_flags(PARENT, fd).unwrap(), OpenFlags::RDWR.bits());
    fd_set_status_flags(
        PARENT,
        fd,
        OpenFlags::RDWR.bits() | OpenFlags::NONBLOCK.bits(),
    )
    .unwrap();
    assert!(read_end.nonblock());
    assert!(write_end.nonblock());
    drop(write_end);
    drop(read_end);

    cleanup(path);
}

#[test]
fn fifo_rdwr_coexists_with_reader_and_writer_and_delivers_eof_and_epipe() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);
    let path = "/tmp/fifo-rdwr-peers";
    make_fifo(path);
    let mut buffer = [0u8; 8];

    let dual = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let reader = fd_open(
        PARENT,
        path,
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    // The dual descriptor keeps a writer alive, so the reader must not see
    // EOF while it remains open.
    assert_eq!(
        fd_read(PARENT, reader, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );
    assert_eq!(fd_poll(PARENT, reader, POLLIN), 0);
    assert_eq!(fd_write(PARENT, dual, b"xy").unwrap(), 2);
    assert_eq!(fd_poll(PARENT, reader, POLLIN), POLLIN);
    assert_eq!(fd_read(PARENT, reader, &mut buffer).unwrap(), 2);
    assert_eq!(&buffer[..2], b"xy");

    let writer = fd_open(
        PARENT,
        path,
        OpenFlags::WRONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(fd_poll(PARENT, dual, POLLOUT), POLLOUT);
    assert_eq!(fd_write(PARENT, writer, b"zw").unwrap(), 2);
    assert_eq!(fd_poll(PARENT, dual, POLLIN), POLLIN);
    assert_eq!(fd_read(PARENT, dual, &mut buffer).unwrap(), 2);
    assert_eq!(&buffer[..2], b"zw");

    // Closing the external writer still leaves the dual descriptor as a
    // writer: an empty dual read keeps blocking instead of returning EOF.
    fd_close(PARENT, writer).unwrap();
    assert_eq!(
        fd_read(PARENT, dual, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );
    assert_eq!(fd_write(PARENT, dual, b"q").unwrap(), 1);
    assert_eq!(fd_read(PARENT, reader, &mut buffer).unwrap(), 1);
    assert_eq!(&buffer[..1], b"q");

    // Once the dual closes, the external reader observes EOF and POLLHUP.
    fd_close(PARENT, dual).unwrap();
    assert_eq!(fd_read(PARENT, reader, &mut buffer).unwrap(), 0);
    assert_eq!(fd_poll(PARENT, reader, POLLIN), POLLIN | POLLHUP);
    fd_close(PARENT, reader).unwrap();

    // Conversely, a dual descriptor keeps a reader alive for a writer; when
    // the dual closes the writer gets EPIPE.
    let dual = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let writer = fd_open(
        PARENT,
        path,
        OpenFlags::WRONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(fd_write(PARENT, writer, b"1").unwrap(), 1);
    assert_eq!(fd_read(PARENT, dual, &mut buffer).unwrap(), 1);
    fd_close(PARENT, dual).unwrap();
    assert_eq!(
        fd_write(PARENT, writer, b"x").unwrap_err(),
        KernelError::Abi(Errno::EPIPE)
    );
    fd_close(PARENT, writer).unwrap();

    cleanup(path);
}

#[test]
fn fifo_rdwr_reports_epoll_readiness_and_close_releases_the_pipe() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);
    let path = "/tmp/fifo-rdwr-epoll";
    make_fifo(path);

    let dual = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let epfd = fd_epoll_create(PARENT, false).unwrap();
    let state = fd_epoll_state(PARENT, epfd).unwrap();
    fd_epoll_ctl(PARENT, epfd, EPOLL_CTL_ADD, dual, POLLIN as u32, 0x55).unwrap();
    assert!(epoll_collect(PARENT, &state, 8).is_empty());
    fd_write(PARENT, dual, b"k").unwrap();
    assert_eq!(epoll_collect(PARENT, &state, 8), [(POLLIN as u32, 0x55)]);
    let mut buffer = [0u8; 1];
    assert_eq!(fd_read(PARENT, dual, &mut buffer).unwrap(), 1);
    assert!(epoll_collect(PARENT, &state, 8).is_empty());

    // Duplicates share the dual open description; closing the first leaves
    // the second alive and closing the last frees the shared pipe.
    let duplicate = crate::fd::fd_dup(PARENT, dual, 0).unwrap();
    fd_close(PARENT, dual).unwrap();
    assert_eq!(fd_write(PARENT, duplicate, b"d").unwrap(), 1);
    assert_eq!(fd_read(PARENT, duplicate, &mut buffer).unwrap(), 1);
    assert_eq!(&buffer, b"d");
    fd_close(PARENT, duplicate).unwrap();
    fd_close(PARENT, epfd).unwrap();

    // A fresh open after the last dual close starts a new pipe with no stale
    // buffered bytes; a read-only opener sees EOF because it has no writer.
    let dual = fd_open(
        PARENT,
        path,
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    fd_write(PARENT, dual, b"old").unwrap();
    fd_close(PARENT, dual).unwrap();
    let reader = fd_open(
        PARENT,
        path,
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(fd_read(PARENT, reader, &mut buffer).unwrap(), 0);
    fd_close(PARENT, reader).unwrap();

    cleanup(path);
}
