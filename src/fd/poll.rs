//! Descriptor readiness used by `poll` and `epoll`.
//!
//! The returned bits use the Linux `poll`/`epoll` shared numbering. Console
//! input is always readable, console output is always writable, regular files
//! are ready in both directions and pipes expose buffered data, free space,
//! EOF and broken-peer conditions. Negative descriptors are handled by the
//! syscall layer (they are ignored) and a closed descriptor reports
//! [`POLLNVAL`].

use super::table::{FdObject, fd_object};

/// Data may be read.
pub const POLLIN: i16 = 0x0001;
/// Data may be written.
pub const POLLOUT: i16 = 0x0004;
/// Error condition.
pub const POLLERR: i16 = 0x0008;
/// Peer closed the descriptor.
pub const POLLHUP: i16 = 0x0010;
/// Descriptor is not open.
pub const POLLNVAL: i16 = 0x0020;

/// Compute the readiness of `fd` for the requested `events`.
///
/// `events` is the `events` field of a `pollfd` (or the low bits of an
/// `epoll_event`). `POLLERR`/`POLLHUP` are reported regardless of the request,
/// matching Linux. An invalid descriptor returns [`POLLNVAL`] so callers can
/// distinguish it from a descriptor with no events.
pub fn fd_poll(slot: usize, fd: u64, events: i16) -> i16 {
    let Ok(object) = fd_object(slot, fd) else {
        return POLLNVAL;
    };
    let entry = object.lock();
    match &*entry {
        FdObject::Console { read, write } => {
            let mut revents = 0;
            if *read && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            if *write && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            revents
        }
        // Regular files, directories and character devices never block.
        FdObject::File(_) => events & (POLLIN | POLLOUT),
        FdObject::PipeRead(end) => {
            let (ready, hangup) = end.poll_read();
            let mut revents = 0;
            if ready && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            if hangup {
                revents |= POLLHUP;
            }
            revents
        }
        FdObject::PipeWrite(end) => {
            let (ready, error) = end.poll_write();
            let mut revents = 0;
            if ready && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            if error {
                revents |= POLLERR | POLLHUP;
            }
            revents
        }
        // Nested epoll descriptors are not modelled: they never report
        // readiness on their own.
        FdObject::Epoll(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{PIPE_CAPACITY, fd_close, fd_close_all, fd_init, fd_open, fd_pipe, fd_write};
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::types::Mode;

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn console_and_file_descriptors_are_ready_in_their_direction() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        assert_eq!(fd_poll(SLOT, 0, POLLIN | POLLOUT), POLLIN);
        assert_eq!(fd_poll(SLOT, 1, POLLIN | POLLOUT), POLLOUT);
        assert_eq!(fd_poll(SLOT, 2, POLLIN), 0);

        let file = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
        assert_eq!(fd_poll(SLOT, file, POLLIN | POLLOUT), POLLIN | POLLOUT);
        assert_eq!(fd_poll(SLOT, file, POLLOUT), POLLOUT);
        assert_eq!(fd_poll(SLOT, 63, POLLIN), POLLNVAL);
        assert_eq!(fd_poll(SLOT, u64::MAX, POLLIN), POLLNVAL);

        cleanup();
    }

    #[test]
    fn pipe_readiness_tracks_data_space_eof_and_broken_peers() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        // Empty buffer with a live writer and free space with a live reader.
        assert_eq!(fd_poll(SLOT, read_fd, POLLIN), 0);
        assert_eq!(fd_poll(SLOT, write_fd, POLLOUT), POLLOUT);

        fd_write(SLOT, write_fd, b"abc").unwrap();
        assert_eq!(fd_poll(SLOT, read_fd, POLLIN), POLLIN);
        // A full buffer blocks writes; both peers still exist.
        let full = [0x5a; PIPE_CAPACITY - 3];
        fd_write(SLOT, write_fd, &full).unwrap();
        assert_eq!(fd_poll(SLOT, write_fd, POLLOUT), 0);
        assert_eq!(fd_poll(SLOT, read_fd, POLLIN), POLLIN);

        // No readers: writes fail with EPIPE, reported as ERR|HUP.
        fd_close(SLOT, read_fd).unwrap();
        assert_eq!(fd_poll(SLOT, write_fd, POLLOUT), POLLERR | POLLHUP);
        fd_close(SLOT, write_fd).unwrap();

        // No writers: an empty read side reports EOF and HUP.
        let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
        fd_close(SLOT, write_fd).unwrap();
        assert_eq!(fd_poll(SLOT, read_fd, 0), POLLHUP);
        assert_eq!(fd_poll(SLOT, read_fd, POLLIN), POLLIN | POLLHUP);
        fd_close(SLOT, read_fd).unwrap();

        cleanup();
    }
}
