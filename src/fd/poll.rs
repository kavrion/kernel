//! Descriptor readiness used by `poll` and `epoll`.
//!
//! The returned bits use the Linux `poll`/`epoll` shared numbering. Console
//! input reports `POLLIN` only while UART data is pending, console output is
//! always writable, regular files are ready in both directions, pipes expose
//! buffered data, free space, EOF
//! and broken-peer conditions, eventfd counters report `POLLIN` while non-zero
//! and `POLLOUT` until the counter reaches its maximum, PTY endpoints report
//! queue readiness plus `POLLHUP`/`POLLERR` once the peer closes, and UDP/TCP
//! sockets report queued data or EOF (`POLLIN`) and stream/stack readiness
//! (`POLLOUT`). Los descriptores
//! negativos los trata la capa de syscalls (se ignoran) y un descriptor
//! cerrado informa [`POLLNVAL`].

use crate::pty::PtyReady;

use super::ops::is_devfs_console_file;
use super::table::{FdObject, fd_object};

/// True for a file descriptor opened on `/proc/self/mountinfo`.
///
/// libmount 2.42 monitors this file through epoll; readiness is reported once
/// per visible mount-table change instead of staying permanently readable.
pub(crate) fn is_mountinfo_path(path: &str) -> bool {
    path == "/proc/self/mountinfo" || path.ends_with("/proc/self/mountinfo")
}

/// True for `/proc/sys/kernel/hostname`.
///
/// Linux exposes this sysctl with poll support and systemd-journald registers
/// it with `EPOLLPRI` to observe hostname changes. Until that change event is
/// wired, the descriptor is accepted by epoll and simply never reports a
/// spurious readiness event.
pub(crate) fn is_hostname_sysctl_path(path: &str) -> bool {
    path == "/proc/sys/kernel/hostname" || path.ends_with("/proc/sys/kernel/hostname")
}

/// True for `/sys/class/tty/tty0/active`.
///
/// systemd-logind registers this attribute with epoll; it only needs a
/// pollable descriptor to accept the registration (VT changes are polled from
/// the seat state in this kernel).
pub(crate) fn is_console_active_path(path: &str) -> bool {
    path == "/sys/class/tty/tty0/active"
        || path.ends_with("/sys/class/tty/tty0/active")
        || path.ends_with("/devices/virtual/tty/tty0/active")
        || path.ends_with("/tty0/active")
}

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

/// Readiness result plus an optional descriptor-owned counter used by
/// edge-triggered epoll to distinguish fresh activity from a static state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PollState {
    pub revents: i16,
    /// Pipe buffered bytes or eventfd counter. Other descriptors use `None`
    /// and rely on readiness transitions.
    pub counter: Option<u64>,
    /// Monotonic socket activity generation for edge-triggered epoll. Unlike
    /// `counter`, any change means a fresh edge for the reported direction.
    pub edge_activity: Option<u64>,
}

/// Compute the readiness of `fd` for the requested `events`.
///
/// `events` is the `events` field of a `pollfd` (or the low bits of an
/// `epoll_event`). `POLLERR`/`POLLHUP` are reported regardless of the request,
/// matching Linux. An invalid descriptor returns [`POLLNVAL`] so callers can
/// distinguish it from a descriptor with no events.
pub fn fd_poll(slot: usize, fd: u64, events: i16) -> i16 {
    fd_poll_state(slot, fd, events).revents
}

/// Readiness plus the optional per-descriptor counter for epoll edge logic.
///
/// The counter is read from the object's `Debug` description because the
/// pipe/eventfd state layouts belong to sibling modules outside this change;
/// it is only inspected for descriptors that are already ready and stays
/// zero-allocation through a small field parser.
pub(crate) fn fd_poll_state(slot: usize, fd: u64, events: i16) -> PollState {
    let Ok(object) = fd_object(slot, fd) else {
        return PollState {
            revents: POLLNVAL,
            counter: None,
            edge_activity: None,
        };
    };
    let mut entry = object.lock();
    // Signalfd readiness needs the process pending set, which is protected by
    // `PROCESSES`; release the object lock before taking it.
    let signalfd = match &*entry {
        FdObject::Signalfd(signalfd) => Some(alloc::sync::Arc::clone(signalfd)),
        _ => None,
    };
    if let Some(signalfd) = signalfd {
        drop(entry);
        let (readable, _) = signalfd.poll(slot);
        return PollState {
            revents: if readable && events & POLLIN != 0 {
                POLLIN
            } else {
                0
            },
            counter: None,
            edge_activity: None,
        };
    }
    let mut counter = None;
    let mut edge_activity = None;
    let revents = match &mut *entry {
        FdObject::Console { read, write, .. } => {
            let mut revents = 0;
            if *read && events & POLLIN != 0 && crate::syscall::console_has_input() {
                revents |= POLLIN;
            }
            if *write && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            revents
        }
        // Regular files and directories never block, except mountinfo which
        // reports one readiness edge per visible mount-table change and devfs
        // console nodes which follow UART input readiness like `FdObject::Console`.
        FdObject::File(file) => {
            if file.path().is_some_and(is_mountinfo_path) {
                let generation = crate::vfs::mount_generation();
                if file.mountinfo_seen != generation {
                    file.mountinfo_seen = generation;
                    if events & POLLIN != 0 { POLLIN } else { 0 }
                } else {
                    0
                }
            } else if file.path().is_some_and(is_hostname_sysctl_path)
                || file.path().is_some_and(is_console_active_path)
            {
                0
            } else if is_devfs_console_file(file) {
                let access = file.access_flags() & 0o3;
                let mut revents = 0;
                if access != 0o1 && events & POLLIN != 0 && crate::syscall::console_has_input() {
                    revents |= POLLIN;
                }
                if access != 0o0 && events & POLLOUT != 0 {
                    revents |= POLLOUT;
                }
                revents
            } else {
                events & (POLLIN | POLLOUT)
            }
        }
        FdObject::CharDevice(object) => object.device.poll(events),
        FdObject::PipeRead(end) => {
            counter = debug_counter(end.pipe_arc().as_ref(), "buffered");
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
            counter = debug_counter(end.pipe_arc().as_ref(), "buffered");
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
        FdObject::PipeDual(end) => {
            counter = debug_counter(end.clone_read().pipe_arc().as_ref(), "buffered");
            let (readable, read_hangup) = end.poll_read();
            let (writable, write_error) = end.poll_write();
            let mut revents = 0;
            if readable && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            if writable && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            if read_hangup {
                revents |= POLLHUP;
            }
            if write_error {
                revents |= POLLERR | POLLHUP;
            }
            revents
        }
        // Polling an epoll descriptor reports POLLIN while it has ready
        // events; nested epoll instances are supported recursively.
        FdObject::Epoll(state) => super::epoll::epoll_fd_poll(slot, state.as_ref(), events),
        FdObject::Namespace(_) => 0,
        FdObject::Eventfd(eventfd) => {
            counter = debug_counter(eventfd.as_ref(), "count");
            let (readable, writable) = eventfd.poll();
            let mut revents = 0;
            if readable && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            if writable && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            revents
        }
        FdObject::Inotify(inotify) => {
            if inotify.poll().0 && events & POLLIN != 0 {
                POLLIN
            } else {
                0
            }
        }
        // Readiness of a signalfd was handled above without the object lock.
        FdObject::Signalfd(_) => 0,
        FdObject::Timerfd(timerfd) => {
            let mut revents = 0;
            if timerfd.poll().0 && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            revents
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => pty_revents(end.ready(), events),
        FdObject::Socket(socket) => {
            edge_activity = socket.edge_activity();
            let readable = socket.readable();
            let writable = socket.writable();
            let mut revents = 0;
            if readable && events & POLLIN != 0 {
                revents |= POLLIN;
            }
            if writable && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
            if socket.hangup() {
                revents |= POLLHUP;
            }
            revents
        }
        // Filesystem-context, mount and dma-buf descriptors have no poll
        // readiness.
        FdObject::FsContext(_) | FdObject::Mount(_) | FdObject::DmaBuf(_) => 0,
    };
    PollState {
        revents,
        counter,
        edge_activity,
    }
}

/// Parser for a `name: <integer>` field in a `Debug` representation.
struct FieldProbe<'a> {
    field: &'a [u8],
    matched: usize,
    phase: u8,
    value: u64,
    has_digit: bool,
    done: bool,
}

impl core::fmt::Write for FieldProbe<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for &byte in text.as_bytes() {
            if self.done {
                break;
            }
            match self.phase {
                0 => {
                    if byte == self.field[self.matched] {
                        self.matched += 1;
                        if self.matched == self.field.len() {
                            self.phase = 1;
                        }
                    } else if byte == self.field[0] {
                        self.matched = 1;
                        if self.matched == self.field.len() {
                            self.phase = 1;
                        }
                    } else {
                        self.matched = 0;
                    }
                }
                1 => {
                    if byte == b':' {
                        self.phase = 2;
                    }
                }
                2 => {
                    if byte.is_ascii_digit() {
                        self.value = u64::from(byte - b'0');
                        self.has_digit = true;
                        self.phase = 3;
                    } else if byte != b' ' {
                        self.phase = 1;
                    }
                }
                _ => {
                    if byte.is_ascii_digit() {
                        self.value = self
                            .value
                            .saturating_mul(10)
                            .saturating_add(u64::from(byte - b'0'));
                    } else if self.has_digit {
                        self.done = true;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Extract a numeric `Debug` field without allocating.
fn debug_counter(value: &impl core::fmt::Debug, field: &str) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    let mut probe = FieldProbe {
        field: field.as_bytes(),
        matched: 0,
        phase: 0,
        value: 0,
        has_digit: false,
        done: false,
    };
    let _ = core::fmt::write(&mut probe, format_args!("{value:?}"));
    (probe.has_digit && (probe.done || probe.phase == 3)).then_some(probe.value)
}

/// Map a PTY readiness snapshot to `poll` bits.
fn pty_revents(ready: PtyReady, events: i16) -> i16 {
    let mut revents = 0;
    if ready.readable && events & POLLIN != 0 {
        revents |= POLLIN;
    }
    if ready.writable && events & POLLOUT != 0 {
        revents |= POLLOUT;
    }
    if ready.error {
        revents |= POLLERR;
    }
    if ready.hangup {
        revents |= POLLHUP;
    }
    revents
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

        assert_eq!(fd_poll(SLOT, 0, POLLIN | POLLOUT), 0);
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
    fn devfs_console_file_poll_is_writable_but_waits_for_input() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_open(SLOT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
        assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);
        assert_eq!(fd_poll(SLOT, fd, POLLOUT), POLLOUT);
        assert_eq!(fd_poll(SLOT, fd, POLLIN | POLLOUT), POLLOUT);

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

#[cfg(test)]
mod pty_tests {
    use alloc::sync::Arc;

    use kernel_abi::Errno;
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::structs::WinSize;
    use kernel_abi::types::Mode;
    use kernel_core::KernelError;
    use kernel_fs::vfs::S_IFCHR;

    use crate::console::{DEFAULT_WINSIZE, ECHO, ICANON, ISIG};
    use crate::fd::{POLLERR, POLLHUP, POLLIN, POLLOUT, fd_close, fd_close_all, fd_dup, fd_init};
    use crate::pty::{
        PTY_CAPACITY, PtyEnd, PtyPair, PtyPath, PtySide, classify_path, open_master, open_slave,
        reset_for_test,
    };
    use crate::vfs::TEST_LOCK;

    fn pair() -> Arc<PtyPair> {
        Arc::new(PtyPair::new(0))
    }

    fn endpoints(pair: &Arc<PtyPair>) -> (PtyEnd, PtyEnd) {
        (
            PtyEnd::master(Arc::clone(pair), OpenFlags::RDWR),
            PtyEnd::slave(Arc::clone(pair), OpenFlags::RDWR),
        )
    }

    fn raw_mode(pair: &PtyPair) {
        let mut termios = pair.termios();
        termios.c_lflag &= !(ICANON | ECHO | ISIG);
        pair.set_termios(termios);
    }

    #[test]
    fn classify_ptmx_and_pts_numbers() {
        assert_eq!(classify_path("/dev/ptmx"), Some(PtyPath::Master));
        assert_eq!(classify_path("/dev/pts/ptmx"), Some(PtyPath::Master));
        assert_eq!(classify_path("/dev/pts/0"), Some(PtyPath::Slave(0)));
        assert_eq!(classify_path("/dev/pts/12"), Some(PtyPath::Slave(12)));
        assert_eq!(classify_path("/dev/pts/"), None);
        assert_eq!(classify_path("/dev/pts"), None);
        assert_eq!(classify_path("/dev/pts/x"), None);
        assert_eq!(classify_path("/dev/pts/1/2"), None);
        assert_eq!(classify_path("/dev/ptmx/1"), None);
        assert_eq!(classify_path("dev/ptmx"), None);
        assert_eq!(classify_path("/dev/pts/99999999999"), None);
    }

    #[test]
    fn canonical_mode_echoes_and_buffers_lines() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        let (master, slave) = endpoints(&pair);

        assert_eq!(master.write(b"hi\n").unwrap(), 3);
        let mut echoed = [0u8; 8];
        assert_eq!(master.read(&mut echoed).unwrap(), 4);
        assert_eq!(&echoed[..4], b"hi\r\n");

        let mut line = [0u8; 8];
        assert_eq!(slave.read(&mut line).unwrap(), 3);
        assert_eq!(&line[..3], b"hi\n");
    }

    #[test]
    fn canonical_edit_ctrl_d_and_erase() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        let (master, slave) = endpoints(&pair);

        assert_eq!(master.write(b"ab\x7fc\n").unwrap(), 5);
        let mut line = [0u8; 8];
        assert_eq!(slave.read(&mut line).unwrap(), 3);
        assert_eq!(&line[..3], b"ac\n");

        assert_eq!(master.write(b"ab\x04").unwrap(), 3);
        assert_eq!(slave.read(&mut line).unwrap(), 2);
        assert_eq!(&line[..2], b"ab");
        assert_eq!(slave.read(&mut line).unwrap_err(), KernelError::WouldBlock);

        assert_eq!(master.write(b"\x04").unwrap(), 1);
        assert_eq!(slave.read(&mut line).unwrap(), 0);
        assert_eq!(master.write(b"x\n").unwrap(), 2);
        assert_eq!(slave.read(&mut line).unwrap(), 2);
    }

    #[test]
    fn non_canonical_delivers_immediately() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        raw_mode(&pair);
        let (master, slave) = endpoints(&pair);

        assert_eq!(master.write(b"abc").unwrap(), 3);
        let mut input = [0u8; 8];
        assert_eq!(slave.read(&mut input).unwrap(), 3);
        assert_eq!(&input[..3], b"abc");
    }

    #[test]
    fn isig_queues_signals_and_consumes_bytes() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        pair.set_pgrp(7);
        let (master, slave) = endpoints(&pair);

        assert_eq!(master.write(&[0x03]).unwrap(), 1);
        assert_eq!(pair.last_signal(), Some(crate::signals::SIGINT));
        assert_eq!(pair.last_signal_pgrp(), 7);
        assert_eq!(
            slave.read(&mut [0u8; 1]).unwrap_err(),
            KernelError::WouldBlock
        );

        assert_eq!(master.write(&[0x1c]).unwrap(), 1);
        assert_eq!(pair.last_signal(), Some(crate::signals::SIGQUIT));

        raw_mode(&pair);
        assert_eq!(master.write(&[0x03]).unwrap(), 1);
        let mut raw = [0u8; 1];
        assert_eq!(slave.read(&mut raw).unwrap(), 1);
        assert_eq!(raw[0], 0x03);
    }

    #[test]
    fn queues_are_bounded_and_drain() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        raw_mode(&pair);
        let (master, slave) = endpoints(&pair);
        let block = [0x5au8; PTY_CAPACITY];

        assert_eq!(master.write(&block).unwrap(), PTY_CAPACITY);
        assert_eq!(master.write(b"x").unwrap_err(), KernelError::WouldBlock);
        let mut drain = [0u8; PTY_CAPACITY];
        assert_eq!(slave.read(&mut drain).unwrap(), PTY_CAPACITY);
        assert_eq!(master.write(b"x").unwrap(), 1);

        assert_eq!(slave.write(&block).unwrap(), PTY_CAPACITY);
        assert_eq!(slave.write(b"x").unwrap_err(), KernelError::WouldBlock);
        assert_eq!(master.read(&mut drain).unwrap(), PTY_CAPACITY);
        assert_eq!(slave.write(b"x").unwrap(), 1);
    }

    #[test]
    fn closing_ends_reports_eof_and_eio() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        let (master, slave) = endpoints(&pair);
        drop(slave);

        assert_eq!(
            master.write(b"x").unwrap_err(),
            KernelError::Abi(Errno::EIO)
        );
        assert_eq!(master.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(master.ready().hangup && master.ready().error);

        let other = Arc::new(PtyPair::new(0));
        let (master, slave) = endpoints(&other);
        drop(master);
        assert_eq!(slave.write(b"x").unwrap_err(), KernelError::Abi(Errno::EIO));
        assert_eq!(
            slave.read(&mut [0u8; 1]).unwrap_err(),
            KernelError::Abi(Errno::EIO)
        );
        assert!(slave.ready().hangup && slave.ready().error);
    }

    #[test]
    fn poll_readiness_tracks_queues() {
        let _guard = TEST_LOCK.lock();
        let pair = pair();
        raw_mode(&pair);
        let (master, slave) = endpoints(&pair);

        assert!(!slave.ready().readable);
        assert!(slave.ready().writable);
        assert!(!master.ready().readable);

        master.write(b"a").unwrap();
        assert!(slave.ready().readable);
        let mut byte = [0u8; 1];
        slave.read(&mut byte).unwrap();
        assert!(!slave.ready().readable);

        slave.write(b"b").unwrap();
        assert!(master.ready().readable);
        master.read(&mut byte).unwrap();
        assert!(!master.ready().readable);
    }

    #[test]
    fn state_is_per_pair() {
        let _guard = TEST_LOCK.lock();
        let first = pair();
        let second = pair();
        let mut termios = first.termios();
        termios.c_lflag &= !ECHO;
        first.set_termios(termios);
        assert_eq!(first.termios().c_lflag & ECHO, 0);
        assert_ne!(second.termios().c_lflag & ECHO, 0);

        let winsize = WinSize {
            ws_row: 50,
            ws_col: 132,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        first.set_winsize(winsize);
        first.set_pgrp(9);
        first.set_controlling_terminal(9, 9);
        assert_eq!(first.winsize(), winsize);
        assert_eq!(second.winsize(), DEFAULT_WINSIZE);
        assert_eq!(first.pgrp(), 9);
        assert_eq!(first.sid(), 9);
        assert_eq!(second.pgrp(), 0);
    }

    #[test]
    fn pair_numbers_are_reused_after_close() {
        let _guard = TEST_LOCK.lock();
        reset_for_test();

        let pair = open_master().unwrap();
        assert_eq!(pair.number(), 0);
        assert!(pair.locked());
        assert_eq!(open_slave(0).err(), Some(KernelError::PermissionDenied));
        assert_eq!(open_slave(1).err(), Some(KernelError::NotFound));
        pair.set_locked(false);
        let second = open_master().unwrap();
        assert_eq!(second.number(), 1);

        let (master, slave) = endpoints(&pair);
        drop(second);
        drop(slave);
        drop(master);
        assert_eq!(open_master().unwrap().number(), 0);
        reset_for_test();
    }

    #[test]
    fn fd_layer_opens_intercepts_and_rejects() {
        let _guard = TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        fd_init(0).unwrap();
        reset_for_test();

        let master = crate::fd::fd_open(
            0,
            "/dev/ptmx",
            OpenFlags::RDWR | OpenFlags::NONBLOCK,
            Mode::new(0),
        )
        .unwrap();
        let metadata = crate::fd::fd_stat(0, master).unwrap();
        assert_eq!(metadata.mode, S_IFCHR | 0o620);
        assert_eq!(metadata.ino, 1);
        assert_eq!(metadata.size, 0);
        assert_eq!(crate::fd::fd_is_tty(0, master), Some(true));
        assert_eq!(
            crate::fd::fd_status_flags(0, master).unwrap(),
            OpenFlags::RDWR.bits() | OpenFlags::NONBLOCK.bits()
        );
        assert_eq!(
            crate::fd::fd_lseek(0, master, 0, 0).unwrap_err(),
            KernelError::Abi(Errno::ESPIPE)
        );
        assert_eq!(
            crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
            KernelError::PermissionDenied
        );
        assert_eq!(
            crate::fd::fd_open(0, "/dev/pts/9", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
            KernelError::NotFound
        );

        let (pair, side) = crate::fd::fd_pty(0, master).unwrap();
        assert_eq!(side, PtySide::Master);
        pair.set_locked(false);
        let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();
        assert_eq!(crate::fd::fd_is_tty(0, slave), Some(true));
        assert_eq!(crate::fd::fd_poll(0, slave, POLLOUT), POLLOUT);
        assert_eq!(crate::fd::fd_poll(0, master, POLLOUT), POLLOUT);

        let duplicate = fd_dup(0, master, 0).unwrap();
        let (same, _) = crate::fd::fd_pty(0, duplicate).unwrap();
        assert!(Arc::ptr_eq(&pair, &same));
        fd_close(0, master).unwrap();
        crate::vfs::write(duplicate, b"hi\n").unwrap();
        let mut line = [0u8; 8];
        assert_eq!(crate::vfs::read(slave, &mut line).unwrap(), 3);
        assert_eq!(&line[..3], b"hi\n");

        fd_close(0, duplicate).unwrap();
        fd_close(0, slave).unwrap();
        fd_close_all(0);
        fd_init(0).unwrap();
        reset_for_test();
    }

    #[test]
    fn fd_poll_tracks_pty_queue_readiness_and_drain() {
        let _guard = TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        fd_init(0).unwrap();
        reset_for_test();

        let master = crate::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0)).unwrap();
        let (pair, _) = crate::fd::fd_pty(0, master).unwrap();
        pair.set_locked(false);
        let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();

        assert_eq!(crate::fd::fd_poll(0, master, POLLIN), 0);
        crate::vfs::write(slave, b"hi\n").unwrap();
        assert_eq!(crate::fd::fd_poll(0, master, POLLIN), POLLIN);
        let mut buffer = [0u8; 16];
        assert_eq!(crate::vfs::read(master, &mut buffer).unwrap(), 4);
        assert_eq!(&buffer[..4], b"hi\r\n");
        assert_eq!(crate::fd::fd_poll(0, master, POLLIN), 0);

        crate::vfs::write(master, b"x\n").unwrap();
        assert_eq!(crate::fd::fd_poll(0, slave, POLLIN), POLLIN);
        assert_eq!(crate::fd::fd_poll(0, master, POLLIN), POLLIN);
        assert_eq!(crate::vfs::read(slave, &mut buffer).unwrap(), 2);
        assert_eq!(&buffer[..2], b"x\n");
        assert_eq!(crate::vfs::read(master, &mut buffer).unwrap(), 3);
        assert_eq!(&buffer[..3], b"x\r\n");
        assert_eq!(crate::fd::fd_poll(0, slave, POLLIN), 0);
        assert_eq!(crate::fd::fd_poll(0, master, POLLIN), 0);

        fd_close(0, slave).unwrap();
        assert_eq!(
            crate::fd::fd_poll(0, master, POLLIN),
            POLLIN | POLLHUP | POLLERR
        );
        fd_close(0, master).unwrap();
        fd_close_all(0);
        fd_init(0).unwrap();
        reset_for_test();
    }

    #[test]
    fn fd_poll_reports_pty_hangup() {
        let _guard = TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        fd_init(0).unwrap();
        reset_for_test();

        let master = crate::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0)).unwrap();
        let (pair, _) = crate::fd::fd_pty(0, master).unwrap();
        pair.set_locked(false);
        let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();
        fd_close(0, slave).unwrap();
        assert_eq!(crate::fd::fd_poll(0, master, 0), POLLHUP | POLLERR);
        fd_close(0, master).unwrap();
        fd_close_all(0);
        fd_init(0).unwrap();
        reset_for_test();
    }
}
