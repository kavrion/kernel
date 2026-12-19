//! Host tests for edge-triggered epoll readiness on timerfds and sockets.

use kernel_abi::structs::Timespec;
use kernel_abi::time::CLOCK_REALTIME;

use crate::fd::{
    EPOLL_CTL_ADD, EPOLL_CTL_MOD, POLLIN, TFD_TIMER_ABSTIME, epoll_collect, fd_close, fd_close_all,
    fd_epoll_create, fd_epoll_ctl, fd_epoll_state, fd_init, fd_read, fd_socket_install,
    fd_timerfd_create, fd_timerfd_object, fd_write,
};
use crate::net::{NetSocket, UnixSocket};

const SLOT: usize = 0;
const EPOLLET: u32 = 0x8000_0000;
const EPOLLONESHOT: u32 = 0x4000_0000;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_timerfd_rearms_after_read() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    let timer = fd_timerfd_create(SLOT, CLOCK_REALTIME, 0).unwrap();
    let object = fd_timerfd_object(SLOT, timer).unwrap();
    let past = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    object
        .settime(TFD_TIMER_ABSTIME, past, Timespec::ZERO)
        .unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        timer,
        POLLIN as u32 | EPOLLET,
        0x71,
    )
    .unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x71)]);
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    let mut count = [0u8; 8];
    assert_eq!(fd_read(SLOT, timer, &mut count).unwrap(), 8);
    // Reading the expired one-shot disarms it: readiness drops and re-arms
    // the edge interest for the next expiration.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    object
        .settime(TFD_TIMER_ABSTIME, past, Timespec::ZERO)
        .unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x71)]);
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    fd_close(SLOT, timer).unwrap();
    fd_close(SLOT, epfd).unwrap();
    cleanup();
}

#[test]
fn epoll_et_socket_cycles_and_drains_without_spurious_edges() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    let (left, right) = UnixSocket::pair(kernel_net::unix::UnixSocketType::Stream);
    let read_fd = fd_socket_install(SLOT, NetSocket::Unix(left), false).unwrap();
    let write_fd = fd_socket_install(SLOT, NetSocket::Unix(right), false).unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        read_fd,
        POLLIN as u32 | EPOLLET | EPOLLONESHOT,
        0x91,
    )
    .unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    fd_write(SLOT, write_fd, b"abc").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x91)]);
    // One-shot disarm: the readable socket is not reported again.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_MOD,
        read_fd,
        POLLIN as u32 | EPOLLET,
        0x92,
    )
    .unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x92)]);
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    let mut data = [0u8; 3];
    assert_eq!(fd_read(SLOT, read_fd, &mut data).unwrap(), 3);
    assert_eq!(&data, b"abc");
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_write(SLOT, write_fd, b"z").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x92)]);

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    cleanup();
}

#[test]
fn epoll_create_legacy_syscall_validates_size_and_installs_a_descriptor() {
    use crate::syscall::dispatch;
    use kernel_abi::Errno;
    use kernel_abi::syscall::nr;

    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(
        dispatch(nr::EPOLL_CREATE, 0, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::EPOLL_CREATE, (-1i64) as u64, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let epfd = dispatch(nr::EPOLL_CREATE, 8, 0, 0, 0, 0, 0);
    assert!(epfd >= 0);
    assert!(fd_epoll_state(SLOT, epfd as u64).is_ok());
    fd_close(SLOT, epfd as u64).unwrap();
    cleanup();
}
