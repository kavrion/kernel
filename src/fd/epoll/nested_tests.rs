//! Host tests for polling epoll descriptors and nested epoll instances.

use super::*;
use crate::fd::{fd_close, fd_close_all, fd_init, fd_pipe, fd_read, fd_write};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

#[test]
fn nested_epoll_and_poll_on_epoll_fd_report_ready_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let inner = fd_epoll_create(SLOT, true).unwrap();
    let outer = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let inner_state = fd_epoll_state(SLOT, inner).unwrap();
    let outer_state = fd_epoll_state(SLOT, outer).unwrap();
    fd_epoll_ctl(SLOT, inner, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0x11).unwrap();
    fd_epoll_ctl(SLOT, outer, EPOLL_CTL_ADD, inner, POLLIN as u32, 0x22).unwrap();

    assert_eq!(crate::fd::fd_poll(SLOT, inner, POLLIN), 0);
    assert!(epoll_collect(SLOT, &outer_state, 8).is_empty());

    fd_write(SLOT, write_fd, b"x").unwrap();
    assert_eq!(crate::fd::fd_poll(SLOT, inner, POLLIN), POLLIN);
    assert_eq!(
        epoll_collect(SLOT, &outer_state, 8),
        [(POLLIN as u32, 0x22)]
    );
    assert_eq!(
        epoll_collect(SLOT, &inner_state, 8),
        [(POLLIN as u32, 0x11)]
    );

    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_fd, &mut byte).unwrap(), 1);
    assert_eq!(crate::fd::fd_poll(SLOT, inner, POLLIN), 0);
    assert!(epoll_collect(SLOT, &outer_state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, inner).unwrap();
    fd_close(SLOT, outer).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn polling_nested_epoll_does_not_consume_mountinfo_edge() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let _ = crate::vfs::umount("/proc");
    crate::vfs::mount("/proc", "proc", "proc", 0).unwrap();
    let inner = fd_epoll_create(SLOT, true).unwrap();
    let outer = fd_epoll_create(SLOT, true).unwrap();
    let mountinfo = crate::fd::fd_open(
        SLOT,
        "/proc/self/mountinfo",
        kernel_abi::flags::OpenFlags::RDONLY,
        kernel_abi::types::Mode::new(0o444),
    )
    .unwrap();
    let inner_state = fd_epoll_state(SLOT, inner).unwrap();
    let outer_state = fd_epoll_state(SLOT, outer).unwrap();
    fd_epoll_ctl(SLOT, inner, EPOLL_CTL_ADD, mountinfo, POLLIN as u32, 0x42).unwrap();
    fd_epoll_ctl(SLOT, outer, EPOLL_CTL_ADD, inner, POLLIN as u32, 0x24).unwrap();
    assert_eq!(crate::fd::fd_poll(SLOT, inner, POLLIN), 0);

    crate::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    // Peeking the outer epoll must not consume the inner mountinfo edge.
    assert_eq!(crate::fd::fd_poll(SLOT, outer, POLLIN), POLLIN);
    assert_eq!(
        epoll_collect(SLOT, &outer_state, 8),
        [(POLLIN as u32, 0x24)]
    );
    assert_eq!(
        epoll_collect(SLOT, &inner_state, 8),
        [(POLLIN as u32, 0x42)]
    );
    assert_eq!(crate::fd::fd_poll(SLOT, outer, POLLIN), 0);

    fd_close(SLOT, mountinfo).unwrap();
    fd_close(SLOT, inner).unwrap();
    fd_close(SLOT, outer).unwrap();
    crate::vfs::umount("/tmp").unwrap();
    crate::vfs::umount("/proc").unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}
