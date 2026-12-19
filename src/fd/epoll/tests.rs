//! Host tests for epoll control operations and readiness.

use super::*;
use crate::fd::{
    POLLIN, fd_close, fd_close_all, fd_init, fd_lseek, fd_memfd_alloc, fd_open, fd_pipe, fd_read,
    fd_write,
};
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Mode, seek};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_ctl_add_mod_del_and_errors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    assert!(crate::fd::fd_get_cloexec(SLOT, epfd).unwrap());
    assert_eq!(
        fd_read(SLOT, epfd, &mut [0u8; 4]).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_write(SLOT, epfd, b"x").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_lseek(SLOT, epfd, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();

    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0x11).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0).unwrap_err(),
        KernelError::Abi(Errno::EEXIST)
    );
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_MOD, read_fd, POLLIN as u32, 0x22).unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_DEL, read_fd, 0, 0).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_DEL, read_fd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::ENOENT)
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_MOD, read_fd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::ENOENT)
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, 9, read_fd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, 63, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, epfd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, read_fd, EPOLL_CTL_ADD, write_fd, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_ctl_rejects_regular_files_and_accepts_memfd() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let file = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, file, POLLIN as u32, 0).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    fd_close(SLOT, file).unwrap();

    // Anonymous memfd files are shmem-backed and support poll.
    let memfd = fd_memfd_alloc(SLOT, false, false).unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, memfd, POLLIN as u32, 1).unwrap();
    assert!(!epoll_collect(SLOT, &fd_epoll_state(SLOT, epfd).unwrap(), 8).is_empty());
    fd_close(SLOT, memfd).unwrap();
}

#[test]
fn epoll_ctl_accepts_hostname_sysctl_without_spurious_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let _ = crate::vfs::umount("/proc");
    crate::vfs::mount("/proc", "proc", "proc", 0).unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let hostname = fd_open(
        SLOT,
        "/proc/sys/kernel/hostname",
        OpenFlags::RDONLY,
        Mode::new(0o644),
    )
    .unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, hostname, 0x0002, 0x73).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_close(SLOT, hostname).unwrap();
    fd_close(SLOT, epfd).unwrap();
    crate::vfs::umount("/proc").unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_reports_one_edge_until_readiness_cycles() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        read_fd,
        POLLIN as u32 | EPOLLET,
        0xee,
    )
    .unwrap();

    // Not ready yet: the first write produces exactly one edge.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"a").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);
    // Still readable with no new activity: no duplicate report.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // New data arriving while the pipe is still readable is a fresh
    // wakeup and reports again, as Linux EPOLLET does.
    fd_write(SLOT, write_fd, b"b").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // Draining to empty re-arms the interest; new data reports again.
    let mut bytes = [0u8; 2];
    assert_eq!(fd_read(SLOT, read_fd, &mut bytes).unwrap(), 2);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"c").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xee)]);

    // Re-arming through EPOLL_CTL_MOD forgets the previous edge; the
    // descriptor is still readable so it is reported once more.
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_MOD,
        read_fd,
        POLLIN as u32 | EPOLLET,
        0xef,
    )
    .unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xef)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_collect_reports_pipe_readiness_and_data() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0xabc).unwrap();

    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"x").unwrap();
    let ready = epoll_collect(SLOT, &state, 8);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].0 & POLLIN as u32, POLLIN as u32);
    assert_eq!(ready[0].1, 0xabc);

    // Closing the watched descriptor removes the stale interest.
    fd_close(SLOT, read_fd).unwrap();
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    assert_eq!(state.len(), 0);

    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn mountinfo_epoll_reports_one_edge_per_mount_change() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let _ = crate::vfs::umount("/proc");
    crate::vfs::mount("/proc", "proc", "proc", 0).unwrap();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let mountinfo = fd_open(
        SLOT,
        "/proc/self/mountinfo",
        OpenFlags::RDONLY,
        Mode::new(0o444),
    )
    .unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, mountinfo, POLLIN as u32, 0x42).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    // Opening the file snapshots the current generation: no initial edge.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    crate::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x42)]);
    // Edge-triggered: the same generation is not reported twice.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    crate::vfs::umount("/tmp").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x42)]);

    // Other regular files remain rejected with EPERM.
    let hello = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, hello, POLLIN as u32, 0).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    fd_close(SLOT, hello).unwrap();
    fd_close(SLOT, mountinfo).unwrap();
    fd_close(SLOT, epfd).unwrap();
    crate::vfs::umount("/proc").unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_ignores_unrelated_descriptor_activity() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_a, write_a) = fd_pipe(SLOT, false, false).unwrap();
    let (read_b, write_b) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        read_a,
        POLLIN as u32 | EPOLLET,
        0xa,
    )
    .unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        read_b,
        POLLIN as u32 | EPOLLET,
        0xb,
    )
    .unwrap();

    fd_write(SLOT, write_a, b"one").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xa)]);
    // Activity on B must not re-arm the still-ready A.
    fd_write(SLOT, write_b, b"two").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xb)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // A partial read on A leaves it ready with fewer bytes: that is not
    // new data and must not produce an edge on its own.
    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_a, &mut byte).unwrap(), 1);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    // New bytes arriving while A stays readable do form a new edge.
    fd_write(SLOT, write_a, b"more").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0xa)]);

    fd_close(SLOT, read_a).unwrap();
    fd_close(SLOT, write_a).unwrap();
    fd_close(SLOT, read_b).unwrap();
    fd_close(SLOT, write_b).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_oneshot_disarms_until_mod() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        read_fd,
        POLLIN as u32 | EPOLLONESHOT,
        0x55,
    )
    .unwrap();

    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"x").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x55)]);
    // Still readable, but disarmed after the one-shot delivery.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // A readiness cycle does not rearm a one-shot registration.
    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_fd, &mut byte).unwrap(), 1);
    fd_write(SLOT, write_fd, b"y").unwrap();
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // MOD rearms it and reports the current readiness once.
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_MOD,
        read_fd,
        POLLIN as u32 | EPOLLONESHOT,
        0x66,
    )
    .unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x66)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_eventfd_counter_edges_are_per_registration() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let first = crate::fd::fd_eventfd(SLOT, 0, 0).unwrap();
    let second = crate::fd::fd_eventfd(SLOT, 0, 0).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        first,
        POLLIN as u32 | EPOLLET,
        0x1,
    )
    .unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EPOLL_CTL_ADD,
        second,
        POLLIN as u32 | EPOLLET,
        0x2,
    )
    .unwrap();
    let one = 1u64.to_le_bytes();
    fd_write(SLOT, first, &one).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x1)]);
    let two = 2u64.to_le_bytes();
    fd_write(SLOT, second, &two).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x2)]);
    // More counter data on the first eventfd is a fresh edge.
    fd_write(SLOT, first, &one).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(POLLIN as u32, 0x1)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, first).unwrap();
    fd_close(SLOT, second).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_drops_stale_interest_when_fd_number_is_reused() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, read_fd, POLLIN as u32, 0x11).unwrap();

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    let (new_read, new_write) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(new_read, read_fd);
    // The closed descriptor's interest must not make ADD fail with EEXIST.
    fd_epoll_ctl(SLOT, epfd, EPOLL_CTL_ADD, new_read, POLLIN as u32, 0x22).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_write(SLOT, new_write, b"x").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 4), [(POLLIN as u32, 0x22)]);

    // A closed and reused descriptor is dropped during collection too.
    fd_close(SLOT, new_read).unwrap();
    fd_close(SLOT, new_write).unwrap();
    let (third_read, third_write) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(third_read, new_read);
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_close(SLOT, third_read).unwrap();
    fd_close(SLOT, third_write).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}
