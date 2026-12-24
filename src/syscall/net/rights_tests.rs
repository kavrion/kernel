//! Host tests for cross-slot `SCM_RIGHTS` descriptor delivery.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::Ucred;
use kernel_abi::syscall::nr;
use kernel_abi::types::seek;
use kernel_core::task::TaskState;

use crate::fd::{
    FD_MAX, POLLIN, fd_close, fd_close_all, fd_get_cloexec, fd_init, fd_is_open, fd_lseek,
    fd_memfd_alloc, fd_pipe, fd_poll, fd_read, fd_set_status_flags, fd_status_flags, fd_write,
};
use crate::net::{SO_ACCEPTCONN, SO_DOMAIN, SO_PEERCRED, SO_PROTOCOL, SO_TYPE, SOL_SOCKET};
use crate::process::test_support;
use crate::syscall::dispatch;

use super::tests::scratch;
use super::*;

const SV: usize = 0;
const SOCKADDR: usize = 16;
const ADDRLEN: usize = 128;
const SOCKADDR2: usize = 136;
const ADDRLEN2: usize = 248;
const DATA: usize = 256;
const MSGHDR: usize = 512;
const MSG_IOV: usize = 768;
const MSG_CONTROL: usize = 832;
const PAYLOAD: usize = 1536;
const RECV_PAYLOAD: usize = 2048;
const MSGHDR_CONTROLLEN: usize = 40;
const MSGHDR_FLAGS: usize = 48;

const AF_UNIX_DOMAIN: u64 = 1;

fn init_slots() -> u64 {
    test_support::clear();
    crate::vfs::init().unwrap();
    fd_close_all(0);
    fd_close_all(1);
    fd_init(0).unwrap();
    fd_init(1).unwrap();
    test_support::install(0, 1, TaskState::Running);
    test_support::install(1, 2, TaskState::Running);
    test_support::set_current(0);
    scratch::user_page()
}

fn cleanup_slots() {
    fd_close_all(0);
    fd_close_all(1);
    test_support::clear();
    fd_init(0).unwrap();
}

fn get_i32(page: u64, offset: usize) -> i32 {
    scratch::read_i32(page + offset as u64)
}

fn get_u32(page: u64, offset: usize) -> u32 {
    scratch::read_u32(page + offset as u64)
}

fn get_u64(page: u64, offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    scratch::read_bytes(page + offset as u64, &mut raw);
    u64::from_ne_bytes(raw)
}

fn put(page: u64, offset: usize, bytes: &[u8]) {
    scratch::write_bytes(page + offset as u64, bytes);
}

fn put_u32(page: u64, offset: usize, value: u32) {
    scratch::write_u32(page + offset as u64, value);
}

fn put_u64(page: u64, offset: usize, value: u64) {
    scratch::write_u64(page + offset as u64, value);
}

fn unix_address(page: u64, offset: usize, name: &[u8]) -> (u64, u32) {
    let mut raw = [0u8; unix::SOCKADDR_UN_LEN];
    raw[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
    raw[2..2 + name.len()].copy_from_slice(name);
    let length = 2 + name.len() + 1;
    scratch::write_bytes(page + offset as u64, &raw[..length]);
    (page + offset as u64, length as u32)
}

fn assert_unix_path(page: u64, offset: usize, length: u32, expected: &[u8]) {
    assert_eq!(length as usize, 2 + expected.len() + 1);
    let mut raw = alloc::vec![0u8; length as usize];
    scratch::read_bytes(page + offset as u64, &mut raw);
    assert_eq!(u16::from_ne_bytes([raw[0], raw[1]]), unix::AF_UNIX);
    assert_eq!(&raw[2..2 + expected.len()], expected);
    assert_eq!(raw[2 + expected.len()], 0);
}

fn put_iovec(page: u64, base: u64, length: u64) {
    put_u64(page, MSG_IOV, base);
    put_u64(page, MSG_IOV + 8, length);
}

fn put_msghdr(page: u64, iov_len: u64, control_len: u64) {
    scratch::write_bytes(page + MSGHDR as u64, &[0u8; 56]);
    put_u64(page, MSGHDR + 16, page + MSG_IOV as u64);
    put_u64(page, MSGHDR + 24, iov_len);
    put_u64(page, MSGHDR + 32, page + MSG_CONTROL as u64);
    put_u64(page, MSGHDR + 40, control_len);
}

/// Write one `SCM_RIGHTS` cmsg and return its aligned control space.
fn put_rights_cmsg(page: u64, fds: &[i32]) -> usize {
    let length = 16 + fds.len() * 4;
    let space = (length + 7) & !7;
    scratch::write_bytes(page + MSG_CONTROL as u64, &alloc::vec![0u8; space]);
    put_u64(page, MSG_CONTROL, length as u64);
    put(page, MSG_CONTROL + 8, &1i32.to_ne_bytes());
    put(page, MSG_CONTROL + 12, &1i32.to_ne_bytes());
    for (index, fd) in fds.iter().enumerate() {
        put(page, MSG_CONTROL + 16 + index * 4, &fd.to_ne_bytes());
    }
    space
}

fn sendmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
    dispatch(nr::SENDMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
}

fn recvmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
    dispatch(nr::RECVMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
}

fn getsockopt_i32(page: u64, fd: u64, option: u64) -> (i64, i32, u32) {
    put_u32(page, ADDRLEN, 4);
    let result = dispatch(
        nr::GETSOCKOPT,
        fd,
        SOL_SOCKET,
        option,
        page + DATA as u64,
        page + ADDRLEN as u64,
        0,
    );
    (result, get_i32(page, DATA), get_u32(page, ADDRLEN))
}

fn getsockopt_ucred(page: u64, fd: u64) -> (i64, Ucred, u32) {
    put_u32(page, ADDRLEN, 12);
    let result = dispatch(
        nr::GETSOCKOPT,
        fd,
        SOL_SOCKET,
        SO_PEERCRED,
        page + DATA as u64,
        page + ADDRLEN as u64,
        0,
    );
    let cred = Ucred {
        pid: get_i32(page, DATA),
        uid: get_u32(page, DATA + 4),
        gid: get_u32(page, DATA + 8),
    };
    (result, cred, get_u32(page, ADDRLEN))
}

fn getsockname_at(page: u64, fd: u64, sockaddr: usize, len: usize) -> (i64, u32) {
    put_u32(page, len, 128);
    let result = dispatch(
        nr::GETSOCKNAME,
        fd,
        page + sockaddr as u64,
        page + len as u64,
        0,
        0,
        0,
    );
    (result, if result == 0 { get_u32(page, len) } else { 0 })
}

fn cross_slot_pair(page: u64) -> (u64, u64) {
    let sv = page + SV as u64;
    assert_eq!(
        dispatch(
            nr::SOCKETPAIR,
            AF_UNIX_DOMAIN,
            SOCK_STREAM | SOCK_NONBLOCK,
            0,
            sv,
            0,
            0,
        ),
        0
    );
    let sender = get_i32(page, SV) as u64;
    let peer_in_sender = get_i32(page, SV + 4) as u64;
    let receiver = crate::fd::fd_dup_from(0, peer_in_sender, 1, false).unwrap();
    fd_close(0, peer_in_sender).unwrap();
    (sender, receiver)
}

struct TestSlot;

impl TestSlot {
    fn enter() -> Self {
        test_support::set_current(0);
        super::tests::set_test_slot(0);
        Self
    }

    fn set(&self, slot: usize) {
        test_support::set_current(slot);
        super::tests::set_test_slot(slot);
    }
}

impl Drop for TestSlot {
    fn drop(&mut self) {
        test_support::set_current(0);
        super::tests::clear_test_slot();
    }
}

#[test]
fn cross_slot_rights_listener_keeps_socket_semantics_and_accepts() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
    let slots = TestSlot::enter();
    let page = init_slots();
    let (transport_sender, transport_receiver) = cross_slot_pair(page);

    let name = b"/run/x-kernel-rights-cross-slot.sock";
    let (address, address_len) = unix_address(page, SOCKADDR, name);
    let listener = dispatch(
        nr::SOCKET,
        AF_UNIX_DOMAIN,
        SOCK_STREAM | SOCK_NONBLOCK,
        0,
        0,
        0,
        0,
    );
    assert!(listener >= 0, "listener socket: {listener}");
    let listener = listener as u64;
    assert_eq!(
        dispatch(nr::BIND, listener, address, address_len as u64, 0, 0, 0),
        0
    );
    assert_eq!(getsockopt_i32(page, listener, SO_ACCEPTCONN), (0, 0, 4));

    put(page, PAYLOAD, b"L");
    put_iovec(page, page + PAYLOAD as u64, 1);
    let space = put_rights_cmsg(page, &[listener as i32]);
    put_msghdr(page, 1, space as u64);
    assert_eq!(sendmsg_page(transport_sender, page, 0), 1);

    slots.set(1);
    put_iovec(page, page + RECV_PAYLOAD as u64, 64);
    put_msghdr(page, 1, 64);
    assert_eq!(recvmsg_page(transport_receiver, page, MSG_DONTWAIT), 1);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_CONTROLLEN), 24);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_FLAGS), 0);
    assert_eq!(get_u64(page, MSG_CONTROL), 20);
    assert_eq!(get_i32(page, MSG_CONTROL + 8), 1);
    assert_eq!(get_i32(page, MSG_CONTROL + 12), 1);
    let received = get_i32(page, MSG_CONTROL + 16) as u64;
    assert!(!fd_get_cloexec(1, received).unwrap());

    for (option, expected) in [
        (SO_DOMAIN, i32::from(AF_UNIX)),
        (SO_TYPE, SOCK_STREAM as i32),
        (SO_PROTOCOL, 0),
        (SO_ACCEPTCONN, 0),
    ] {
        assert_eq!(getsockopt_i32(page, received, option), (0, expected, 4));
    }
    assert_eq!(
        fd_status_flags(1, received).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    let (result, length) = getsockname_at(page, received, SOCKADDR2, ADDRLEN2);
    assert_eq!(result, 0);
    assert_unix_path(page, SOCKADDR2, length, name);

    // `listen` issued by the receiver updates the shared socket state.
    assert_eq!(dispatch(nr::LISTEN, received, 8, 0, 0, 0, 0), 0);
    assert_eq!(getsockopt_i32(page, received, SO_ACCEPTCONN), (0, 1, 4));
    slots.set(0);
    assert_eq!(getsockopt_i32(page, listener, SO_ACCEPTCONN), (0, 1, 4));
    fd_close(0, listener).unwrap();

    slots.set(1);
    assert_eq!(getsockopt_i32(page, received, SO_ACCEPTCONN), (0, 1, 4));
    assert_eq!(fd_poll(1, received, POLLIN), 0);
    assert_eq!(
        dispatch(
            nr::ACCEPT4,
            received,
            0,
            0,
            SOCK_NONBLOCK | SOCK_CLOEXEC,
            0,
            0,
        ),
        Errno::EAGAIN.as_i64()
    );

    slots.set(0);
    let sender_cred = crate::net::current_ucred();
    let client = dispatch(
        nr::SOCKET,
        AF_UNIX_DOMAIN,
        SOCK_STREAM | SOCK_NONBLOCK,
        0,
        0,
        0,
        0,
    );
    assert!(client >= 0, "client socket: {client}");
    let client = client as u64;
    assert_eq!(
        dispatch(nr::CONNECT, client, address, address_len as u64, 0, 0, 0),
        0
    );

    slots.set(1);
    assert_eq!(fd_poll(1, received, POLLIN) & POLLIN, POLLIN);
    let accepted = dispatch(
        nr::ACCEPT4,
        received,
        0,
        0,
        SOCK_NONBLOCK | SOCK_CLOEXEC,
        0,
        0,
    );
    assert!(accepted >= 0, "accept4 on received listener: {accepted}");
    let accepted = accepted as u64;
    assert!(fd_get_cloexec(1, accepted).unwrap());
    assert_ne!(
        fd_status_flags(1, accepted).unwrap() & OpenFlags::NONBLOCK.bits(),
        0
    );
    let (result, length) = getsockname_at(page, accepted, SOCKADDR2, ADDRLEN2);
    assert_eq!(result, 0);
    assert_unix_path(page, SOCKADDR2, length, name);
    let (result, cred, length) = getsockopt_ucred(page, accepted);
    assert_eq!((result, length), (0, 12));
    assert_eq!(cred.pid, sender_cred.pid);
    assert_eq!(cred.uid, sender_cred.uid);
    assert_eq!(cred.gid, sender_cred.gid);

    assert_eq!(fd_write(0, client, b"ping").unwrap(), 4);
    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(1, accepted, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"ping");
    assert_eq!(fd_write(1, accepted, b"pong").unwrap(), 4);
    assert_eq!(fd_read(0, client, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"pong");
    assert_eq!(dispatch(nr::SHUTDOWN, accepted, 1, 0, 0, 0, 0), 0);
    assert_eq!(fd_read(0, client, &mut buffer).unwrap(), 0);

    fd_close(0, client).unwrap();
    fd_close(1, accepted).unwrap();
    fd_close(1, received).unwrap();
    fd_close(0, transport_sender).unwrap();
    fd_close(1, transport_receiver).unwrap();
    cleanup_slots();
}

#[test]
fn cross_slot_rights_pipe_and_file_share_flags_and_cursor() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
    let slots = TestSlot::enter();
    let page = init_slots();
    let (transport_sender, transport_receiver) = cross_slot_pair(page);

    let (pipe_read, pipe_write) = fd_pipe(0, false, false).unwrap();
    let file = fd_memfd_alloc(0, false, false).unwrap();
    assert_eq!(fd_write(0, file, b"abcdef").unwrap(), 6);
    assert_eq!(fd_lseek(0, file, 2, seek::SET).unwrap(), 2);

    put(page, PAYLOAD, b"pfr");
    put_iovec(page, page + PAYLOAD as u64, 3);
    let space = put_rights_cmsg(page, &[pipe_read as i32, pipe_write as i32, file as i32]);
    put_msghdr(page, 1, space as u64);
    assert_eq!(sendmsg_page(transport_sender, page, 0), 3);

    // Close the write end before receiving: the queued shared reference must keep it
    // alive until delivery, and the receiver must end up with the only copy.
    fd_close(0, pipe_write).unwrap();

    slots.set(1);
    put_iovec(page, page + RECV_PAYLOAD as u64, 16);
    put_msghdr(page, 1, 64);
    assert_eq!(recvmsg_page(transport_receiver, page, MSG_DONTWAIT), 3);
    let mut payload = [0u8; 3];
    scratch::read_bytes(page + RECV_PAYLOAD as u64, &mut payload);
    assert_eq!(&payload, b"pfr");
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_CONTROLLEN), 32);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_FLAGS), 0);
    assert_eq!(get_u64(page, MSG_CONTROL), 28);
    assert_eq!(get_i32(page, MSG_CONTROL + 8), 1);
    assert_eq!(get_i32(page, MSG_CONTROL + 12), 1);
    let received_read = get_i32(page, MSG_CONTROL + 16) as u64;
    let received_write = get_i32(page, MSG_CONTROL + 20) as u64;
    let received_file = get_i32(page, MSG_CONTROL + 24) as u64;
    for fd in [received_read, received_write, received_file] {
        assert!(!fd_get_cloexec(1, fd).unwrap());
    }
    for offset in 1..=3 {
        assert!(!fd_is_open(0, (FD_MAX - offset) as u64));
    }

    // O_NONBLOCK belongs to the shared pipe end: setting it in the receiver is
    // visible through the sender's still-open duplicate.
    assert_eq!(fd_status_flags(1, received_read).unwrap(), 0);
    fd_set_status_flags(1, received_read, OpenFlags::NONBLOCK.bits()).unwrap();
    assert_eq!(
        fd_status_flags(0, pipe_read).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );

    // Data written through the received write end reaches the sender's read
    // end, and both ends keep working after the sender originals close.
    assert_eq!(fd_write(1, received_write, b"pipe-data").unwrap(), 9);
    let mut buffer = [0u8; 16];
    assert_eq!(fd_read(0, pipe_read, &mut buffer).unwrap(), 9);
    assert_eq!(&buffer[..9], b"pipe-data");

    // The regular-file cursor is shared in both directions.
    assert_eq!(fd_read(1, received_file, &mut buffer[..2]).unwrap(), 2);
    assert_eq!(&buffer[..2], b"cd");
    assert_eq!(fd_read(0, file, &mut buffer[..2]).unwrap(), 2);
    assert_eq!(&buffer[..2], b"ef");
    assert_eq!(fd_lseek(0, file, 1, seek::SET).unwrap(), 1);
    assert_eq!(fd_read(1, received_file, &mut buffer[..1]).unwrap(), 1);
    assert_eq!(&buffer[..1], b"b");

    fd_close(0, pipe_read).unwrap();
    fd_close(0, file).unwrap();
    assert_eq!(fd_lseek(1, received_file, 0, seek::SET).unwrap(), 0);
    assert_eq!(fd_read(1, received_file, &mut buffer[..3]).unwrap(), 3);
    assert_eq!(&buffer[..3], b"abc");
    assert_eq!(fd_write(1, received_write, b"tail").unwrap(), 4);
    assert_eq!(fd_read(1, received_read, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"tail");

    fd_close(1, received_read).unwrap();
    fd_close(1, received_write).unwrap();
    fd_close(1, received_file).unwrap();
    fd_close(0, transport_sender).unwrap();
    fd_close(1, transport_receiver).unwrap();
    cleanup_slots();
}

#[test]
fn scm_rights_send_does_not_depend_on_sender_nofile_limit() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
    let slots = TestSlot::enter();
    let page = init_slots();
    test_support::set_nofile_soft_limit(0, 64);
    let (transport_sender, transport_receiver) = cross_slot_pair(page);

    let file = fd_memfd_alloc(0, false, false).unwrap();
    assert_eq!(fd_write(0, file, b"low-nofile").unwrap(), 10);

    put(page, PAYLOAD, b"f");
    put_iovec(page, page + PAYLOAD as u64, 1);
    let space = put_rights_cmsg(page, &[file as i32]);
    put_msghdr(page, 1, space as u64);
    assert_eq!(sendmsg_page(transport_sender, page, 0), 1);

    slots.set(1);
    put_iovec(page, page + RECV_PAYLOAD as u64, 16);
    put_msghdr(page, 1, 64);
    assert_eq!(recvmsg_page(transport_receiver, page, MSG_DONTWAIT), 1);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_FLAGS), 0);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_CONTROLLEN), 24);
    let received = get_i32(page, MSG_CONTROL + 16) as u64;
    assert_eq!(fd_lseek(1, received, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 16];
    assert_eq!(fd_read(1, received, &mut buffer).unwrap(), 10);
    assert_eq!(&buffer[..10], b"low-nofile");

    fd_close(1, received).unwrap();
    fd_close(0, file).unwrap();
    fd_close(0, transport_sender).unwrap();
    fd_close(1, transport_receiver).unwrap();
    cleanup_slots();
}

#[test]
fn scm_rights_receive_respects_receiver_nofile_limit() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = test_support::TABLE_TEST_LOCK.lock();
    let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
    let slots = TestSlot::enter();
    let page = init_slots();
    let (transport_sender, transport_receiver) = cross_slot_pair(page);
    // Receiver slot 1 already holds fds 0..=3 (console + transport peer), so a
    // soft limit of 5 leaves exactly slot 4 available for one passed fd.
    test_support::set_nofile_soft_limit(1, 5);

    let first = fd_memfd_alloc(0, false, false).unwrap();
    let second = fd_memfd_alloc(0, false, false).unwrap();
    put(page, PAYLOAD, b"r");
    put_iovec(page, page + PAYLOAD as u64, 1);
    let space = put_rights_cmsg(page, &[first as i32, second as i32]);
    put_msghdr(page, 1, space as u64);
    assert_eq!(sendmsg_page(transport_sender, page, 0), 1);

    slots.set(1);
    put_iovec(page, page + RECV_PAYLOAD as u64, 16);
    put_msghdr(page, 1, 64);
    assert_eq!(recvmsg_page(transport_receiver, page, MSG_DONTWAIT), 1);
    assert_ne!(get_u32(page, MSGHDR + MSGHDR_FLAGS) & MSG_CTRUNC, 0);
    assert_eq!(get_u32(page, MSGHDR + MSGHDR_CONTROLLEN), 24);
    let received = get_i32(page, MSG_CONTROL + 16) as u64;
    assert_eq!(received, 4);
    assert!(fd_is_open(1, 4));
    assert!(!fd_is_open(1, 5));

    fd_close(1, received).unwrap();
    fd_close(0, first).unwrap();
    fd_close(0, second).unwrap();
    fd_close(0, transport_sender).unwrap();
    fd_close(1, transport_receiver).unwrap();
    cleanup_slots();
}
