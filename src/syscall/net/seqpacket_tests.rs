//! Host tests for `AF_UNIX` `SOCK_SEQPACKET` syscalls.
//!
//! These tests drive the real dispatcher with the shared scratch user page:
//! descriptor flags, `SO_TYPE`/`SO_ACCEPTCONN`, message boundaries and
//! truncation, non-blocking reads and accepts, pathname/abstract
//! `bind`/`listen`/`connect`/`accept4`, EOF/close, poll/epoll readiness and
//! `sendmsg`/`recvmsg` `SCM_RIGHTS` delivery.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::nr;
use kernel_core::KernelError;

use crate::fd::{
    POLLHUP, POLLIN, POLLOUT, fd_close, fd_close_all, fd_get_cloexec, fd_init, fd_poll, fd_read,
    fd_status_flags, fd_write,
};
use crate::net::{SO_ACCEPTCONN, SO_DOMAIN, SO_TYPE};
use crate::syscall::dispatch;

use super::tests::scratch;
use super::*;

const SOCKADDR: usize = 16;
const ADDRLEN: usize = 128;
const SOCKADDR2: usize = 136;
const ADDRLEN2: usize = 248;
const DATA: usize = 256;
const MSGHDR: usize = 512;
const MSG_IOV: usize = 768;
const MSG_CONTROL: usize = 832;
const PAYLOAD: usize = 1536;

const AF_UNIX_DOMAIN: u64 = 1;

fn setup() -> u64 {
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    scratch::user_page()
}

fn cleanup() {
    fd_close_all(0);
    fd_init(0).unwrap();
}

fn get_i32(page: u64, offset: usize) -> i32 {
    scratch::read_i32(page + offset as u64)
}

fn get_u32(page: u64, offset: usize) -> u32 {
    scratch::read_u32(page + offset as u64)
}

fn put_u32(page: u64, offset: usize, value: u32) {
    scratch::write_u32(page + offset as u64, value);
}

fn bytes(page: u64, offset: usize, length: usize) -> alloc::vec::Vec<u8> {
    let mut buffer = alloc::vec![0u8; length];
    scratch::read_bytes(page + offset as u64, &mut buffer);
    buffer
}

fn unix_address(page: u64, offset: usize, name: &[u8], abstract_namespace: bool) -> (u64, u32) {
    let mut raw = [0u8; unix::SOCKADDR_UN_LEN];
    raw[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
    let length = if abstract_namespace {
        raw[2] = 0;
        raw[3..3 + name.len()].copy_from_slice(name);
        3 + name.len()
    } else {
        raw[2..2 + name.len()].copy_from_slice(name);
        2 + name.len() + 1
    };
    scratch::write_bytes(page + offset as u64, &raw[..length]);
    (page + offset as u64, length as u32)
}

fn new_unix_socket(kind: u64) -> u64 {
    let fd = dispatch(nr::SOCKET, AF_UNIX_DOMAIN, kind, 0, 0, 0, 0);
    assert!(fd >= 0, "AF_UNIX socket type {kind}: {fd}");
    fd as u64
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

fn assert_unix_path(page: u64, length: u32, expected: &[u8], offset: usize) {
    assert_eq!(length as usize, 2 + expected.len() + 1);
    let raw = bytes(page, offset, 2 + expected.len() + 1);
    assert_eq!(u16::from_ne_bytes([raw[0], raw[1]]), 1);
    assert_eq!(&raw[2..2 + expected.len()], expected);
    assert_eq!(raw[2 + expected.len()], 0);
}

fn put_u64(page: u64, offset: usize, value: u64) {
    scratch::write_u64(page + offset as u64, value);
}

fn put_msghdr(
    page: u64,
    name_ptr: u64,
    name_len: u32,
    iov_ptr: u64,
    iov_len: u64,
    control_ptr: u64,
    control_len: u64,
) {
    scratch::write_bytes(page + MSGHDR as u64, &[0u8; 56]);
    put_u64(page, MSGHDR, name_ptr);
    put_u32(page, MSGHDR + 8, name_len);
    put_u64(page, MSGHDR + 16, iov_ptr);
    put_u64(page, MSGHDR + 24, iov_len);
    put_u64(page, MSGHDR + 32, control_ptr);
    put_u64(page, MSGHDR + 40, control_len);
}

fn put_iovec(page: u64, index: usize, base: u64, len: u64) {
    put_u64(page, MSG_IOV + index * 16, base);
    put_u64(page, MSG_IOV + index * 16 + 8, len);
}

fn put_rights_cmsg(page: u64, offset: usize, fds: &[i32]) -> usize {
    let length = 16 + fds.len() * 4;
    scratch::write_bytes(page + offset as u64, &[0u8; 64]);
    scratch::write_bytes(page + offset as u64, &length.to_ne_bytes());
    scratch::write_bytes(page + offset as u64 + 8, &1i32.to_ne_bytes());
    scratch::write_bytes(page + offset as u64 + 12, &1i32.to_ne_bytes());
    for (index, fd) in fds.iter().enumerate() {
        scratch::write_bytes(
            page + offset as u64 + 16 + index as u64 * 4,
            &fd.to_ne_bytes(),
        );
    }
    length
}

fn sendmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
    dispatch(nr::SENDMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
}

fn recvmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
    dispatch(nr::RECVMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
}

#[test]
fn seqpacket_socket_type_flags_and_options() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();

    let fd = new_unix_socket(SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK);
    assert!(fd_get_cloexec(0, fd).unwrap());
    assert_eq!(fd_status_flags(0, fd).unwrap(), OpenFlags::NONBLOCK.bits());
    for (option, expected) in [
        (SO_TYPE, SOCK_SEQPACKET as i32),
        (SO_DOMAIN, i32::from(AF_UNIX)),
        (SO_PROTOCOL, 0),
        (SO_ACCEPTCONN, 0),
    ] {
        assert_eq!(getsockopt_i32(page, fd, option), (0, expected, 4));
    }
    assert_eq!(
        dispatch(nr::SOCKET, AF_UNIX_DOMAIN, SOCK_SEQPACKET, 6, 0, 0, 0),
        Errno::EPROTONOSUPPORT.as_i64()
    );
    assert_eq!(
        dispatch(nr::SOCKET, AF_UNIX_DOMAIN, 6, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    fd_close(0, fd).unwrap();
    cleanup();
}

#[test]
fn seqpacket_socketpair_boundaries_nonblock_eof_poll_and_epoll() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let sv = page;
    assert_eq!(
        dispatch(
            nr::SOCKETPAIR,
            AF_UNIX_DOMAIN,
            SOCK_SEQPACKET | SOCK_NONBLOCK,
            0,
            sv,
            0,
            0
        ),
        0
    );
    let first = get_i32(page, 0) as u64;
    let second = get_i32(page, 4) as u64;
    let flags = OpenFlags::NONBLOCK.bits();
    assert_eq!(fd_status_flags(0, first).unwrap(), flags);
    assert_eq!(fd_status_flags(0, second).unwrap(), flags);
    assert_eq!(
        fd_read(0, second, &mut [0u8; 8]).unwrap_err(),
        KernelError::Abi(Errno::EAGAIN)
    );
    assert_eq!(fd_poll(0, second, POLLIN | POLLOUT), POLLOUT);

    let epfd = crate::fd::fd_epoll_create(0, false).unwrap();
    crate::fd::fd_epoll_ctl(
        0,
        epfd,
        crate::fd::EPOLL_CTL_ADD,
        second,
        POLLIN as u32,
        0x55,
    )
    .unwrap();
    let state = crate::fd::fd_epoll_state(0, epfd).unwrap();
    assert!(crate::fd::epoll_collect(0, &state, 8).is_empty());

    assert_eq!(fd_write(0, first, b"first").unwrap(), 5);
    assert_eq!(fd_write(0, first, b"second").unwrap(), 6);
    let ready = crate::fd::epoll_collect(0, &state, 8);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].0 & POLLIN as u32, POLLIN as u32);
    assert_eq!(ready[0].1, 0x55);

    let mut small = [0u8; 3];
    assert_eq!(fd_read(0, second, &mut small).unwrap(), 3);
    assert_eq!(&small, b"fir");
    let mut full = [0u8; 16];
    assert_eq!(fd_read(0, second, &mut full).unwrap(), 6);
    assert_eq!(&full[..6], b"second");
    assert_eq!(
        fd_read(0, second, &mut full).unwrap_err(),
        KernelError::Abi(Errno::EAGAIN)
    );

    fd_close(0, first).unwrap();
    let revents = fd_poll(0, second, POLLIN | POLLOUT);
    assert_ne!(revents & POLLIN, 0, "EOF readable: {revents:#x}");
    assert_ne!(revents & POLLHUP, 0, "closed peer hangs up: {revents:#x}");
    assert_eq!(fd_read(0, second, &mut full).unwrap(), 0);

    fd_close(0, second).unwrap();
    fd_close(0, epfd).unwrap();
    cleanup();
}

#[test]
fn seqpacket_bind_listen_connect_accept_nonblock_syscalls() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let name = b"/run/x-kernel-unix-seqpacket.sock";
    let (address, length) = unix_address(page, SOCKADDR, name, false);

    let server = new_unix_socket(SOCK_SEQPACKET | SOCK_NONBLOCK);
    assert_eq!(
        dispatch(nr::LISTEN, server, 4, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::BIND, server, address, length as u64, 0, 0, 0),
        0
    );
    let duplicate = new_unix_socket(SOCK_SEQPACKET);
    assert_eq!(
        dispatch(nr::BIND, duplicate, address, length as u64, 0, 0, 0),
        Errno::EADDRINUSE.as_i64()
    );
    assert_eq!(dispatch(nr::LISTEN, server, 4, 0, 0, 0, 0), 0);
    assert_eq!(
        getsockopt_i32(page, server, SO_TYPE),
        (0, SOCK_SEQPACKET as i32, 4)
    );
    assert_eq!(getsockopt_i32(page, server, SO_ACCEPTCONN), (0, 1, 4));

    put_u32(page, ADDRLEN, 128);
    assert_eq!(
        dispatch(
            nr::GETSOCKNAME,
            server,
            page + SOCKADDR as u64,
            page + ADDRLEN as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_unix_path(page, get_u32(page, ADDRLEN), name, SOCKADDR);

    // Empty non-blocking listener accepts report EAGAIN and poll is idle.
    assert_eq!(
        dispatch(nr::ACCEPT, server, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(fd_poll(0, server, POLLIN), 0);

    let client = new_unix_socket(SOCK_SEQPACKET);
    assert_eq!(
        dispatch(nr::CONNECT, client, address, length as u64, 0, 0, 0),
        0
    );
    assert_eq!(fd_poll(0, server, POLLIN), POLLIN);
    put_u32(page, ADDRLEN2, 128);
    assert_eq!(
        dispatch(
            nr::GETPEERNAME,
            client,
            page + SOCKADDR2 as u64,
            page + ADDRLEN2 as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_unix_path(page, get_u32(page, ADDRLEN2), name, SOCKADDR2);

    put_u32(page, ADDRLEN2, 128);
    let accepted = dispatch(
        nr::ACCEPT4,
        server,
        page + SOCKADDR2 as u64,
        page + ADDRLEN2 as u64,
        SOCK_CLOEXEC | SOCK_NONBLOCK,
        0,
        0,
    );
    assert!(accepted >= 0, "accept4: {accepted}");
    let accepted = accepted as u64;
    assert!(fd_get_cloexec(0, accepted).unwrap());
    assert_eq!(
        fd_status_flags(0, accepted).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(fd_poll(0, server, POLLIN), 0);

    put_u32(page, ADDRLEN, 128);
    assert_eq!(
        dispatch(
            nr::GETSOCKNAME,
            accepted,
            page + SOCKADDR as u64,
            page + ADDRLEN as u64,
            0,
            0,
            0
        ),
        0
    );
    assert_unix_path(page, get_u32(page, ADDRLEN), name, SOCKADDR);

    assert_eq!(fd_write(0, client, b"one").unwrap(), 3);
    assert_eq!(fd_write(0, client, b"two").unwrap(), 3);
    let mut buf = [0u8; 8];
    assert_eq!(fd_read(0, accepted, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"one");
    assert_eq!(fd_read(0, accepted, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"two");
    assert_eq!(fd_write(0, accepted, b"reply").unwrap(), 5);
    assert_eq!(fd_read(0, client, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"reply");

    assert_eq!(dispatch(nr::SHUTDOWN, accepted, 1, 0, 0, 0, 0), 0);
    assert_eq!(fd_read(0, client, &mut buf).unwrap(), 0);
    assert_eq!(
        dispatch(nr::SENDTO, accepted, page + PAYLOAD as u64, 1, 0, 0, 0),
        Errno::EPIPE.as_i64()
    );

    fd_close(0, accepted).unwrap();
    fd_close(0, client).unwrap();
    fd_close(0, duplicate).unwrap();
    fd_close(0, server).unwrap();
    cleanup();
}

#[test]
fn seqpacket_abstract_labels_and_error_paths() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let name = b"x-kernel-abstract-seqpacket";
    let (address, length) = unix_address(page, SOCKADDR, name, true);
    let server = new_unix_socket(SOCK_SEQPACKET | SOCK_NONBLOCK);
    assert_eq!(
        dispatch(nr::BIND, server, address, length as u64, 0, 0, 0),
        0
    );
    assert_eq!(dispatch(nr::LISTEN, server, 2, 0, 0, 0, 0), 0);

    let wrong = new_unix_socket(SOCK_STREAM);
    assert_eq!(
        dispatch(nr::CONNECT, wrong, address, length as u64, 0, 0, 0),
        Errno::EPROTOTYPE.as_i64()
    );
    let client = new_unix_socket(SOCK_SEQPACKET);
    assert_eq!(
        dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 1, 0, 0, 0),
        Errno::ENOTCONN.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::SENDTO,
            client,
            page + PAYLOAD as u64,
            1,
            0,
            address,
            length as u64
        ),
        Errno::EISCONN.as_i64()
    );
    assert_eq!(
        dispatch(nr::SHUTDOWN, client, 0, 0, 0, 0, 0),
        Errno::ENOTCONN.as_i64()
    );
    put_u32(page, ADDRLEN, 128);
    assert_eq!(
        dispatch(
            nr::GETPEERNAME,
            client,
            page + SOCKADDR2 as u64,
            page + ADDRLEN2 as u64,
            0,
            0,
            0
        ),
        Errno::ENOTCONN.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::CONNECT,
            client,
            page + SOCKADDR as u64,
            length as u64,
            0,
            0,
            0
        ),
        0
    );
    let accepted = dispatch(nr::ACCEPT, server, 0, 0, 0, 0, 0);
    assert!(accepted >= 0, "accept: {accepted}");
    let accepted = accepted as u64;
    assert_eq!(fd_write(0, client, b"abs").unwrap(), 3);
    let mut buf = [0u8; 8];
    assert_eq!(fd_read(0, accepted, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abs");

    // Data sockets reject listen; unbound seqpacket reach misses refused.
    let datagram = new_unix_socket(SOCK_DGRAM);
    assert_eq!(
        dispatch(nr::LISTEN, datagram, 2, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    let lone = new_unix_socket(SOCK_SEQPACKET);
    assert_eq!(
        dispatch(nr::ACCEPT, lone, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    let (missing, missing_len) = unix_address(page, SOCKADDR2, b"/run/missing-seqpacket", false);
    assert_eq!(
        dispatch(nr::CONNECT, lone, missing, missing_len as u64, 0, 0, 0),
        Errno::ECONNREFUSED.as_i64()
    );

    for fd in [accepted, client, wrong, server, datagram, lone] {
        fd_close(0, fd).unwrap();
    }
    cleanup();
}

#[test]
fn seqpacket_sendmsg_recvmsg_rights_and_truncation() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let sv = page;
    assert_eq!(
        dispatch(
            nr::SOCKETPAIR,
            AF_UNIX_DOMAIN,
            SOCK_SEQPACKET | SOCK_NONBLOCK,
            0,
            sv,
            0,
            0
        ),
        0
    );
    let sender = get_i32(page, 0) as u64;
    let receiver = get_i32(page, 4) as u64;

    let (read_end, write_end) = crate::fd::fd_pipe(0, false, false).unwrap();
    scratch::write_bytes(page + PAYLOAD as u64, b"rights");
    put_iovec(page, 0, page + PAYLOAD as u64, 6);
    let cmsg_len = put_rights_cmsg(page, MSG_CONTROL, &[read_end as i32]);
    put_msghdr(
        page,
        0,
        0,
        page + MSG_IOV as u64,
        1,
        page + MSG_CONTROL as u64,
        24,
    );
    assert_eq!(sendmsg_page(sender, page, 0), 6);
    assert_eq!(cmsg_len, 20);
    fd_close(0, read_end).unwrap();

    put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 16);
    put_msghdr(
        page,
        0,
        0,
        page + MSG_IOV as u64,
        1,
        page + MSG_CONTROL as u64,
        64,
    );
    assert_eq!(recvmsg_page(receiver, page, MSG_DONTWAIT), 6);
    assert_eq!(&bytes(page, PAYLOAD + 128, 6)[..], b"rights");
    assert_eq!(get_u32(page, MSGHDR + 40) as usize, 24);
    assert_eq!(get_u32(page, MSGHDR + 48) & MSG_CTRUNC, 0);
    let mut raw_len = [0u8; 8];
    scratch::read_bytes(page + MSG_CONTROL as u64, &mut raw_len);
    assert_eq!(usize::from_ne_bytes(raw_len), 20);
    assert_eq!(get_i32(page, MSG_CONTROL + 12), 1);
    let received_fd = get_i32(page, MSG_CONTROL + 16) as u64;
    assert_eq!(fd_write(0, write_end, b"pipe").unwrap(), 4);
    let mut pipe_buf = [0u8; 8];
    assert_eq!(fd_read(0, received_fd, &mut pipe_buf).unwrap(), 4);
    assert_eq!(&pipe_buf[..4], b"pipe");

    // A short iovec truncates one message and reports MSG_TRUNC; the next
    // receive starts at the next message boundary.
    scratch::write_bytes(page + PAYLOAD as u64, b"abcdef");
    assert_eq!(fd_write(0, sender, b"abcdef").unwrap(), 6);
    assert_eq!(fd_write(0, sender, b"next").unwrap(), 4);
    put_iovec(page, 0, page + (PAYLOAD + 160) as u64, 2);
    put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
    assert_eq!(recvmsg_page(receiver, page, MSG_DONTWAIT), 2);
    assert_eq!(&bytes(page, PAYLOAD + 160, 2)[..], b"ab");
    assert_ne!(get_u32(page, MSGHDR + 48) & MSG_TRUNC, 0);
    put_iovec(page, 0, page + (PAYLOAD + 192) as u64, 16);
    put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
    assert_eq!(recvmsg_page(receiver, page, MSG_DONTWAIT), 4);
    assert_eq!(&bytes(page, PAYLOAD + 192, 4)[..], b"next");
    assert_eq!(get_u32(page, MSGHDR + 48) & MSG_TRUNC, 0);

    fd_close(0, received_fd).unwrap();
    fd_close(0, write_end).unwrap();
    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}
