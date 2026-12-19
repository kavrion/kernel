//! Host tests for ICMP ping/raw socket creation and `SO_PEERGROUPS`.

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_abi::syscall::nr;

use crate::fd::{fd_close, fd_close_all, fd_init, fd_socket};
use crate::net::{
    NetSocket, SO_DOMAIN, SO_ERROR, SO_PEERGROUPS, SO_PROTOCOL, SO_RCVBUF, SO_TYPE, SOL_SOCKET,
};
use crate::syscall::dispatch;

use super::tests::scratch;
use super::*;

const SV: usize = 0;
const SOCKADDR: usize = 16;
const ADDRLEN: usize = 64;
const DATA: usize = 256;

fn setup() -> u64 {
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    scratch::user_page()
}

fn cleanup() {
    fd_close_all(0);
    fd_init(0).unwrap();
}

fn socket(domain: u64, kind: u64, protocol: u64) -> i64 {
    dispatch(nr::SOCKET, domain, kind, protocol, 0, 0, 0)
}

fn put_sockaddr_in(page: u64, ip: [u8; 4], port: u16) -> u64 {
    let mut bytes = [0u8; 16];
    bytes[0..2].copy_from_slice(&2u16.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&ip);
    scratch::write_bytes(page + SOCKADDR as u64, &bytes);
    page + SOCKADDR as u64
}

fn getsockopt_int(page: u64, fd: u64, optname: u64) -> (i64, i32, u32) {
    scratch::write_u32(page + ADDRLEN as u64, 4);
    let result = dispatch(
        nr::GETSOCKOPT,
        fd,
        SOL_SOCKET,
        optname,
        page + DATA as u64,
        page + ADDRLEN as u64,
        0,
    );
    (
        result,
        scratch::read_i32(page + DATA as u64),
        scratch::read_u32(page + ADDRLEN as u64),
    )
}

#[test]
fn icmp_ping_and_raw_sockets_expose_inet_protocol_metadata() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();

    let dgram = socket(2, 2, 1);
    assert!(dgram >= 0, "ping socket failed: {dgram}");
    let dgram = dgram as u64;
    assert_eq!(getsockopt_int(page, dgram, SO_TYPE), (0, 2, 4));
    assert_eq!(getsockopt_int(page, dgram, SO_PROTOCOL), (0, 1, 4));
    assert_eq!(getsockopt_int(page, dgram, SO_DOMAIN), (0, 2, 4));
    assert_eq!(getsockopt_int(page, dgram, SO_ERROR), (0, 0, 4));

    // getsockname before any bind: AF_INET 0.0.0.0:0.
    scratch::write_u32(page + ADDRLEN as u64, 16);
    let result = dispatch(
        nr::GETSOCKNAME,
        dgram,
        page + SOCKADDR as u64,
        page + ADDRLEN as u64,
        0,
        0,
        0,
    );
    assert_eq!(result, 0);
    assert_eq!(scratch::read_u32(page + ADDRLEN as u64), 16);
    let mut name = [0u8; 16];
    scratch::read_bytes(page + SOCKADDR as u64, &mut name);
    assert_eq!(u16::from_ne_bytes([name[0], name[1]]), 2);
    assert_eq!(&name[2..4], &0u16.to_be_bytes());
    assert_eq!(&name[4..8], &[0, 0, 0, 0]);

    // Binding a non-local address is rejected before touching the stack.
    let addr = put_sockaddr_in(page, [192, 0, 2, 1], 1234);
    assert_eq!(
        dispatch(nr::BIND, dgram, addr, 16, 0, 0, 0),
        Errno::EADDRNOTAVAIL.as_i64()
    );
    // Binding the wildcard address needs the network stack.
    let addr = put_sockaddr_in(page, [0, 0, 0, 0], 0);
    assert_eq!(
        dispatch(nr::BIND, dgram, addr, 16, 0, 0, 0),
        Errno::ENETDOWN.as_i64()
    );

    // Options use the common SOL_SOCKET storage.
    scratch::write_i32(page + DATA as u64, 8192);
    assert_eq!(
        dispatch(
            nr::SETSOCKOPT,
            dgram,
            SOL_SOCKET,
            SO_RCVBUF,
            page + DATA as u64,
            4,
            0,
        ),
        0
    );
    let (result, value, len) = getsockopt_int(page, dgram, SO_RCVBUF);
    assert_eq!((result, value, len), (0, 16_384, 4));

    // Raw ICMP sockets share the metadata but report SOCK_RAW.
    let raw = socket(2, 3, 1);
    assert!(raw >= 0, "raw ICMP socket failed: {raw}");
    let raw = raw as u64;
    assert_eq!(getsockopt_int(page, raw, SO_TYPE), (0, 3, 4));
    assert_eq!(getsockopt_int(page, raw, SO_PROTOCOL), (0, 1, 4));
    assert_eq!(getsockopt_int(page, raw, SO_DOMAIN), (0, 2, 4));
    let addr = put_sockaddr_in(page, [192, 0, 2, 1], 0);
    assert_eq!(
        dispatch(nr::BIND, raw, addr, 16, 0, 0, 0),
        Errno::EADDRNOTAVAIL.as_i64()
    );

    // Unsupported raw protocols/types stay honest.
    assert_eq!(socket(2, 3, 6), Errno::EPROTONOSUPPORT.as_i64());
    assert_eq!(socket(2, 2, 99), Errno::EPROTONOSUPPORT.as_i64());
    assert_eq!(socket(2, 5, 0), Errno::EINVAL.as_i64());

    fd_close(0, dgram).unwrap();
    fd_close(0, raw).unwrap();
    cleanup();
}

#[test]
fn icmp_send_receive_and_listen_errors_without_a_stack() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let fd = socket(2, 2, 1) as u64;
    assert!(fd > 0);

    let echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1, b'h', b'i'];
    scratch::write_bytes(page + DATA as u64, &echo);

    // sendto without a destination on an unconnected socket is ENOTCONN.
    assert_eq!(
        dispatch(
            nr::SENDTO,
            fd,
            page + DATA as u64,
            echo.len() as u64,
            0,
            0,
            0,
        ),
        Errno::ENOTCONN.as_i64()
    );
    // With a destination the stack is absent -> ENETDOWN.
    let addr = put_sockaddr_in(page, [127, 0, 0, 1], 0);
    assert_eq!(
        dispatch(
            nr::SENDTO,
            fd,
            page + DATA as u64,
            echo.len() as u64,
            0,
            addr,
            16,
        ),
        Errno::ENETDOWN.as_i64()
    );
    // recvfrom with no stack reports ENETDOWN.
    scratch::write_u32(page + ADDRLEN as u64, 16);
    assert_eq!(
        dispatch(
            nr::RECVFROM,
            fd,
            page + DATA as u64,
            64,
            MSG_DONTWAIT,
            page + SOCKADDR as u64,
            page + ADDRLEN as u64,
        ),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::CONNECT, fd, addr, 16, 0, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::LISTEN, fd, 4, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(dispatch(nr::SHUTDOWN, fd, 0, 0, 0, 0, 0), 0);

    fd_close(0, fd).unwrap();
    cleanup();
}

fn getsockopt_groups(page: u64, fd: u64, capacity: u32) -> (i64, u32, [u8; 32]) {
    scratch::write_u32(page + ADDRLEN as u64, capacity);
    let result = dispatch(
        nr::GETSOCKOPT,
        fd,
        SOL_SOCKET,
        SO_PEERGROUPS,
        page + DATA as u64,
        page + ADDRLEN as u64,
        0,
    );
    let out_len = scratch::read_u32(page + ADDRLEN as u64);
    let mut bytes = [0u8; 32];
    scratch::read_bytes(page + DATA as u64, &mut bytes);
    (result, out_len, bytes)
}

#[test]
fn peergroups_reports_peer_groups_and_follows_linux_errors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();

    // socketpair(AF_UNIX, SOCK_STREAM) with no groups configured.
    assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, page + SV as u64, 0, 0), 0);
    let first = scratch::read_i32(page + SV as u64) as u64;
    let second = scratch::read_i32(page + (SV + 4) as u64) as u64;
    assert_eq!(getsockopt_groups(page, first, 64).0, 0);
    assert_eq!(scratch::read_u32(page + ADDRLEN as u64), 0);

    // Configure the peer identity seen by `first` through the wrapper used by
    // kernel-net's credential propagation.
    let socket_arc = fd_socket(0, first).unwrap();
    let NetSocket::Unix(unix) = &*socket_arc else {
        panic!("expected a unix socket");
    };
    let groups = [10u32, 20, 30_000];
    unix.set_peer_identity_for_test(
        Ucred {
            pid: 42,
            uid: 1000,
            gid: 1000,
        },
        &groups,
    );

    scratch::write_bytes(page + DATA as u64, &[0xaa; 32]);
    let (result, out_len, bytes) = getsockopt_groups(page, first, 64);
    assert_eq!(result, 0);
    assert_eq!(out_len, 12);
    assert_eq!(&bytes[..4], &10u32.to_ne_bytes());
    assert_eq!(&bytes[4..8], &20u32.to_ne_bytes());
    assert_eq!(&bytes[8..12], &30_000u32.to_ne_bytes());
    assert_eq!(bytes[12], 0xaa);

    // Short buffer: ERANGE, required length still written back, no copy.
    scratch::write_bytes(page + DATA as u64, &[0x55; 32]);
    let (result, out_len, bytes) = getsockopt_groups(page, first, 8);
    assert_eq!(result, Errno::ERANGE.as_i64());
    assert_eq!(out_len, 12);
    assert_eq!(bytes[0], 0x55);

    // setsockopt is not supported.
    scratch::write_i32(page + DATA as u64, 1);
    assert_eq!(
        dispatch(
            nr::SETSOCKOPT,
            first,
            SOL_SOCKET,
            SO_PEERGROUPS,
            page + DATA as u64,
            4,
            0,
        ),
        Errno::ENOPROTOOPT.as_i64()
    );

    // Unconnected UNIX and IP sockets report ENOTCONN.
    let unconnected = socket(1, 2, 0) as u64;
    assert_eq!(
        getsockopt_groups(page, unconnected, 64).0,
        Errno::ENOTCONN.as_i64()
    );
    let udp = socket(2, 2, 0) as u64;
    assert_eq!(getsockopt_groups(page, udp, 64).0, Errno::ENOTCONN.as_i64());

    fd_close(0, first).unwrap();
    fd_close(0, second).unwrap();
    fd_close(0, unconnected).unwrap();
    fd_close(0, udp).unwrap();
    cleanup();
}
