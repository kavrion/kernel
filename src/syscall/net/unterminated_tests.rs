//! Host tests for `AF_UNIX` `sockaddr_un` pathnames without a trailing NUL.

use kernel_abi::Errno;
use kernel_abi::syscall::nr;

use crate::fd::{fd_close, fd_close_all, fd_init, fd_read, fd_write};
use crate::syscall::dispatch;

use super::tests::scratch;
use super::*;

const SOCKADDR: usize = 128;
const DATA: usize = 256;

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

fn unterminated_address(page: u64, offset: usize, name: &[u8]) -> (u64, u64) {
    let mut raw = alloc::vec![0u8; unix::SOCKADDR_UN_LEN];
    raw[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
    raw[2..2 + name.len()].copy_from_slice(name);
    let length = 2 + name.len();
    scratch::write_bytes(page + offset as u64, &raw[..length]);
    (page + offset as u64, length as u64)
}

fn new_socket(kind: u64) -> u64 {
    let fd = dispatch(nr::SOCKET, AF_UNIX_DOMAIN, kind, 0, 0, 0, 0);
    assert!(fd >= 0, "AF_UNIX socket type {kind}: {fd}");
    fd as u64
}

#[test]
fn unterminated_pathname_stream_bind_connect_roundtrip() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let name = b"/run/x-kernel-unterminated-stream.sock";
    let (address, length) = unterminated_address(page, SOCKADDR, name);

    let server = new_socket(SOCK_STREAM);
    assert_eq!(
        dispatch(nr::BIND, server, address, length, 0, 0, 0),
        0,
        "bind without trailing NUL"
    );
    assert_eq!(dispatch(nr::LISTEN, server, 4, 0, 0, 0, 0), 0);

    let client = new_socket(SOCK_STREAM);
    assert_eq!(
        dispatch(nr::CONNECT, client, address, length, 0, 0, 0),
        0,
        "connect without trailing NUL"
    );
    let accepted = dispatch(nr::ACCEPT, server, 0, 0, 0, 0, 0);
    assert!(accepted >= 0, "accept: {accepted}");
    let accepted = accepted as u64;

    assert_eq!(fd_write(0, client, b"no-nul").unwrap(), 6);
    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(0, accepted, &mut buffer).unwrap(), 6);
    assert_eq!(&buffer[..6], b"no-nul");

    fd_close(0, accepted).unwrap();
    fd_close(0, client).unwrap();
    fd_close(0, server).unwrap();
    cleanup();
}

#[test]
fn unterminated_pathname_datagram_bind_connect_and_send() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let name = b"/run/x-kernel-unterminated-dgram.sock";
    let (address, length) = unterminated_address(page, SOCKADDR, name);

    let server = new_socket(SOCK_DGRAM);
    assert_eq!(dispatch(nr::BIND, server, address, length, 0, 0, 0), 0);
    let client = new_socket(SOCK_DGRAM);
    assert_eq!(dispatch(nr::CONNECT, client, address, length, 0, 0, 0), 0);

    scratch::write_bytes(page + DATA as u64, b"dgram");
    assert_eq!(
        dispatch(nr::SENDTO, client, page + DATA as u64, 5, 0, 0, 0),
        5
    );
    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(0, server, &mut buffer).unwrap(), 5);
    assert_eq!(&buffer[..5], b"dgram");

    // A bad pathname still fails cleanly instead of being truncated silently.
    let (missing, missing_len) =
        unterminated_address(page, SOCKADDR, b"/run/x-kernel-missing-no-nul.sock");
    let lone = new_socket(SOCK_DGRAM);
    assert_eq!(
        dispatch(nr::CONNECT, lone, missing, missing_len, 0, 0, 0),
        Errno::ECONNREFUSED.as_i64()
    );
    fd_close(0, client).unwrap();
    fd_close(0, server).unwrap();
    fd_close(0, lone).unwrap();
    cleanup();
}
