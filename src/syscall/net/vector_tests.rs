//! Host tests for vectorized `readv`/`writev` on sockets.
//!
//! These reproduce systemd's user lookup channel: the executor sends a single
//! `AF_UNIX` `SOCK_DGRAM` message built from three iovecs (UID, GID and unit
//! name). Before the fix each iovec became its own datagram, so PID 1 read a
//! four-byte message first and logged "Received too short user lookup
//! message".

use kernel_abi::Errno;
use kernel_abi::syscall::nr;

use crate::fd::{fd_close_all, fd_init};
use crate::syscall::dispatch;

use super::tests::scratch;

const AF_UNIX_DOMAIN: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_SEQPACKET: u64 = 5;
const MSG_DONTWAIT: u64 = 0x40;

const SV: usize = 0;
const IOV: usize = 16;
const UID: usize = 128;
const GID: usize = 136;
const UNIT: usize = 144;
const PAYLOAD: usize = 256;
const RECV: usize = 512;
const READ_IOV: usize = 768;
const READ_DST: usize = 832;

fn setup() -> u64 {
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    scratch::user_page()
}

fn cleanup() {
    fd_close_all(0);
    fd_init(0).unwrap();
}

fn put_iov(page: u64, array: usize, index: usize, base: u64, len: u64) {
    scratch::write_u64(page + (array + index * 16) as u64, base);
    scratch::write_u64(page + (array + index * 16 + 8) as u64, len);
}

fn socketpair(page: u64, kind: u64) -> (u64, u64) {
    let result = dispatch(
        nr::SOCKETPAIR,
        AF_UNIX_DOMAIN,
        kind,
        0,
        page + SV as u64,
        0,
        0,
    );
    assert_eq!(result, 0, "socketpair type {kind}: {result}");
    (
        scratch::read_u32(page + SV as u64) as u64,
        scratch::read_u32(page + (SV + 4) as u64) as u64,
    )
}

fn bytes(page: u64, offset: usize, length: usize) -> alloc::vec::Vec<u8> {
    let mut buffer = alloc::vec![0u8; length];
    scratch::read_bytes(page + offset as u64, &mut buffer);
    buffer
}

#[test]
fn writev_af_unix_datagram_keeps_iovecs_in_one_message() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_DGRAM);

    scratch::write_bytes(page + UID as u64, &1000u32.to_ne_bytes());
    scratch::write_bytes(page + GID as u64, &1000u32.to_ne_bytes());
    let unit = b"user@1000.service";
    scratch::write_bytes(page + UNIT as u64, unit);
    put_iov(page, IOV, 0, page + UID as u64, 4);
    put_iov(page, IOV, 1, page + GID as u64, 4);
    put_iov(page, IOV, 2, page + UNIT as u64, unit.len() as u64);

    assert_eq!(
        dispatch(nr::WRITEV, sender, page + IOV as u64, 3, 0, 0, 0),
        (4 + 4 + unit.len()) as i64
    );
    assert_eq!(
        dispatch(
            nr::RECVFROM,
            receiver,
            page + RECV as u64,
            64,
            MSG_DONTWAIT,
            0,
            0
        ),
        (4 + 4 + unit.len()) as i64
    );
    let mut expected = alloc::vec::Vec::new();
    expected.extend_from_slice(&1000u32.to_ne_bytes());
    expected.extend_from_slice(&1000u32.to_ne_bytes());
    expected.extend_from_slice(unit);
    assert_eq!(bytes(page, RECV, expected.len()), expected);

    // No extra four-byte datagrams may remain queued.
    assert_eq!(
        dispatch(
            nr::RECVFROM,
            receiver,
            page + RECV as u64,
            64,
            MSG_DONTWAIT,
            0,
            0
        ),
        Errno::EAGAIN.as_i64()
    );

    cleanup();
}

#[test]
fn writev_af_unix_stream_concatenates_iovs() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_STREAM);

    let first = b"hello ";
    let second = b"world";
    scratch::write_bytes(page + PAYLOAD as u64, first);
    scratch::write_bytes(page + (PAYLOAD + 16) as u64, second);
    put_iov(page, IOV, 0, page + PAYLOAD as u64, first.len() as u64);
    put_iov(
        page,
        IOV,
        1,
        page + (PAYLOAD + 16) as u64,
        second.len() as u64,
    );

    assert_eq!(
        dispatch(nr::WRITEV, sender, page + IOV as u64, 2, 0, 0, 0),
        (first.len() + second.len()) as i64
    );
    assert_eq!(
        dispatch(nr::READ, receiver, page + RECV as u64, 64, 0, 0, 0),
        (first.len() + second.len()) as i64
    );
    assert_eq!(
        bytes(page, RECV, first.len() + second.len()),
        b"hello world"
    );

    cleanup();
}

#[test]
fn writev_af_unix_seqpacket_keeps_one_message() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_SEQPACKET);

    scratch::write_bytes(page + PAYLOAD as u64, b"ab");
    scratch::write_bytes(page + (PAYLOAD + 16) as u64, b"cd");
    put_iov(page, IOV, 0, page + PAYLOAD as u64, 2);
    put_iov(page, IOV, 1, page + (PAYLOAD + 16) as u64, 2);

    assert_eq!(
        dispatch(nr::WRITEV, sender, page + IOV as u64, 2, 0, 0, 0),
        4
    );
    assert_eq!(
        dispatch(
            nr::RECVFROM,
            receiver,
            page + RECV as u64,
            64,
            MSG_DONTWAIT,
            0,
            0
        ),
        4
    );
    assert_eq!(bytes(page, RECV, 4), b"abcd");

    cleanup();
}

#[test]
fn readv_af_unix_datagram_scatters_one_message() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_DGRAM);

    let message = b"abcdef";
    scratch::write_bytes(page + PAYLOAD as u64, message);
    assert_eq!(
        dispatch(
            nr::WRITE,
            sender,
            page + PAYLOAD as u64,
            message.len() as u64,
            0,
            0,
            0
        ),
        message.len() as i64
    );

    for index in 0..3 {
        put_iov(
            page,
            READ_IOV,
            index,
            page + (READ_DST + index * 2) as u64,
            2,
        );
    }
    assert_eq!(
        dispatch(nr::READV, receiver, page + READ_IOV as u64, 3, 0, 0, 0),
        message.len() as i64
    );
    assert_eq!(bytes(page, READ_DST, message.len()), message);
    assert_eq!(
        dispatch(nr::READV, receiver, page + READ_IOV as u64, 3, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );

    cleanup();
}

#[test]
fn readv_af_unix_datagram_truncates_and_consumes_message() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_DGRAM);

    scratch::write_bytes(page + PAYLOAD as u64, b"abcdef");
    assert_eq!(
        dispatch(nr::WRITE, sender, page + PAYLOAD as u64, 6, 0, 0, 0),
        6
    );

    put_iov(page, READ_IOV, 0, page + READ_DST as u64, 2);
    put_iov(page, READ_IOV, 1, page + (READ_DST + 2) as u64, 2);
    assert_eq!(
        dispatch(nr::READV, receiver, page + READ_IOV as u64, 2, 0, 0, 0),
        4
    );
    assert_eq!(bytes(page, READ_DST, 4), b"abcd");
    assert_eq!(
        dispatch(nr::READ, receiver, page + RECV as u64, 64, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );

    cleanup();
}
