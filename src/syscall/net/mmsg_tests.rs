//! Host tests for `sendmmsg(2)` and large `AF_UNIX` stream `sendmsg` writes.

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_abi::Errno;
use kernel_abi::syscall::nr;
use kernel_core::KernelError;

use crate::fd::{fd_close, fd_close_all, fd_init, fd_pipe, fd_read, fd_write};
use crate::syscall::dispatch;

use super::tests::scratch;
use super::*;

const SV: usize = 0;
const MMSG: usize = 64;
const MSGHDR: usize = 256;
const IOV: usize = 384;
const CONTROL: usize = 512;
const RECV_CONTROL: usize = 640;
const PAYLOAD: usize = 768;
const RECV: usize = 1024;

const AF_UNIX_DOMAIN: u64 = 1;
const BIG_TOTAL: usize = 362_799;
const SEND_BATCH_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL;

const BIG_ADDR: usize = 0x0060_0000;
const BIG_PAGE_LEN: usize = 0x0008_0000;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_PRIVATE: i32 = 0x02;
const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
const MAP_ANONYMOUS: i32 = 0x20;

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
}

fn setup() -> u64 {
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    scratch::user_page()
}

fn cleanup() {
    fd_close_all(0);
    fd_init(0).unwrap();
}

fn big_page() -> u64 {
    static BIG_PTR: AtomicUsize = AtomicUsize::new(0);
    let mapped = BIG_PTR.load(Ordering::Relaxed);
    if mapped != 0 {
        return mapped as u64;
    }
    // SAFETY: test-only anonymous mapping of an unused fixed range inside the
    // low user window; arguments match the Linux x86_64 mmap ABI.
    let ptr = unsafe {
        mmap(
            BIG_ADDR as *mut c_void,
            BIG_PAGE_LEN,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    assert_ne!(ptr as isize, -1, "mmap of the large send test page failed");
    assert_eq!(ptr as usize, BIG_ADDR);
    BIG_PTR.store(ptr as usize, Ordering::Relaxed);
    ptr as u64
}

fn read_i32(page: u64, offset: usize) -> i32 {
    scratch::read_i32(page + offset as u64)
}

fn get_u32(page: u64, offset: usize) -> u32 {
    scratch::read_u32(page + offset as u64)
}

fn put_u32(page: u64, offset: usize, value: u32) {
    scratch::write_u32(page + offset as u64, value);
}

fn socketpair(page: u64, kind: u64, flags: u64) -> (u64, u64) {
    assert_eq!(
        dispatch(
            nr::SOCKETPAIR,
            AF_UNIX_DOMAIN,
            kind | flags,
            0,
            page + SV as u64,
            0,
            0,
        ),
        0
    );
    (read_i32(page, SV) as u64, read_i32(page, SV + 4) as u64)
}

fn put_msghdr(
    msg: u64,
    name_ptr: u64,
    name_len: u32,
    iov_ptr: u64,
    iov_len: u64,
    control_ptr: u64,
    control_len: u64,
) {
    scratch::write_bytes(msg, &[0u8; 56]);
    scratch::write_u64(msg, name_ptr);
    scratch::write_u32(msg + 8, name_len);
    scratch::write_u64(msg + 16, iov_ptr);
    scratch::write_u64(msg + 24, iov_len);
    scratch::write_u64(msg + 32, control_ptr);
    scratch::write_u64(msg + 40, control_len);
}

fn put_iovec(page: u64, index: usize, base: u64, len: u64) {
    scratch::write_u64(page + IOV as u64 + index as u64 * 16, base);
    scratch::write_u64(page + IOV as u64 + index as u64 * 16 + 8, len);
}

fn put_rights_cmsg(page: u64, offset: usize, fds: &[i32]) -> usize {
    let length = 16 + fds.len() * 4;
    let aligned = (length + 7) & !7;
    scratch::write_bytes(page + offset as u64, &alloc::vec![0u8; aligned + 8]);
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

fn pattern(index: usize) -> u8 {
    (index % 251) as u8
}

#[test]
fn sendmmsg_stream_sends_batch_and_writes_msg_len() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_STREAM, SOCK_NONBLOCK);

    scratch::write_bytes(page + PAYLOAD as u64, b"abc");
    scratch::write_bytes(page + PAYLOAD as u64 + 16, b"defg");
    put_iovec(page, 0, page + PAYLOAD as u64, 3);
    put_iovec(page, 1, page + PAYLOAD as u64 + 16, 4);
    put_msghdr(page + MMSG as u64, 0, 0, page + IOV as u64, 1, 0, 0);
    put_msghdr(
        page + (MMSG + 64) as u64,
        0,
        0,
        page + IOV as u64 + 16,
        1,
        0,
        0,
    );
    put_u32(page, MMSG + 56, 0xdead_beef);
    put_u32(page, MMSG + 64 + 56, 0xdead_beef);

    let result = dispatch(nr::SENDMMSG, sender, page + MMSG as u64, 2, 0, 0, 0);
    assert_eq!(result, 2);
    assert_eq!(get_u32(page, MMSG + 56), 3);
    assert_eq!(get_u32(page, MMSG + 64 + 56), 4);

    let mut buffer = [0u8; 16];
    assert_eq!(fd_read(0, receiver, &mut buffer).unwrap(), 7);
    assert_eq!(&buffer[..7], b"abcdefg");

    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}

#[test]
fn sendmmsg_datagram_keeps_message_boundaries() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_DGRAM, SOCK_NONBLOCK);

    scratch::write_bytes(page + PAYLOAD as u64, b"one");
    scratch::write_bytes(page + PAYLOAD as u64 + 16, b"two!");
    put_iovec(page, 0, page + PAYLOAD as u64, 3);
    put_iovec(page, 1, page + PAYLOAD as u64 + 16, 4);
    put_msghdr(page + MMSG as u64, 0, 0, page + IOV as u64, 1, 0, 0);
    put_msghdr(
        page + (MMSG + 64) as u64,
        0,
        0,
        page + IOV as u64 + 16,
        1,
        0,
        0,
    );

    assert_eq!(
        dispatch(
            nr::SENDMMSG,
            sender,
            page + MMSG as u64,
            2,
            MSG_DONTWAIT,
            0,
            0,
        ),
        2
    );
    assert_eq!(get_u32(page, MMSG + 56), 3);
    assert_eq!(get_u32(page, MMSG + 64 + 56), 4);

    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(0, receiver, &mut buffer).unwrap(), 3);
    assert_eq!(&buffer[..3], b"one");
    assert_eq!(fd_read(0, receiver, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"two!");

    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}

#[test]
fn sendmmsg_validates_batch_and_returns_partial_count() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let (sender, receiver) = socketpair(page, SOCK_STREAM, SOCK_NONBLOCK);

    assert_eq!(
        dispatch(nr::SENDMMSG, sender, page + MMSG as u64, 1, 0x20_0000, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDMMSG, 999, page + MMSG as u64, 1, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    // vlen == 0 succeeds after validating flags and the descriptor.
    assert_eq!(dispatch(nr::SENDMMSG, sender, 0, 0, 0, 0, 0), 0);
    // A null message array is EFAULT for the first entry.
    assert_eq!(
        dispatch(nr::SENDMMSG, sender, 0, 1, 0, 0, 0),
        Errno::EFAULT.as_i64()
    );

    // First entry sent, second entry fails: the batch count is preserved.
    scratch::write_bytes(page + PAYLOAD as u64, b"xy");
    put_iovec(page, 0, page + PAYLOAD as u64, 2);
    put_iovec(page, 1, 0, 1);
    put_msghdr(page + MMSG as u64, 0, 0, page + IOV as u64, 1, 0, 0);
    put_msghdr(
        page + (MMSG + 64) as u64,
        0,
        0,
        page + IOV as u64 + 16,
        1,
        0,
        0,
    );
    put_u32(page, MMSG + 56, 0xdead_beef);
    put_u32(page, MMSG + 64 + 56, 0xdead_beef);
    assert_eq!(
        dispatch(
            nr::SENDMMSG,
            sender,
            page + MMSG as u64,
            2,
            MSG_DONTWAIT,
            0,
            0,
        ),
        1
    );
    assert_eq!(get_u32(page, MMSG + 56), 2);
    assert_eq!(get_u32(page, MMSG + 64 + 56), 0xdead_beef);

    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(0, receiver, &mut buffer).unwrap(), 2);
    assert_eq!(&buffer[..2], b"xy");

    // A failing first entry returns its errno instead of a count.
    put_msghdr(page + MMSG as u64, 0, 0, 0, 1, 0, 0);
    assert_eq!(
        dispatch(
            nr::SENDMMSG,
            sender,
            page + MMSG as u64,
            2,
            MSG_DONTWAIT,
            0,
            0,
        ),
        Errno::EFAULT.as_i64()
    );

    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}

#[test]
fn sendmsg_large_stream_message_partially_writes_and_drains() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let payload = big_page();
    // SAFETY: `payload` is the mapped 512 KiB test region and `index` stays
    // below `BIG_TOTAL` (< BIG_PAGE_LEN).
    for index in 0..BIG_TOTAL {
        unsafe { (payload as *mut u8).add(index).write(pattern(index)) };
    }

    let (sender, receiver) = socketpair(page, SOCK_STREAM, SOCK_NONBLOCK);
    put_iovec(page, 0, payload, 16);
    put_iovec(page, 1, payload + 16, (BIG_TOTAL - 16) as u64);
    put_msghdr(page + MSGHDR as u64, 0, 0, page + IOV as u64, 2, 0, 0);

    let first = dispatch(
        nr::SENDMSG,
        sender,
        page + MSGHDR as u64,
        SEND_BATCH_FLAGS,
        0,
        0,
        0,
    );
    assert_eq!(first, unix::UNIX_STREAM_CAPACITY as i64);
    assert_ne!(
        first,
        Errno::EMSGSIZE.as_i64(),
        "large stream messages must be partially written, not rejected"
    );

    let mut sent = first as usize;
    let mut received = 0usize;
    let mut buffer = [0u8; 8192];
    let mut drain = |received: &mut usize| {
        loop {
            match fd_read(0, receiver, &mut buffer) {
                Ok(read) => {
                    for (offset, byte) in buffer[..read].iter().enumerate() {
                        assert_eq!(*byte, pattern(*received + offset));
                    }
                    *received += read;
                }
                Err(KernelError::Abi(Errno::EAGAIN)) => break,
                Err(error) => panic!("stream recv failed: {error:?}"),
            }
        }
    };
    drain(&mut received);

    while sent < BIG_TOTAL {
        put_iovec(page, 0, payload + sent as u64, (BIG_TOTAL - sent) as u64);
        put_msghdr(page + MSGHDR as u64, 0, 0, page + IOV as u64, 1, 0, 0);
        let written = dispatch(
            nr::SENDMSG,
            sender,
            page + MSGHDR as u64,
            SEND_BATCH_FLAGS,
            0,
            0,
            0,
        );
        assert!(written > 0, "sendmsg at offset {sent}: {written}");
        sent += written as usize;
        drain(&mut received);
    }
    while received < BIG_TOTAL {
        // The peer is still open, so a WouldBlock here would be a bug: the
        // sender already accepted all bytes.
        let before = received;
        drain(&mut received);
        assert!(
            received > before,
            "drain stalled at {received}/{BIG_TOTAL} bytes"
        );
    }
    assert_eq!(received, BIG_TOTAL);

    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}

#[test]
fn sendmsg_large_stream_with_rights_attaches_rights_to_first_chunk() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let payload = big_page();
    let (sender, receiver) = socketpair(page, SOCK_STREAM, SOCK_NONBLOCK);
    let (read_end, write_end) = fd_pipe(0, false, false).unwrap();

    put_iovec(page, 0, payload, BIG_TOTAL as u64);
    let cmsg_len = put_rights_cmsg(page, CONTROL, &[read_end as i32]);
    assert_eq!(cmsg_len, 20);
    put_msghdr(
        page + MSGHDR as u64,
        0,
        0,
        page + IOV as u64,
        1,
        page + CONTROL as u64,
        24,
    );
    let first = dispatch(
        nr::SENDMSG,
        sender,
        page + MSGHDR as u64,
        SEND_BATCH_FLAGS,
        0,
        0,
        0,
    );
    assert_eq!(first, unix::UNIX_STREAM_CAPACITY as i64);
    fd_close(0, read_end).unwrap();

    put_iovec(page, 0, page + RECV as u64, 4);
    put_msghdr(
        page + MSGHDR as u64,
        0,
        0,
        page + IOV as u64,
        1,
        page + RECV_CONTROL as u64,
        64,
    );
    assert_eq!(
        dispatch(
            nr::RECVMSG,
            receiver,
            page + MSGHDR as u64,
            MSG_DONTWAIT,
            0,
            0,
            0,
        ),
        4
    );
    assert_eq!(get_u32(page, MSGHDR + 40), 24);
    assert_eq!(get_u32(page, MSGHDR + 48) & MSG_CTRUNC, 0);
    let received = get_u32(page, RECV_CONTROL + 16) as i32 as u64;
    assert_eq!(fd_write(0, write_end, b"pipe").unwrap(), 4);
    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(0, received, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"pipe");

    fd_close(0, received).unwrap();
    fd_close(0, write_end).unwrap();
    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}

#[test]
fn sendmsg_seqpacket_large_message_keeps_message_limit() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let page = setup();
    let payload = big_page();
    let (sender, receiver) = socketpair(page, SOCK_SEQPACKET, SOCK_NONBLOCK);

    put_iovec(
        page,
        0,
        payload,
        (unix::UNIX_SEQPACKET_MAX_MESSAGE + 1) as u64,
    );
    put_msghdr(page + MSGHDR as u64, 0, 0, page + IOV as u64, 1, 0, 0);
    assert_eq!(
        dispatch(nr::SENDMSG, sender, page + MSGHDR as u64, 0, 0, 0, 0,),
        Errno::EMSGSIZE.as_i64()
    );

    put_iovec(page, 0, payload, unix::UNIX_SEQPACKET_MAX_MESSAGE as u64);
    assert_eq!(
        dispatch(
            nr::SENDMSG,
            sender,
            page + MSGHDR as u64,
            SEND_BATCH_FLAGS,
            0,
            0,
            0,
        ),
        unix::UNIX_SEQPACKET_MAX_MESSAGE as i64
    );

    fd_close(0, sender).unwrap();
    fd_close(0, receiver).unwrap();
    cleanup();
}
