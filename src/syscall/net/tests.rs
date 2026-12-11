//! Host tests for the socket syscall layer.
//!
//! The dispatcher tests build real UDP/TCP descriptors but run without a
//! network stack, so successful sends are not possible. The socket-option
//! roundtrip maps one scratch page inside the modelled user window so the
//! user-memory helpers can be exercised exactly like a userspace call.

use kernel_abi::Errno;
use kernel_abi::structs::SockaddrIn;
use kernel_abi::syscall::nr;

use crate::net::{SO_KEEPALIVE, SO_RCVTIMEO};
use crate::syscall::dispatch;

use super::*;

fn setup_sockets() {
    crate::vfs::init().unwrap();
    crate::vfs::fd_init(0).unwrap();
}

fn new_socket(kind: u64) -> u64 {
    let fd = dispatch(nr::SOCKET, 2, kind, 0, 0, 0, 0);
    assert!(fd >= 0, "socket type {kind}: {fd}");
    fd as u64
}

fn setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    dispatch(nr::SETSOCKOPT, fd, level, optname, optval, optlen, 0)
}

fn getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    dispatch(nr::GETSOCKOPT, fd, level, optname, optval, optlen, 0)
}

#[test]
fn sockaddr_roundtrip_uses_network_byte_order() {
    let bytes = encode_sockaddr(Ipv4Addr::new(10, 0, 2, 2), 45_678);
    assert_eq!(&bytes[0..2], &AF_INET.to_ne_bytes());
    assert_eq!(&bytes[2..4], &45_678u16.to_be_bytes());
    assert_eq!(&bytes[4..8], &[10, 0, 2, 2]);
    assert_eq!(&bytes[8..16], &[0u8; 8]);
    assert_eq!(
        decode_sockaddr(&bytes),
        Ok((Ipv4Addr::new(10, 0, 2, 2), 45_678))
    );
}

#[test]
fn sockaddr_rejects_short_and_foreign_families() {
    assert_eq!(decode_sockaddr(&[0u8; 15]), Err(Errno::EINVAL));

    let mut bytes = encode_sockaddr(Ipv4Addr::ANY, 1);
    bytes[0..2].copy_from_slice(&10u16.to_ne_bytes());
    assert_eq!(decode_sockaddr(&bytes), Err(Errno::EAFNOSUPPORT));
}

#[test]
fn sockaddr_fields_match_the_linux_abi() {
    let address = SockaddrIn {
        sin_family: AF_INET,
        sin_port: 1u16.to_be(),
        sin_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        sin_zero: [0; 8],
    };
    assert_eq!(core::mem::size_of_val(&address), SOCKADDR_IN_LEN);
    let bytes = encode_sockaddr(Ipv4Addr::new(127, 0, 0, 1), 1);
    assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), address.sin_family);
}

#[test]
fn listen_backlog_and_accept4_flags_are_bounded() {
    assert_eq!(listen_backlog(0), 1);
    assert_eq!(listen_backlog(1), 1);
    assert_eq!(listen_backlog(7), 7);
    assert_eq!(listen_backlog(10_000), TCP_MAX_BACKLOG);
    // A negative int32 backlog is treated as the minimum.
    assert_eq!(listen_backlog(u64::from(u32::MAX)), 1);

    assert_eq!(accept_flags(0), Ok((false, false)));
    assert_eq!(accept_flags(SOCK_CLOEXEC), Ok((true, false)));
    assert_eq!(accept_flags(SOCK_NONBLOCK), Ok((false, true)));
    assert_eq!(accept_flags(SOCK_CLOEXEC | SOCK_NONBLOCK), Ok((true, true)));
    assert_eq!(accept_flags(0x100), Err(Errno::EINVAL));
    assert_eq!(accept_flags(u64::MAX), Err(Errno::EINVAL));
}

#[test]
fn listen_and_accept_validate_socket_type_and_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();

    let udp = new_socket(SOCK_DGRAM);
    let tcp = new_socket(SOCK_STREAM);

    // Console descriptors are not sockets.
    assert_eq!(
        dispatch(nr::LISTEN, 0, 8, 0, 0, 0, 0),
        Errno::ENOTSOCK.as_i64()
    );
    assert_eq!(
        dispatch(nr::ACCEPT, 0, 0, 0, 0, 0, 0),
        Errno::ENOTSOCK.as_i64()
    );
    assert_eq!(
        dispatch(nr::ACCEPT4, 0, 0, 0, 0, 0, 0),
        Errno::ENOTSOCK.as_i64()
    );

    // Listening/accepting on a datagram socket is not supported.
    assert_eq!(
        dispatch(nr::LISTEN, udp, 8, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::ACCEPT, udp, 0, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );
    assert_eq!(
        dispatch(nr::ACCEPT4, udp, 0, 0, 0, 0, 0),
        Errno::EOPNOTSUPP.as_i64()
    );

    // accept4 only defines SOCK_CLOEXEC and SOCK_NONBLOCK.
    assert_eq!(
        dispatch(nr::ACCEPT4, tcp, 0, 0, 0x100, 0, 0),
        Errno::EINVAL.as_i64()
    );

    // Without a network stack, listen fails at the first stack operation.
    assert_eq!(
        dispatch(nr::LISTEN, tcp, 8, 0, 0, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    // An unbound TCP descriptor that never called listen is EINVAL.
    assert_eq!(
        dispatch(nr::ACCEPT, tcp, 0, 0, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // Null output pointers are allowed and do not mask the state check.
    assert_eq!(
        dispatch(nr::ACCEPT4, tcp, 0, 0, SOCK_CLOEXEC, 0, 0),
        Errno::EINVAL.as_i64()
    );

    dispatch(nr::CLOSE, udp, 0, 0, 0, 0, 0);
    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);
    setup_sockets();
}

#[test]
fn sendto_and_recvfrom_accept_benign_flags_and_reject_peek() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();

    let udp = new_socket(SOCK_DGRAM);
    let tcp = new_socket(SOCK_STREAM);

    // `std::net::TcpStream::write` passes MSG_NOSIGNAL to send(2); without a
    // stack the send fails with ENETDOWN, proving the flag itself was on.
    assert_eq!(
        dispatch(nr::SENDTO, tcp, 0, 0, MSG_NOSIGNAL, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDTO, tcp, 0, 0, MSG_NOSIGNAL | MSG_DONTWAIT, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    // A zero-length TCP read never reaches the stack, so accepted receive
    // flags show up as success; MSG_PEEK is still EINVAL.
    assert_eq!(dispatch(nr::RECVFROM, tcp, 0, 0, MSG_NOSIGNAL, 0, 0), 0);
    assert_eq!(dispatch(nr::RECVFROM, tcp, 0, 0, MSG_DONTWAIT, 0, 0), 0);

    // UDP accepts the same send flags and keeps its ABI errors.
    assert_eq!(
        dispatch(nr::SENDTO, udp, 0, 0, MSG_NOSIGNAL, 0, 16),
        Errno::ENOTCONN.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDTO, udp, 0, 0, MSG_DONTWAIT, 0, 16),
        Errno::ENOTCONN.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, MSG_NOSIGNAL, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, MSG_DONTWAIT, 0, 0),
        Errno::ENETDOWN.as_i64()
    );

    // MSG_PEEK (no non-destructive queue peek yet) and unknown bits are
    // rejected on both directions.
    for flags in [MSG_PEEK, 0x8000, 1 << 20] {
        assert_eq!(
            dispatch(nr::SENDTO, tcp, 0, 0, flags, 0, 0),
            Errno::EINVAL.as_i64(),
            "sendto flags {flags:#x}"
        );
        assert_eq!(
            dispatch(nr::RECVFROM, tcp, 0, 0, flags, 0, 0),
            Errno::EINVAL.as_i64(),
            "recvfrom flags {flags:#x}"
        );
    }

    dispatch(nr::CLOSE, udp, 0, 0, 0, 0, 0);
    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);
    setup_sockets();
}

#[test]
fn setsockopt_rejects_unknown_options_and_bad_lengths() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();

    let tcp = new_socket(SOCK_STREAM);

    // Unknown level/option pairs fail before any user pointer is touched.
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, 0xdead, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    assert_eq!(
        setsockopt(tcp, 0x1234, 1, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    assert_eq!(
        getsockopt(tcp, 0x1234, 1, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    // Read-only informational options cannot be overwritten.
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_TYPE, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    // A recognized option still validates optlen and optval.
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_KEEPALIVE, 0, 3),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_KEEPALIVE, 0, 4),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, 0, 15),
        Errno::EINVAL.as_i64()
    );
    // Console descriptors are not sockets.
    assert_eq!(
        setsockopt(0, SOL_SOCKET, SO_KEEPALIVE, 0, 4),
        Errno::ENOTSOCK.as_i64()
    );

    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);
    setup_sockets();
}

/// A fixed test page inside `USER_BASE..USER_LIMIT` used as userspace memory.
#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
mod scratch {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use kernel_abi::structs::Timeval;

    const ADDR: usize = 0x0050_0000;
    const PAGE: usize = 0x1000;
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

    /// Map one fixed page inside the modelled user window.
    ///
    /// The syscall user-memory helpers only range-check pointers on host
    /// builds, so the page has to be really mapped for the roundtrip tests.
    pub fn user_page() -> u64 {
        static PAGE_PTR: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE_PTR.load(Ordering::Relaxed);
        if mapped != 0 {
            return mapped as u64;
        }
        // SAFETY: test-only anonymous mapping of an unused fixed page inside
        // the low user window; the arguments match the Linux x86_64 mmap ABI.
        let ptr = unsafe {
            mmap(
                ADDR as *mut c_void,
                PAGE,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        assert_ne!(ptr as isize, -1, "mmap of the test user page failed");
        assert_eq!(ptr as usize, ADDR);
        PAGE_PTR.store(ptr as usize, Ordering::Relaxed);
        ptr as u64
    }

    pub fn write_i32(ptr: u64, value: i32) {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *mut i32).write_unaligned(value) };
    }

    pub fn read_i32(ptr: u64) -> i32 {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *const i32).read_unaligned() }
    }

    pub fn write_u32(ptr: u64, value: u32) {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *mut u32).write_unaligned(value) };
    }

    pub fn read_u32(ptr: u64) -> u32 {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *const u32).read_unaligned() }
    }

    pub fn write_timeval(ptr: u64, value: Timeval) {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page;
        // `Timeval` is plain old data and the write is unaligned.
        unsafe { (ptr as *mut Timeval).write_unaligned(value) };
    }

    pub fn read_timeval(ptr: u64) -> Timeval {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page;
        // `Timeval` is plain old data and the read is unaligned.
        unsafe { (ptr as *const Timeval).read_unaligned() }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
#[test]
fn setsockopt_and_getsockopt_roundtrip() {
    use kernel_abi::structs::Timeval;

    use crate::net::{
        IP_TOS, IPPROTO_IP, SO_DOMAIN, SO_ERROR, SO_PROTOCOL, SO_RCVBUF, SO_REUSEADDR, SO_SNDBUF,
        SO_SNDTIMEO, TCP_NODELAY,
    };

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();

    let value = scratch::user_page();
    let len = value + 64;
    let tcp = new_socket(SOCK_STREAM);
    let udp = new_socket(SOCK_DGRAM);

    // Buffer sizes are stored and reported verbatim as storage hints.
    for (option, size) in [(SO_RCVBUF, 65_536), (SO_SNDBUF, 32_768)] {
        scratch::write_i32(value, size);
        assert_eq!(setsockopt(tcp, SOL_SOCKET, option, value, 4), 0);
        scratch::write_u32(len, 4);
        assert_eq!(getsockopt(tcp, SOL_SOCKET, option, value, len), 0);
        assert_eq!(scratch::read_i32(value), size);
        assert_eq!(scratch::read_u32(len), 4);
    }

    // Boolean flags roundtrip as 0/1 values.
    for (option, stored) in [(SO_REUSEADDR, 1), (SO_KEEPALIVE, 1)] {
        scratch::write_i32(value, 1);
        assert_eq!(setsockopt(udp, SOL_SOCKET, option, value, 4), 0);
        scratch::write_u32(len, 4);
        assert_eq!(getsockopt(udp, SOL_SOCKET, option, value, len), 0);
        assert_eq!(scratch::read_i32(value), stored);
    }

    // Timeouts use the 16-byte `struct timeval` payload.
    for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
        let timeout = Timeval {
            tv_sec: 3,
            tv_usec: 250_000,
        };
        scratch::write_timeval(value, timeout);
        assert_eq!(setsockopt(tcp, SOL_SOCKET, option, value, 16), 0);
        scratch::write_u32(len, 16);
        assert_eq!(getsockopt(tcp, SOL_SOCKET, option, value, len), 0);
        assert_eq!(scratch::read_timeval(value), timeout);
        assert_eq!(scratch::read_u32(len), 16);
    }

    // TCP_NODELAY exists on streams only.
    scratch::write_i32(value, 1);
    assert_eq!(setsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, value, 4), 0);
    scratch::write_u32(len, 4);
    assert_eq!(getsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, value, len), 0);
    assert_eq!(scratch::read_i32(value), 1);
    assert_eq!(
        setsockopt(udp, IPPROTO_TCP, TCP_NODELAY, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );
    assert_eq!(
        getsockopt(udp, IPPROTO_TCP, TCP_NODELAY, 0, 0),
        Errno::ENOPROTOOPT.as_i64()
    );

    // IP_TOS is accepted on both socket types.
    scratch::write_i32(value, 0x10);
    assert_eq!(setsockopt(udp, IPPROTO_IP, IP_TOS, value, 4), 0);
    scratch::write_u32(len, 4);
    assert_eq!(getsockopt(udp, IPPROTO_IP, IP_TOS, value, len), 0);
    assert_eq!(scratch::read_i32(value), 0x10);
    assert_eq!(scratch::read_u32(len), 4);

    // The informational options keep their historical answers.
    for (option, expected) in [
        (SO_ERROR, 0),
        (SO_TYPE, SOCK_STREAM as i32),
        (SO_DOMAIN, i32::from(AF_INET)),
        (SO_PROTOCOL, IPPROTO_TCP as i32),
    ] {
        scratch::write_u32(len, 4);
        assert_eq!(getsockopt(tcp, SOL_SOCKET, option, value, len), 0);
        assert_eq!(scratch::read_i32(value), expected);
        assert_eq!(scratch::read_u32(len), 4);
    }

    // A short getsockopt length and a short setsockopt payload are EINVAL.
    scratch::write_u32(len, 2);
    assert_eq!(
        getsockopt(tcp, SOL_SOCKET, SO_RCVBUF, value, len),
        Errno::EINVAL.as_i64()
    );
    scratch::write_i32(value, 1);
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_KEEPALIVE, value, 3),
        Errno::EINVAL.as_i64()
    );
    // Negative buffer sizes are rejected instead of stored.
    scratch::write_i32(value, -1);
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_SNDBUF, value, 4),
        Errno::EINVAL.as_i64()
    );

    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);
    dispatch(nr::CLOSE, udp, 0, 0, 0, 0, 0);
    setup_sockets();
}
