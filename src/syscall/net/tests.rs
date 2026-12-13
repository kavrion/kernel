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

    pub fn write_bytes(ptr: u64, bytes: &[u8]) {
        // SAFETY: the caller passes a range inside the mapped test page.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        }
    }

    pub fn read_u32(ptr: u64) -> u32 {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *const u32).read_unaligned() }
    }

    pub fn write_u64(ptr: u64, value: u64) {
        // SAFETY: `ptr` comes from `user_page` and stays inside that page.
        unsafe { (ptr as *mut u64).write_unaligned(value) };
    }

    pub fn read_bytes(ptr: u64, bytes: &mut [u8]) {
        // SAFETY: the caller passes a range inside the mapped test page.
        unsafe {
            core::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), bytes.len());
        }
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

/// Host integration tests for the `AF_NETLINK` syscall surface.
///
/// These exercise the real dispatcher with a mapped scratch page: socket
/// creation, `sockaddr_nl` bind/getsockname, discard-only sends, the
/// always-`EAGAIN` receive path, poll readiness and the untouched `AF_INET`
/// surface.
#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
mod netlink {
    use kernel_abi::Errno;
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::syscall::nr;
    use kernel_core::KernelError;
    use kernel_net::Ipv4Addr;
    use kernel_net::netlink::{self, NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE};

    use crate::fd::{
        POLLIN, POLLOUT, fd_close, fd_close_all, fd_get_cloexec, fd_poll, fd_read, fd_status_flags,
        fd_write,
    };
    use crate::net::{SO_DOMAIN, SO_PROTOCOL, SO_TYPE, SOL_SOCKET};
    use crate::syscall::dispatch;
    use crate::syscall::net::{
        AF_NETLINK, MSG_DONTWAIT, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM,
        encode_sockaddr,
    };

    use super::scratch;

    const SOCKADDR: usize = 0;
    const ADDRLEN: usize = 16;
    const DATA: usize = 32;
    const SOCKADDR2: usize = 64;
    const ADDRLEN2: usize = 80;

    fn setup() {
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(0).unwrap();
    }

    fn cleanup() {
        fd_close_all(0);
        crate::vfs::fd_init(0).unwrap();
    }

    fn new_netlink(protocol: u32, kind: u64) -> u64 {
        let fd = dispatch(
            nr::SOCKET,
            u64::from(AF_NETLINK),
            kind,
            u64::from(protocol),
            0,
            0,
            0,
        );
        assert!(fd >= 0, "AF_NETLINK protocol {protocol}: {fd}");
        fd as u64
    }

    /// Encode a `sockaddr_nl` at `offset`; returns `(ptr, len)`.
    fn sockaddr_nl(offset: usize, pid: u32, groups: u32) -> (u64, u32) {
        let page = scratch::user_page();
        let bytes = netlink::encode_sockaddr_nl(pid, groups);
        scratch::write_bytes(page + offset as u64, &bytes);
        (page + offset as u64, bytes.len() as u32)
    }

    fn bound_pid_groups() -> (u32, u32) {
        let page = scratch::user_page();
        (
            scratch::read_u32(page + SOCKADDR2 as u64 + 4),
            scratch::read_u32(page + SOCKADDR2 as u64 + 8),
        )
    }

    fn getsockname(fd: u64) -> i64 {
        let page = scratch::user_page();
        scratch::write_u32(page + ADDRLEN2 as u64, 12);
        dispatch(
            nr::GETSOCKNAME,
            fd,
            page + SOCKADDR2 as u64,
            page + ADDRLEN2 as u64,
            0,
            0,
            0,
        )
    }

    #[test]
    fn netlink_socket_creates_uevent_and_route_descriptors() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let uevent = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW | SOCK_CLOEXEC);
        assert!(fd_get_cloexec(0, uevent).unwrap());
        let route = new_netlink(NETLINK_ROUTE, SOCK_DGRAM);
        assert!(!fd_get_cloexec(0, route).unwrap());

        let page = scratch::user_page();
        let value = page + DATA as u64;
        let len = page + ADDRLEN as u64;
        for (fd, kind, protocol) in [
            (uevent, SOCK_RAW as i32, NETLINK_KOBJECT_UEVENT as i32),
            (route, SOCK_DGRAM as i32, NETLINK_ROUTE as i32),
        ] {
            for (option, expected) in [
                (SO_DOMAIN, i32::from(AF_NETLINK)),
                (SO_TYPE, kind),
                (SO_PROTOCOL, protocol),
            ] {
                scratch::write_u32(len, 4);
                assert_eq!(
                    dispatch(nr::GETSOCKOPT, fd, SOL_SOCKET, option, value, len, 0),
                    0
                );
                assert_eq!(scratch::read_i32(value), expected);
            }
        }

        fd_close(0, uevent).unwrap();
        fd_close(0, route).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_socket_accepts_sock_nonblock_and_rejects_bad_protocols_types() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let socket = new_netlink(NETLINK_ROUTE, SOCK_DGRAM | SOCK_NONBLOCK);
        assert_eq!(
            fd_status_flags(0, socket).unwrap(),
            OpenFlags::NONBLOCK.bits()
        );
        fd_close(0, socket).unwrap();

        for protocol in [1u32, 16, u32::MAX] {
            assert_eq!(
                dispatch(
                    nr::SOCKET,
                    u64::from(AF_NETLINK),
                    SOCK_RAW,
                    u64::from(protocol),
                    0,
                    0,
                    0,
                ),
                Errno::EPROTONOSUPPORT.as_i64(),
                "protocol {protocol}"
            );
        }
        // A protocol that does not fit in 32 bits is not silently truncated.
        assert_eq!(
            dispatch(
                nr::SOCKET,
                u64::from(AF_NETLINK),
                SOCK_RAW,
                0x1_0000_0000,
                0,
                0,
                0,
            ),
            Errno::EPROTONOSUPPORT.as_i64()
        );
        for kind in [SOCK_STREAM, 4] {
            assert_eq!(
                dispatch(nr::SOCKET, u64::from(AF_NETLINK), kind, 0, 0, 0, 0),
                Errno::ESOCKTNOSUPPORT.as_i64(),
                "type {kind}"
            );
        }
        cleanup();
    }

    #[test]
    fn netlink_bind_and_getsockname_roundtrip() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 4321, 0x3);
        assert_eq!(
            dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0),
            Errno::EINVAL.as_i64(),
            "KOBJECT_UEVENT only exposes group 1"
        );

        let (addr, len) = sockaddr_nl(SOCKADDR, 4321, 1);
        assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);

        assert_eq!(getsockname(fd), 0);
        assert_eq!(bound_pid_groups(), (4321, 1));
        assert_eq!(
            scratch::read_u32(scratch::user_page() + SOCKADDR2 as u64),
            u32::from(AF_NETLINK)
        );
        assert_eq!(
            scratch::read_u32(scratch::user_page() + ADDRLEN2 as u64),
            12
        );

        // Rebinding updates the group mask without changing the port id.
        let (addr, len) = sockaddr_nl(SOCKADDR, 4321, 0);
        assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);
        assert_eq!(getsockname(fd), 0);
        assert_eq!(bound_pid_groups(), (4321, 0));

        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_recvmsg_scatters_uevent_and_writes_source() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW | SOCK_NONBLOCK);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 1);
        assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);

        const MSG: u64 = 256;
        const NAME: u64 = 128;
        const IOV: u64 = 320;
        const DATA: u64 = 512;
        let page = scratch::user_page();
        scratch::write_bytes(page + MSG, &[0u8; 56]);
        scratch::write_bytes(page + NAME, &[0u8; 12]);
        scratch::write_u64(page + MSG, page + NAME);
        scratch::write_u32(page + MSG + 8, 12);
        scratch::write_u64(page + MSG + 16, page + IOV);
        scratch::write_u64(page + MSG + 24, 1);
        scratch::write_u64(page + IOV, page + DATA);
        scratch::write_u64(page + IOV + 8, 256);

        let result = dispatch(nr::RECVMSG, fd, page + MSG, MSG_DONTWAIT, 0, 0, 0);
        assert!(result > 0, "recvmsg: {result}");
        assert_eq!(
            scratch::read_u32(page + MSG + 40),
            0,
            "msg_controllen is cleared"
        );
        assert_eq!(
            scratch::read_u32(page + MSG + 48),
            0,
            "msg_flags is cleared"
        );
        assert_eq!(
            scratch::read_u32(page + MSG + 8),
            u32::from(netlink::SOCKADDR_NL_LEN as u16),
            "kernel sockaddr_nl length"
        );
        assert_eq!(
            scratch::read_u32(page + NAME),
            u32::from(AF_NETLINK),
            "source family"
        );
        assert_eq!(scratch::read_u32(page + NAME + 4), 0, "kernel port id");
        assert_eq!(scratch::read_u32(page + NAME + 8), 0, "kernel groups");
        let mut payload = [0u8; 32];
        scratch::read_bytes(page + DATA, &mut payload);
        assert!(
            payload.starts_with(b"add@/devices/virtual/"),
            "payload: {:?}",
            payload
        );
        assert_eq!(
            dispatch(nr::RECVMSG, fd, 0, MSG_DONTWAIT, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );

        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_bind_zero_assigns_unique_port_ids() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let first = new_netlink(NETLINK_ROUTE, SOCK_DGRAM);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 1);
        assert_eq!(dispatch(nr::BIND, first, addr, u64::from(len), 0, 0, 0), 0);
        assert_eq!(getsockname(first), 0);
        let (first_pid, groups) = bound_pid_groups();
        assert_ne!(first_pid, 0);
        assert_eq!(groups, 1);

        let second = new_netlink(NETLINK_ROUTE, SOCK_DGRAM);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 0);
        assert_eq!(dispatch(nr::BIND, second, addr, u64::from(len), 0, 0, 0), 0);
        assert_eq!(getsockname(second), 0);
        let (second_pid, _) = bound_pid_groups();
        assert_ne!(second_pid, 0);
        assert_ne!(first_pid, second_pid);

        fd_close(0, first).unwrap();
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_bind_rejects_short_and_foreign_addresses() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_ROUTE, SOCK_DGRAM);
        let (addr, _) = sockaddr_nl(SOCKADDR, 1, 0);
        // One byte short of sizeof(struct sockaddr_nl).
        assert_eq!(
            dispatch(nr::BIND, fd, addr, 11, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // An IPv4 address does not bind a netlink socket.
        let page = scratch::user_page();
        let ipv4 = encode_sockaddr(Ipv4Addr::LOOPBACK, 80);
        scratch::write_bytes(page + SOCKADDR as u64, &ipv4);
        assert_eq!(
            dispatch(nr::BIND, fd, page + SOCKADDR as u64, 16, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // Neither does an AF_UNIX pathname.
        let mut unix = [0u8; 20];
        unix[0..2].copy_from_slice(&1u16.to_ne_bytes());
        unix[2..8].copy_from_slice(b"/x.soc");
        unix[8] = 0;
        scratch::write_bytes(page + SOCKADDR as u64, &unix);
        assert_eq!(
            dispatch(nr::BIND, fd, page + SOCKADDR as u64, 9, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_sendto_accepts_and_discards_while_groups_are_denied() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let page = scratch::user_page();
        scratch::write_bytes(page + DATA as u64, b"hello");

        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                fd,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        // A null destination behaves like send(2) with the kernel as peer.
        assert_eq!(dispatch(nr::SENDTO, fd, page + DATA as u64, 5, 0, 0, 0), 5);
        // write(2) goes through the same discard path.
        assert_eq!(fd_write(0, fd, b"hello").unwrap(), 5);

        // Multicast groups need privilege, like Linux without CAP_NET_ADMIN.
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 1);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                fd,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            Errno::EPERM.as_i64()
        );

        // An AF_INET destination is not a netlink address.
        let ipv4 = encode_sockaddr(Ipv4Addr::LOOPBACK, 80);
        scratch::write_bytes(page + SOCKADDR as u64, &ipv4);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                fd,
                page + DATA as u64,
                5,
                0,
                page + SOCKADDR as u64,
                16,
            ),
            Errno::EINVAL.as_i64()
        );

        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_recvfrom_is_eagain_in_both_modes() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let page = scratch::user_page();
        scratch::write_u32(page + ADDRLEN2 as u64, 12);
        let sockaddr = page + SOCKADDR2 as u64;
        let addrlen = page + ADDRLEN2 as u64;
        let buffer = page + DATA as u64;

        assert_eq!(
            dispatch(
                nr::RECVFROM,
                fd,
                buffer,
                16,
                MSG_DONTWAIT,
                sockaddr,
                addrlen
            ),
            Errno::EAGAIN.as_i64()
        );
        // The blocking path returns EAGAIN instead of registering a pending
        // read, so a direct recvfrom(2) cannot park systemd/udev forever.
        assert_eq!(
            dispatch(nr::RECVFROM, fd, buffer, 16, 0, 0, 0),
            Errno::EAGAIN.as_i64()
        );
        assert_eq!(
            fd_read(0, fd, &mut [0u8; 8]).unwrap_err(),
            KernelError::WouldBlock
        );

        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_poll_is_writable_but_never_readable() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        assert_eq!(fd_poll(0, fd, POLLIN), 0);
        assert_eq!(fd_poll(0, fd, POLLIN | POLLOUT), POLLOUT);
        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn af_inet_sockets_still_work_next_to_netlink() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let netlink = new_netlink(NETLINK_ROUTE, SOCK_RAW);
        let udp = dispatch(nr::SOCKET, 2, SOCK_DGRAM, 0, 0, 0, 0);
        assert!(udp >= 0, "AF_INET UDP socket: {udp}");
        let udp = udp as u64;
        let page = scratch::user_page();
        let value = page + DATA as u64;
        let len = page + ADDRLEN as u64;
        for (option, expected) in [
            (SO_DOMAIN, 2),
            (SO_TYPE, SOCK_DGRAM as i32),
            (SO_PROTOCOL, 17),
        ] {
            scratch::write_u32(len, 4);
            assert_eq!(
                dispatch(nr::GETSOCKOPT, udp, SOL_SOCKET, option, value, len, 0),
                0
            );
            assert_eq!(scratch::read_i32(value), expected);
        }
        assert_eq!(
            dispatch(nr::SENDTO, udp, 0, 0, 0, 0, 16),
            Errno::ENOTCONN.as_i64()
        );
        assert_eq!(
            dispatch(nr::LISTEN, udp, 8, 0, 0, 0, 0),
            Errno::EOPNOTSUPP.as_i64()
        );
        let tcp = dispatch(nr::SOCKET, 2, SOCK_STREAM, 0, 0, 0, 0);
        assert!(tcp >= 0, "AF_INET TCP socket: {tcp}");
        assert_eq!(
            dispatch(nr::LISTEN, tcp as u64, 8, 0, 0, 0, 0),
            Errno::ENETDOWN.as_i64()
        );

        fd_close(0, udp).unwrap();
        fd_close(0, tcp as u64).unwrap();
        fd_close(0, netlink).unwrap();
        cleanup();
    }
}
