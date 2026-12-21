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

// Test-only descriptor-slot override for socket syscalls.
//
// Host tests install fake process slots without `process::init`, so the real
// slot helpers fall back to 0. Cross-slot tests opt into their table slot for
// the current test thread only, leaving other tests on the default fallback.
std::thread_local! {
    static TEST_SLOT: core::cell::Cell<Option<usize>> = const { core::cell::Cell::new(None) };
}

pub(super) fn test_slot() -> Option<usize> {
    TEST_SLOT.with(|current| current.get())
}

pub(super) fn set_test_slot(slot: usize) {
    TEST_SLOT.with(|current| current.set(Some(slot)));
}

pub(super) fn clear_test_slot() {
    TEST_SLOT.with(|current| current.set(None));
}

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
        Errno::EDESTADDRREQ.as_i64()
    );
    assert_eq!(
        dispatch(nr::SENDTO, udp, 0, 0, MSG_DONTWAIT, 0, 16),
        Errno::EDESTADDRREQ.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, MSG_NOSIGNAL, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, MSG_DONTWAIT, 0, 0),
        Errno::ENETDOWN.as_i64()
    );

    // MSG_PEEK is accepted on TCP receive (non-destructive peek) and reaches
    // the stack, while unknown bits are rejected on both directions.
    assert_eq!(
        dispatch(nr::SENDTO, tcp, 0, 0, MSG_PEEK, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, tcp, 0, 0, MSG_PEEK, 0, 0),
        Errno::ENETDOWN.as_i64()
    );
    assert_eq!(
        dispatch(nr::RECVFROM, udp, 0, 0, MSG_PEEK, 0, 0),
        Errno::EINVAL.as_i64()
    );
    for flags in [0x8000, 1 << 20] {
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
pub(super) mod scratch {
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

    // Buffer sizes follow Linux: the input is doubled on storage and that
    // doubled value is what getsockopt reports.
    for (option, size) in [(SO_RCVBUF, 65_536), (SO_SNDBUF, 32_768)] {
        scratch::write_i32(value, size);
        assert_eq!(setsockopt(tcp, SOL_SOCKET, option, value, 4), 0);
        scratch::write_u32(len, 4);
        assert_eq!(getsockopt(tcp, SOL_SOCKET, option, value, len), 0);
        assert_eq!(scratch::read_i32(value), size * 2);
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

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
#[test]
fn new_socket_options_roundtrip_and_bind_device_validation() {
    use crate::net::{
        IFNAMSIZ, SO_BINDTODEVICE, SO_PRIORITY, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL,
    };

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();
    let value = scratch::user_page();
    let len = value + 64;
    let tcp = new_socket(SOCK_STREAM);

    // SO_PRIORITY stores and reports 0..=6.
    scratch::write_i32(value, 6);
    assert_eq!(setsockopt(tcp, SOL_SOCKET, SO_PRIORITY, value, 4), 0);
    scratch::write_u32(len, 4);
    assert_eq!(getsockopt(tcp, SOL_SOCKET, SO_PRIORITY, value, len), 0);
    assert_eq!(scratch::read_i32(value), 6);
    assert_eq!(scratch::read_u32(len), 4);

    // SO_BINDTODEVICE names an existing interface and round-trips with NUL.
    scratch::write_bytes(value, b"lo\0");
    assert_eq!(setsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, 3), 0);
    scratch::write_u32(len, IFNAMSIZ as u32);
    assert_eq!(getsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, len), 0);
    assert_eq!(scratch::read_u32(len), 3);
    let mut name = [0u8; 4];
    scratch::read_bytes(value, &mut name);
    assert_eq!(&name[..3], b"lo\0");
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, 0),
        Errno::EINVAL.as_i64()
    );
    scratch::write_bytes(value, b"missing0\0");
    assert_eq!(
        setsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, 9),
        Errno::ENODEV.as_i64()
    );
    scratch::write_bytes(value, &[0u8]);
    assert_eq!(setsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, 1), 0);
    scratch::write_u32(len, IFNAMSIZ as u32);
    assert_eq!(getsockopt(tcp, SOL_SOCKET, SO_BINDTODEVICE, value, len), 0);
    assert_eq!(scratch::read_u32(len), 1);

    // TCP_KEEPIDLE/KEEPINTVL/KEEPCNT round-trip and reject non-positive values.
    for (option, expected) in [(TCP_KEEPIDLE, 30), (TCP_KEEPINTVL, 5), (TCP_KEEPCNT, 3)] {
        scratch::write_i32(value, expected);
        assert_eq!(setsockopt(tcp, IPPROTO_TCP, option, value, 4), 0);
        scratch::write_u32(len, 4);
        assert_eq!(getsockopt(tcp, IPPROTO_TCP, option, value, len), 0);
        assert_eq!(scratch::read_i32(value), expected);
    }
    scratch::write_i32(value, 0);
    assert_eq!(
        setsockopt(tcp, IPPROTO_TCP, TCP_KEEPIDLE, value, 4),
        Errno::EINVAL.as_i64()
    );

    dispatch(nr::CLOSE, tcp, 0, 0, 0, 0, 0);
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
        AF_NETLINK, MSG_CTRUNC, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SOCK_CLOEXEC, SOCK_DGRAM,
        SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM, encode_sockaddr,
    };

    use super::scratch;

    const SOCKADDR: usize = 0;
    const ADDRLEN: usize = 16;
    const DATA: usize = 32;
    const SOCKADDR2: usize = 64;
    const ADDRLEN2: usize = 80;
    const MSGHDR: usize = 256;
    const MSG_NAME: usize = 384;
    const MSG_IOV: usize = 448;
    const MSG_CONTROL: usize = 512;
    const PAYLOAD: usize = 1024;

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

    fn bound_address(fd: u64) -> (u32, u32) {
        assert_eq!(getsockname(fd), 0);
        bound_pid_groups()
    }

    fn read_u64_at(page: u64, offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        scratch::read_bytes(page + offset as u64, &mut raw);
        u64::from_ne_bytes(raw)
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
        scratch::write_u64(page + MSGHDR as u64, name_ptr);
        scratch::write_u32(page + MSGHDR as u64 + 8, name_len);
        scratch::write_u64(page + MSGHDR as u64 + 16, iov_ptr);
        scratch::write_u64(page + MSGHDR as u64 + 24, iov_len);
        scratch::write_u64(page + MSGHDR as u64 + 32, control_ptr);
        scratch::write_u64(page + MSGHDR as u64 + 40, control_len);
    }

    fn put_iovec(page: u64, index: usize, base: u64, len: u64) {
        let offset = MSG_IOV + index * 16;
        scratch::write_u64(page + offset as u64, base);
        scratch::write_u64(page + offset as u64 + 8, len);
    }

    fn set_pascred(fd: u64) {
        let page = scratch::user_page();
        scratch::write_i32(page + ADDRLEN as u64, 1);
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_PASSCRED,
                page + ADDRLEN as u64,
                4,
                0,
            ),
            0
        );
    }

    fn sendmsg_direct(fd: u64, msg: usize, flags: u64) -> i64 {
        crate::syscall::net::sys_sendmsg(fd, scratch::user_page() + msg as u64, flags)
    }

    fn recvmsg_direct(fd: u64, msg: usize, flags: u64) -> i64 {
        dispatch(
            nr::RECVMSG,
            fd,
            scratch::user_page() + msg as u64,
            flags,
            0,
            0,
            0,
        )
    }

    fn put_control_header(page: u64, offset: usize, len: usize, level: i32, cmsg_type: i32) {
        scratch::write_bytes(page + offset as u64, &[0u8; 64]);
        scratch::write_bytes(page + offset as u64, &len.to_ne_bytes());
        scratch::write_i32(page + offset as u64 + 8, level);
        scratch::write_i32(page + offset as u64 + 12, cmsg_type);
    }

    fn put_credentials(page: u64, offset: usize, pid: i32, uid: u32, gid: u32) {
        scratch::write_i32(page + offset as u64, pid);
        scratch::write_u32(page + offset as u64 + 4, uid);
        scratch::write_u32(page + offset as u64 + 8, gid);
    }

    fn drain_netlink(fd: u64) {
        let mut buffer = [0u8; 512];
        while fd_read(0, fd, &mut buffer).is_ok() {}
    }

    fn setsockopt_int(fd: u64, level: u64, optname: u64, value: i32) -> i64 {
        let page = scratch::user_page();
        scratch::write_i32(page + DATA as u64, value);
        dispatch(nr::SETSOCKOPT, fd, level, optname, page + DATA as u64, 4, 0)
    }

    fn getsockopt_int(fd: u64, level: u64, optname: u64) -> (i64, i32, u32) {
        let page = scratch::user_page();
        scratch::write_u32(page + ADDRLEN as u64, 4);
        let result = dispatch(
            nr::GETSOCKOPT,
            fd,
            level,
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

    fn opt_value(page: u64, offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        scratch::read_bytes(page + offset as u64, &mut raw);
        u64::from_ne_bytes(raw)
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

        for protocol in [1u32, 17, u32::MAX] {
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
            0,
            "groups 1|2 combination is accepted"
        );

        assert_eq!(getsockname(fd), 0);
        assert_eq!(bound_pid_groups(), (4321, 3));
        assert_eq!(
            scratch::read_u32(scratch::user_page() + SOCKADDR2 as u64),
            u32::from(AF_NETLINK)
        );
        assert_eq!(
            scratch::read_u32(scratch::user_page() + ADDRLEN2 as u64),
            12
        );

        // Unknown group bits stay EINVAL.
        let (addr, len) = sockaddr_nl(SOCKADDR, 4321, 0x4);
        assert_eq!(
            dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0),
            Errno::EINVAL.as_i64()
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
        assert_eq!(
            scratch::read_u32(page + NAME + 8),
            kernel_net::netlink::KOBJECT_UEVENT_KERNEL_GROUP,
            "kernel event source group"
        );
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
    fn netlink_sendto_accepts_kernel_and_user_unicast_and_multicast() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let group_two = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 5101, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 5102, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );
        let (addr, len) = sockaddr_nl(SOCKADDR, 5103, 2);
        assert_eq!(
            dispatch(nr::BIND, group_two, addr, u64::from(len), 0, 0, 0),
            0
        );

        let page = scratch::user_page();
        scratch::write_bytes(page + DATA as u64, b"hello");
        // Destination (0, 0) is the kernel default peer and is discarded.
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        assert_eq!(
            dispatch(nr::SENDTO, sender, page + DATA as u64, 5, 0, 0, 0),
            5
        );
        assert_eq!(fd_write(0, sender, b"hello").unwrap(), 5);

        // User-to-user unicast to the receiver port id.
        let (addr, len) = sockaddr_nl(SOCKADDR, 5102, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        let mut buffer = [0u8; 16];
        scratch::write_u32(page + ADDRLEN2 as u64, 12);
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                page + PAYLOAD as u64,
                16,
                MSG_DONTWAIT,
                page + SOCKADDR2 as u64,
                page + ADDRLEN2 as u64,
            ),
            5
        );
        scratch::read_bytes(page + PAYLOAD as u64, &mut buffer[..5]);
        assert_eq!(&buffer[..5], b"hello");
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), 5101);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 0);

        // User multicast to group 2 (the udev processed-event group).
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 2);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        scratch::write_u32(page + ADDRLEN2 as u64, 12);
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                group_two,
                page + PAYLOAD as u64,
                16,
                MSG_DONTWAIT,
                page + SOCKADDR2 as u64,
                page + ADDRLEN2 as u64,
            ),
            5
        );
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), 5101);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 2);
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                page + PAYLOAD as u64,
                16,
                MSG_DONTWAIT,
                0,
                0,
            ),
            Errno::EAGAIN.as_i64(),
            "group 2 multicast must not reach group 0"
        );

        // An AF_INET destination is not a netlink address.
        let ipv4 = encode_sockaddr(Ipv4Addr::LOOPBACK, 80);
        scratch::write_bytes(page + SOCKADDR as u64, &ipv4);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                page + SOCKADDR as u64,
                16,
            ),
            Errno::EINVAL.as_i64()
        );

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        fd_close(0, group_two).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_recvfrom_peek_trunc_reports_size_without_consuming() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6601, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6602, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );
        let page = scratch::user_page();
        scratch::write_bytes(page + DATA as u64, b"hello");
        let (addr, len) = sockaddr_nl(SOCKADDR, 6602, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                0,
                0,
                MSG_PEEK | u64::from(MSG_TRUNC),
                0,
                0,
            ),
            5,
            "systemd next_datagram_size_fd probe"
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                0,
                0,
                MSG_PEEK | u64::from(MSG_TRUNC),
                0,
                0,
            ),
            5,
            "peek must not dequeue the datagram"
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                page + PAYLOAD as u64,
                16,
                MSG_DONTWAIT,
                0,
                0,
            ),
            5
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                0,
                0,
                MSG_PEEK | u64::from(MSG_TRUNC),
                0,
                0,
            ),
            Errno::EAGAIN.as_i64()
        );

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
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
            Errno::EDESTADDRREQ.as_i64()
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

    #[test]
    fn netlink_bind_groups_duplicates_and_autobind() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        for (index, groups) in [1u32, 2, 3].into_iter().enumerate() {
            let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
            let (addr, len) = sockaddr_nl(SOCKADDR, 0, groups);
            assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);
            let (pid, stored) = bound_address(fd);
            assert_ne!(pid, 0, "autobind case {index}");
            assert_eq!(stored, groups);
            fd_close(0, fd).unwrap();
        }

        let foreign = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 0x4);
        assert_eq!(
            dispatch(nr::BIND, foreign, addr, u64::from(len), 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        fd_close(0, foreign).unwrap();

        let first = new_netlink(NETLINK_ROUTE, SOCK_RAW);
        let second = new_netlink(NETLINK_ROUTE, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6001, 0);
        assert_eq!(dispatch(nr::BIND, first, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6001, 0);
        assert_eq!(
            dispatch(nr::BIND, second, addr, u64::from(len), 0, 0, 0),
            Errno::EADDRINUSE.as_i64()
        );
        assert_eq!(
            dispatch(nr::BIND, second, addr, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        fd_close(0, first).unwrap();
        let (addr, len) = sockaddr_nl(SOCKADDR, 6001, 0);
        assert_eq!(dispatch(nr::BIND, second, addr, u64::from(len), 0, 0, 0), 0);
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_sendmsg_scatters_and_recvmsg_delivers_credentials() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        set_pascred(receiver);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6101, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6102, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );

        let page = scratch::user_page();
        scratch::write_bytes(page + PAYLOAD as u64, b"libudev");
        scratch::write_bytes(page + PAYLOAD as u64 + 64, b"-event!");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        put_iovec(page, 1, page + PAYLOAD as u64 + 64, 7);
        scratch::write_bytes(
            page + MSG_NAME as u64,
            &netlink::encode_sockaddr_nl(6102, 0),
        );
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            2,
            0,
            0,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), 14);

        put_iovec(page, 0, page + PAYLOAD as u64 + 256, 64);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        let result = recvmsg_direct(
            receiver,
            MSGHDR,
            MSG_DONTWAIT | 0x4000_0000, // MSG_CMSG_CLOEXEC
        );
        assert_eq!(result, 14);
        let mut payload = [0u8; 14];
        scratch::read_bytes(page + PAYLOAD as u64 + 256, &mut payload);
        assert_eq!(&payload, b"libudev-event!");
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 8), 12);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), 6101);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 0);
        assert_eq!(read_u64_at(page, MSGHDR + 40), 32);
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 48), 0);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 28);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 8), 1);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 2);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 1);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 20), 0);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 24), 0);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 28), 0);

        assert_eq!(
            recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT),
            Errno::EAGAIN.as_i64()
        );
        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_sendmsg_multicast_group_two_and_closed_receiver() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let monitor = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let closed = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6201, 2);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6202, 2);
        assert_eq!(
            dispatch(nr::BIND, monitor, addr, u64::from(len), 0, 0, 0),
            0
        );
        let (addr, len) = sockaddr_nl(SOCKADDR, 6203, 0);
        assert_eq!(dispatch(nr::BIND, closed, addr, u64::from(len), 0, 0, 0), 0);

        let page = scratch::user_page();
        scratch::write_bytes(page + PAYLOAD as u64, b"libudev");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        scratch::write_bytes(page + MSG_NAME as u64, &netlink::encode_sockaddr_nl(0, 2));
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), 7);

        put_iovec(page, 0, page + PAYLOAD as u64 + 128, 32);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(recvmsg_direct(monitor, MSGHDR, MSG_DONTWAIT), 7);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), 6201);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 2);
        assert_eq!(
            recvmsg_direct(sender, MSGHDR, MSG_DONTWAIT),
            Errno::EAGAIN.as_i64(),
            "sender is excluded from its own multicast"
        );

        fd_close(0, closed).unwrap();
        scratch::write_bytes(page + PAYLOAD as u64, b"libudev");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        scratch::write_bytes(page + MSG_NAME as u64, &netlink::encode_sockaddr_nl(0, 2));
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(
            sendmsg_direct(sender, MSGHDR, 0),
            7,
            "closed group-0 receiver does not affect group-2 multicast"
        );
        put_iovec(page, 0, page + PAYLOAD as u64 + 128, 32);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(recvmsg_direct(monitor, MSGHDR, MSG_DONTWAIT), 7);

        let (addr, len) = sockaddr_nl(SOCKADDR, 6203, 0);
        scratch::write_bytes(page + DATA as u64, b"hello");
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            Errno::ECONNREFUSED.as_i64(),
            "unicast to a closed receiver is refused"
        );
        let replacement = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6203, 0);
        assert_eq!(
            dispatch(nr::BIND, replacement, addr, u64::from(len), 0, 0, 0),
            0
        );

        fd_close(0, sender).unwrap();
        fd_close(0, monitor).unwrap();
        fd_close(0, replacement).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_sendmsg_validates_malformed_and_explicit_controls() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6301, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6302, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );

        let page = scratch::user_page();
        scratch::write_bytes(page + PAYLOAD as u64, b"payload");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        scratch::write_bytes(
            page + MSG_NAME as u64,
            &netlink::encode_sockaddr_nl(6302, 0),
        );

        // Null control pointer with a non-zero length.
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            16,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EFAULT.as_i64());

        // Length above INT_MAX.
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            u64::from(i32::MAX as u32) + 1,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EINVAL.as_i64());

        // cmsg_len smaller than struct cmsghdr.
        put_control_header(page, MSG_CONTROL, 8, 1, 2);
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            32,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EINVAL.as_i64());

        // cmsg_len past the control buffer.
        put_control_header(page, MSG_CONTROL, 64, 1, 2);
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EINVAL.as_i64());

        // SCM_RIGHTS is not supported on netlink.
        put_control_header(page, MSG_CONTROL, 16, 1, 1);
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EINVAL.as_i64());

        // Wrong SCM_CREDENTIALS payload length.
        put_control_header(page, MSG_CONTROL, 24, 1, 2);
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), Errno::EINVAL.as_i64());

        assert_eq!(
            fd_read(0, receiver, &mut [0u8; 16]).unwrap_err(),
            KernelError::WouldBlock,
            "malformed sends must not enqueue a datagram"
        );

        // Unknown control level is structurally validated and ignored.
        put_control_header(page, MSG_CONTROL, 16, 1234, 7);
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            16,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), 7);
        let mut read_buffer = [0u8; 16];
        assert_eq!(fd_read(0, receiver, &mut read_buffer).unwrap(), 7);
        assert_eq!(&read_buffer[..7], b"payload");

        // A valid explicit SCM_CREDENTIALS override is accepted.
        put_control_header(page, MSG_CONTROL, 28, 1, 2);
        put_credentials(page, MSG_CONTROL + 16, 1, 0, 0);
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            32,
        );
        assert_eq!(sendmsg_direct(sender, MSGHDR, 0), 7);
        assert_eq!(fd_read(0, receiver, &mut read_buffer).unwrap(), 7);

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_recvmsg_validates_control_buffer_and_truncates_cmsg() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        set_pascred(receiver);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6401, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6402, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );
        let page = scratch::user_page();
        let send_one = |payload: &[u8]| {
            scratch::write_bytes(page + PAYLOAD as u64, payload);
            let (addr, len) = sockaddr_nl(SOCKADDR, 6402, 0);
            assert_eq!(
                dispatch(
                    nr::SENDTO,
                    sender,
                    page + PAYLOAD as u64,
                    payload.len() as u64,
                    0,
                    addr,
                    u64::from(len),
                ),
                payload.len() as i64
            );
        };

        send_one(b"hello");
        put_iovec(page, 0, page + PAYLOAD as u64 + 128, 16);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 32);
        assert_eq!(
            recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT),
            Errno::EFAULT.as_i64(),
            "null control pointer with length is EFAULT"
        );
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            u64::from(i32::MAX as u32) + 1,
        );
        assert_eq!(
            recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT),
            Errno::EINVAL.as_i64(),
            "large control length is EINVAL"
        );
        // Invalid control validation leaves the queued datagram untouched.
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            8,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 5);
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 48), MSG_CTRUNC);
        assert_eq!(read_u64_at(page, MSGHDR + 40), 0);
        let mut data = [0u8; 5];
        scratch::read_bytes(page + PAYLOAD as u64 + 128, &mut data);
        assert_eq!(&data, b"hello");

        // Full CMSG_SPACE(12) receives header, ucred and msg_controllen=32.
        send_one(b"world");
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 5);
        assert_eq!(read_u64_at(page, MSGHDR + 40), 32);
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 48), 0);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 28);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 1);

        // A 20-byte control buffer gets a truncated cmsg and MSG_CTRUNC.
        send_one(b"again");
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            20,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 5);
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 48), MSG_CTRUNC);
        assert_eq!(read_u64_at(page, MSGHDR + 40), 20);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 20);

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_kernel_uevents_stay_in_group_one_with_zero_credentials() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let kernel_group = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let udev_group = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        set_pascred(kernel_group);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 1);
        assert_eq!(
            dispatch(nr::BIND, kernel_group, addr, u64::from(len), 0, 0, 0),
            0
        );
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 2);
        assert_eq!(
            dispatch(nr::BIND, udev_group, addr, u64::from(len), 0, 0, 0),
            0
        );
        drain_netlink(kernel_group);
        assert_eq!(
            fd_read(0, udev_group, &mut [0u8; 16]).unwrap_err(),
            KernelError::WouldBlock,
            "group 2 receives no kernel snapshot"
        );

        let event = b"add@/devices/virtual/test0\0ACTION=add\0\0";
        let delivered = kernel_net::netlink::broadcast_uevent(event);
        assert!(delivered >= 1);

        let page = scratch::user_page();
        put_iovec(page, 0, page + PAYLOAD as u64, 256);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_direct(kernel_group, MSGHDR, MSG_DONTWAIT),
            event.len() as i64
        );
        let mut payload = [0u8; 64];
        scratch::read_bytes(page + PAYLOAD as u64, &mut payload[..event.len()]);
        assert_eq!(&payload[..event.len()], event);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), 0);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 1);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 28);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 0);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 20), 0);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 24), 0);

        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_direct(udev_group, MSGHDR, MSG_DONTWAIT),
            Errno::EAGAIN.as_i64(),
            "kernel group 1 uevent is not delivered to group 2"
        );

        fd_close(0, kernel_group).unwrap();
        fd_close(0, udev_group).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_manager_worker_and_libudev_pair_roundtrip() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let manager = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let worker = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let monitor = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        set_pascred(manager);
        set_pascred(worker);
        set_pascred(monitor);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 1);
        assert_eq!(
            dispatch(nr::BIND, manager, addr, u64::from(len), 0, 0, 0),
            0
        );
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 0);
        assert_eq!(dispatch(nr::BIND, worker, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 0, 2);
        assert_eq!(
            dispatch(nr::BIND, monitor, addr, u64::from(len), 0, 0, 0),
            0
        );
        drain_netlink(manager);
        let manager_pid = bound_address(manager).0;
        let worker_pid = bound_address(worker).0;
        let monitor_pid = bound_address(monitor).0;
        assert_ne!(worker_pid, 0);
        assert_ne!(monitor_pid, 0);

        let page = scratch::user_page();
        scratch::write_bytes(page + PAYLOAD as u64, b"libudev");
        scratch::write_bytes(page + PAYLOAD as u64 + 32, b"-work");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        put_iovec(page, 1, page + PAYLOAD as u64 + 32, 5);
        scratch::write_bytes(
            page + MSG_NAME as u64,
            &netlink::encode_sockaddr_nl(worker_pid, 0),
        );
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            2,
            0,
            0,
        );
        assert_eq!(sendmsg_direct(manager, MSGHDR, 0), 12);

        put_iovec(page, 0, page + PAYLOAD as u64 + 128, 64);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_direct(worker, MSGHDR, MSG_DONTWAIT), 12);
        let mut payload = [0u8; 12];
        scratch::read_bytes(page + PAYLOAD as u64 + 128, &mut payload);
        assert_eq!(&payload, b"libudev-work");
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), manager_pid);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 0);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 1);

        scratch::write_bytes(page + PAYLOAD as u64 + 256, b"libudev-event");
        put_iovec(page, 0, page + PAYLOAD as u64 + 256, 13);
        scratch::write_bytes(page + MSG_NAME as u64, &netlink::encode_sockaddr_nl(0, 2));
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_direct(worker, MSGHDR, 0), 13);

        put_iovec(page, 0, page + PAYLOAD as u64 + 512, 64);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_direct(monitor, MSGHDR, MSG_DONTWAIT), 13);
        scratch::read_bytes(page + PAYLOAD as u64 + 512, &mut payload[..12]);
        assert_eq!(&payload[..12], b"libudev-even");
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 4), worker_pid);
        assert_eq!(scratch::read_u32(page + SOCKADDR2 as u64 + 8), 2);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 1);

        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(
            recvmsg_direct(manager, MSGHDR, MSG_DONTWAIT),
            Errno::EAGAIN.as_i64(),
            "group 1 manager does not receive group 2 processed events"
        );

        fd_close(0, manager).unwrap();
        fd_close(0, worker).unwrap();
        fd_close(0, monitor).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_sendto_queue_full_and_response_after_drain() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6501, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6502, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );
        let page = scratch::user_page();
        scratch::write_bytes(page + DATA as u64, b"e\0");
        let (addr, len) = sockaddr_nl(SOCKADDR, 6502, 0);
        for _ in 0..netlink::MAX_QUEUED_MESSAGES {
            assert_eq!(
                dispatch(
                    nr::SENDTO,
                    sender,
                    page + DATA as u64,
                    2,
                    0,
                    addr,
                    u64::from(len),
                ),
                2
            );
        }
        let (addr, len) = sockaddr_nl(SOCKADDR, 6502, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                2,
                0,
                addr,
                u64::from(len),
            ),
            Errno::EAGAIN.as_i64()
        );
        scratch::write_u32(page + ADDRLEN2 as u64, 12);
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                receiver,
                page + PAYLOAD as u64,
                8,
                MSG_DONTWAIT,
                page + SOCKADDR2 as u64,
                page + ADDRLEN2 as u64,
            ),
            2
        );
        let (addr, len) = sockaddr_nl(SOCKADDR, 6502, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + DATA as u64,
                2,
                0,
                addr,
                u64::from(len),
            ),
            2
        );

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        cleanup();
    }
    #[test]
    fn timestamp_and_netlink_options_validate_and_roundtrip() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let _ = drain_netlink; // keep helper available in this module
        let fd = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let page = scratch::user_page();

        let (result, value, len) = (
            setsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMP, 1),
            0,
            0,
        );
        assert_eq!(result, 0);
        let _ = (value, len);
        let (result, value, len) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMP);
        assert_eq!((result, value, len), (0, 1, 4));
        let (_, newer, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMP_NEW);
        assert_eq!(newer, 0);
        let (_, ns, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPNS_OLD);
        assert_eq!(ns, 0);

        assert_eq!(
            setsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPNS_NEW, 1),
            0
        );
        let (_, ns_new, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPNS_NEW);
        let (_, ts_new, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMP_NEW);
        let (_, ts_old, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMP_OLD);
        let (_, ns_old, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPNS_OLD);
        assert_eq!((ns_new, ts_new, ts_old, ns_old), (1, 1, 0, 0));

        // SO_TIMESTAMPING accepts a 4-byte flags int or an 8-byte
        // `struct so_timestamping`.
        let flags = (crate::net::SOF_TIMESTAMPING_RX_SOFTWARE
            | crate::net::SOF_TIMESTAMPING_SOFTWARE) as i32;
        scratch::write_i32(page + DATA as u64, flags);
        scratch::write_i32(page + DATA as u64 + 4, 0);
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_TIMESTAMPING_OLD,
                page + DATA as u64,
                8,
                0,
            ),
            0
        );
        scratch::write_u32(page + ADDRLEN as u64, 8);
        assert_eq!(
            dispatch(
                nr::GETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_TIMESTAMPING_OLD,
                page + DATA as u64,
                page + ADDRLEN as u64,
                0,
            ),
            0
        );
        assert_eq!(scratch::read_i32(page + DATA as u64), flags);
        assert_eq!(scratch::read_i32(page + DATA as u64 + 4), 0);
        assert_eq!(scratch::read_u32(page + ADDRLEN as u64), 8);

        for bad in [1 << 19, -1] {
            assert_eq!(
                setsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPING_OLD, bad),
                Errno::EINVAL.as_i64(),
                "flags {bad:#x}"
            );
        }
        assert_eq!(
            setsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPING_OLD, 1 << 16),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            setsockopt_int(fd, SOL_SOCKET, crate::net::SO_TIMESTAMPING_OLD, 1 << 12),
            Errno::EINVAL.as_i64()
        );

        assert_eq!(
            setsockopt_int(fd, SOL_SOCKET, crate::net::SO_PASSRIGHTS, 1),
            0
        );
        let (_, passrights, _) = getsockopt_int(fd, SOL_SOCKET, crate::net::SO_PASSRIGHTS);
        assert_eq!(passrights, 1);

        // SO_ATTACH_FILTER/DETACH_FILTER accept a structurally valid fprog.
        scratch::write_bytes(page + DATA as u64, &[0u8; 16]);
        scratch::write_bytes(page + DATA as u64, &1u16.to_ne_bytes());
        scratch::write_bytes(
            page + DATA as u64 + 8,
            &(page + PAYLOAD as u64).to_ne_bytes(),
        );
        scratch::write_bytes(page + PAYLOAD as u64, &[0u8; 8]);
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_ATTACH_FILTER,
                page + DATA as u64,
                16,
                0,
            ),
            0
        );
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_ATTACH_FILTER,
                page + DATA as u64,
                8,
                0,
            ),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_ATTACH_FILTER,
                0,
                16,
                0,
            ),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                fd,
                SOL_SOCKET,
                crate::net::SO_DETACH_FILTER,
                page + DATA as u64,
                16,
                0,
            ),
            0
        );

        // SOL_NETLINK membership and LIST_MEMBERSHIPS. Membership works before
        // bind; explicit bind with nl_groups = 0 replaces it.
        scratch::write_u32(page + ADDRLEN2 as u64, 0);
        assert_eq!(
            dispatch(nr::GETSOCKOPT, fd, 270, 9, 0, page + ADDRLEN2 as u64, 0,),
            0
        );
        assert_eq!(scratch::read_u32(page + ADDRLEN2 as u64), 4);
        let list_memberships = |len: u32| {
            scratch::write_u32(page + ADDRLEN2 as u64, len);
            assert_eq!(
                dispatch(
                    nr::GETSOCKOPT,
                    fd,
                    270,
                    9,
                    page + DATA as u64,
                    page + ADDRLEN2 as u64,
                    0,
                ),
                0
            );
            assert_eq!(scratch::read_u32(page + ADDRLEN2 as u64), 4);
            scratch::read_u32(page + DATA as u64)
        };
        assert_eq!(list_memberships(4), 0);
        assert_eq!(setsockopt_int(fd, 270, 1, 1), 0);
        assert_eq!(list_memberships(4), 1);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6701, 0);
        assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);
        assert_eq!(list_memberships(4), 0);
        assert_eq!(setsockopt_int(fd, 270, 1, 1), 0);
        assert_eq!(setsockopt_int(fd, 270, 1, 2), 0);
        assert_eq!(setsockopt_int(fd, 270, 2, 1), 0);
        assert_eq!(list_memberships(4), 2);
        assert_eq!(setsockopt_int(fd, 270, 1, 3), Errno::EINVAL.as_i64());
        assert_eq!(setsockopt_int(fd, 270, 1, 0), Errno::EINVAL.as_i64());

        fd_close(0, fd).unwrap();
        cleanup();
    }

    #[test]
    fn netlink_recvmsg_attaches_timestamp_and_timestamping_cmsgs() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let sender = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let receiver = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6801, 0);
        assert_eq!(dispatch(nr::BIND, sender, addr, u64::from(len), 0, 0, 0), 0);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6802, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver, addr, u64::from(len), 0, 0, 0),
            0
        );
        set_pascred(receiver);
        assert_eq!(
            setsockopt_int(receiver, SOL_SOCKET, crate::net::SO_TIMESTAMP, 1),
            0
        );
        let page = scratch::user_page();
        scratch::write_bytes(page + PAYLOAD as u64, b"ts");
        let (addr, len) = sockaddr_nl(SOCKADDR, 6802, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + PAYLOAD as u64,
                2,
                0,
                addr,
                u64::from(len),
            ),
            2
        );
        put_iovec(page, 0, page + PAYLOAD as u64 + 128, 32);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            256,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 2);
        assert_eq!(opt_value(page, MSGHDR + 40), 64);
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 48), 0);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 28);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 8), 1);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 2);
        let second = MSG_CONTROL + 32;
        assert_eq!(read_u64_at(page, second), 32);
        assert_eq!(scratch::read_i32(page + second as u64 + 8), 1);
        assert_eq!(scratch::read_i32(page + second as u64 + 12), 29);
        let tv_sec = opt_value(page, second + 16) as i64;
        let tv_usec = opt_value(page, second + 24) as i64;
        assert!(tv_sec > 0);
        assert!((0..1_000_000).contains(&tv_usec));

        // NEW nanosecond timestamp plus software timestamping cmsg.
        let receiver2 = new_netlink(NETLINK_KOBJECT_UEVENT, SOCK_RAW);
        let (addr, len) = sockaddr_nl(SOCKADDR, 6803, 0);
        assert_eq!(
            dispatch(nr::BIND, receiver2, addr, u64::from(len), 0, 0, 0),
            0
        );
        assert_eq!(
            setsockopt_int(receiver2, SOL_SOCKET, crate::net::SO_TIMESTAMPNS_NEW, 1),
            0
        );
        let flags = (crate::net::SOF_TIMESTAMPING_RX_SOFTWARE
            | crate::net::SOF_TIMESTAMPING_SOFTWARE) as i32;
        scratch::write_i32(page + DATA as u64, flags);
        scratch::write_i32(page + DATA as u64 + 4, 0);
        assert_eq!(
            dispatch(
                nr::SETSOCKOPT,
                receiver2,
                SOL_SOCKET,
                crate::net::SO_TIMESTAMPING_NEW,
                page + DATA as u64,
                8,
                0,
            ),
            0
        );
        scratch::write_bytes(page + PAYLOAD as u64, b"ns");
        let (addr, len) = sockaddr_nl(SOCKADDR, 6803, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + PAYLOAD as u64,
                2,
                0,
                addr,
                u64::from(len),
            ),
            2
        );
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            256,
        );
        assert_eq!(recvmsg_direct(receiver2, MSGHDR, MSG_DONTWAIT), 2);
        assert_eq!(opt_value(page, MSGHDR + 40), 96);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 32);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 64);
        let nsec = opt_value(page, MSG_CONTROL + 24) as i64;
        assert!((0..1_000_000_000).contains(&nsec));
        let third = MSG_CONTROL + 32;
        assert_eq!(read_u64_at(page, third), 64);
        assert_eq!(scratch::read_i32(page + third as u64 + 12), 65);
        assert!(opt_value(page, third + 16) > 0);
        assert_eq!(opt_value(page, third + 16 + 16), 0);
        assert_eq!(opt_value(page, third + 16 + 32), 0);

        // Too-small control buffer reports MSG_CTRUNC without losing data.
        scratch::write_bytes(page + PAYLOAD as u64, b"short");
        let (addr, len) = sockaddr_nl(SOCKADDR, 6802, 0);
        assert_eq!(
            dispatch(
                nr::SENDTO,
                sender,
                page + PAYLOAD as u64,
                5,
                0,
                addr,
                u64::from(len),
            ),
            5
        );
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            12,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            8,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 5);
        assert_eq!(opt_value(page, MSGHDR + 40), 0);
        assert_ne!(scratch::read_u32(page + MSGHDR as u64 + 48) & MSG_CTRUNC, 0);

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        fd_close(0, receiver2).unwrap();
        cleanup();
    }

    #[test]
    fn unix_recvmsg_delivers_credentials_and_timestamp() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let page = scratch::user_page();
        assert_eq!(
            dispatch(
                nr::SOCKETPAIR,
                1,
                SOCK_DGRAM,
                0,
                page + SOCKADDR as u64,
                0,
                0
            ),
            0
        );
        let sender = scratch::read_i32(page + SOCKADDR as u64) as u64;
        let receiver = scratch::read_i32(page + SOCKADDR as u64 + 4) as u64;
        assert_eq!(
            setsockopt_int(receiver, SOL_SOCKET, crate::net::SO_PASSCRED, 1),
            0
        );
        assert_eq!(
            setsockopt_int(receiver, SOL_SOCKET, crate::net::SO_TIMESTAMP, 1),
            0
        );
        assert_eq!(fd_write(0, sender, b"jrnl").unwrap(), 4);

        put_iovec(page, 0, page + PAYLOAD as u64, 32);
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            16,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            256,
        );
        scratch::write_bytes(page + MSG_NAME as u64, &[0u8; 16]);
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 4);
        let mut data = [0u8; 4];
        scratch::read_bytes(page + PAYLOAD as u64, &mut data);
        assert_eq!(&data, b"jrnl");
        assert_eq!(scratch::read_u32(page + MSGHDR as u64 + 8), 2);
        assert_eq!(scratch::read_u32(page + MSG_NAME as u64), 1);
        assert_eq!(opt_value(page, MSGHDR + 40), 64);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 28);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 2);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 1);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 20), 0);
        assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 24), 0);
        let second = MSG_CONTROL + 32;
        assert_eq!(read_u64_at(page, second), 32);
        assert_eq!(scratch::read_i32(page + second as u64 + 12), 29);
        assert!(opt_value(page, second + 16) > 0);

        // Without SO_PASSCRED only the timestamp cmsg is emitted.
        assert_eq!(
            setsockopt_int(receiver, SOL_SOCKET, crate::net::SO_PASSCRED, 0),
            0
        );
        assert_eq!(fd_write(0, sender, b"next").unwrap(), 4);
        put_msghdr(
            page,
            page + MSG_NAME as u64,
            16,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            256,
        );
        assert_eq!(recvmsg_direct(receiver, MSGHDR, MSG_DONTWAIT), 4);
        assert_eq!(opt_value(page, MSGHDR + 40), 32);
        assert_eq!(read_u64_at(page, MSG_CONTROL), 32);
        assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 29);

        fd_close(0, sender).unwrap();
        fd_close(0, receiver).unwrap();
        cleanup();
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
#[test]
fn socket_ioctl_siocoutq_reports_zero_queued_bytes() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup_sockets();
    let fd = new_socket(SOCK_STREAM);
    let value = scratch::user_page();
    scratch::write_i32(value, -1);
    assert_eq!(dispatch(nr::IOCTL, fd, 0x5411, value, 0, 0, 0), 0);
    assert_eq!(scratch::read_i32(value), 0);
    assert_eq!(
        dispatch(nr::IOCTL, fd, 0x1234, value, 0, 0, 0),
        Errno::ENOTTY.as_i64()
    );
    dispatch(nr::CLOSE, fd, 0, 0, 0, 0, 0);
    setup_sockets();
}
