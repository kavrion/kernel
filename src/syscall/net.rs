//! Syscalls de sockets UDP/TCP sobre la pila IPv4 global.
//!
//! Implementa el subconjunto de la ABI Linux x86_64 necesario para
//! `AF_INET`/`SOCK_DGRAM` y `AF_INET`/`SOCK_STREAM` cliente y servidor:
//! `socket`, `bind`, `connect`, `listen`, `accept`/`accept4`, `sendto`,
//! `recvfrom`, `shutdown`, `getsockname`, `getpeername`, `setsockopt` y
//! `getsockopt`. `sendto`/`recvfrom` accept `MSG_NOSIGNAL` (ignored, as Rust's
//! `TcpStream::write` sends it) and `MSG_DONTWAIT` (`recvfrom` returns
//! `EAGAIN` instead of sleeping; sends never sleep in this phase). `MSG_PEEK`
//! and any other unknown bit stay `EINVAL` because the receive queues only
//! expose destructive pops. The buffers are validated with the
//! [`super::user`] helpers. On a TCP socket `sendto`/`recvfrom` operate on
//! the connected stream, mirroring `write(2)`/`read(2)`.
//!
//! `recvfrom`, `read(2)` and `accept(2)` on a socket sleep
//! (`Pending::NetRead`/`Pending::NetAccept`) until data/a handshake arrives or
//! a signal cancels them with `EINTR`, unless `MSG_DONTWAIT` asks for `EAGAIN`;
//! `O_NONBLOCK` is not modelled. `sendto`/`write` do not sleep: TCP sends at
//! most one MSS and UDP retries ARP in a bounded loop. TCP `connect` is a
//! bounded loop over the stack and can return `EAGAIN`/`ECONNREFUSED`.
//! `listen` creates a passive listener with a backlog clamped to the stack
//! limit; `accept4` only accepts `SOCK_CLOEXEC`/`SOCK_NONBLOCK` (the latter is
//! stored on the new descriptor, which keeps blocking reads for now).
//! `sendmsg`, `recvmsg` and `socketpair` still return `EOPNOTSUPP`. Addresses
//! are only accepted in `AF_INET`. `setsockopt` stores the usual `SOL_SOCKET`,
//! `IPPROTO_IP`/`IP_TOS` and `IPPROTO_TCP`/`TCP_NODELAY` values on the socket;
//! `getsockopt` reports them together with the error/type/domain/protocol
//! queries used by HTTP clients. Unknown level/option pairs return
//! `ENOPROTOOPT`.
//!
//! Formato `sockaddr_in`: `sin_family` en orden de host, `sin_port` y
//! `sin_addr` en orden de red, tal como los escribe Linux en x86_64.

use kernel_abi::Errno;
use kernel_abi::structs::Timeval;
use kernel_core::KernelError;
use kernel_net::Ipv4Addr;

use crate::net::{
    NetSocket, SO_DOMAIN, SO_ERROR, SO_PROTOCOL, SO_TYPE, SOCKOPT_TIMEVAL_LEN, SOL_SOCKET,
    SockOptValue, SockOptions, TCP_MAX_BACKLOG,
};

use super::user::{read_user, user_slice, user_slice_mut, write_user};

/// `AF_INET`.
const AF_INET: u16 = 2;
/// `SOCK_STREAM`.
const SOCK_STREAM: u64 = 1;
/// `SOCK_DGRAM`.
const SOCK_DGRAM: u64 = 2;
/// `SOCK_CLOEXEC` in the `type` argument.
const SOCK_CLOEXEC: u64 = 0x0008_0000;
/// `SOCK_NONBLOCK` in the `type` argument.
const SOCK_NONBLOCK: u64 = 0x0000_0800;
/// Bits of `type` that select the socket semantics.
const SOCK_TYPE_MASK: u64 = !(SOCK_CLOEXEC | SOCK_NONBLOCK);
/// `IPPROTO_TCP`.
const IPPROTO_TCP: u64 = 6;
/// `IPPROTO_UDP`.
const IPPROTO_UDP: u64 = 17;
/// `MSG_PEEK`: the receive queues only expose destructive pops.
const MSG_PEEK: u64 = 0x2;
/// `MSG_DONTWAIT`.
const MSG_DONTWAIT: u64 = 0x40;
/// `MSG_NOSIGNAL`: accepted and ignored on this kernel.
const MSG_NOSIGNAL: u64 = 0x4000;
/// Flags accepted by `sendto`.
const SEND_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL;
/// Flags accepted by `recvfrom` (`MSG_PEEK` stays rejected).
const RECV_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL;
/// `sizeof(struct sockaddr_in)`.
const SOCKADDR_IN_LEN: usize = 16;
/// La misma longitud como argumento `socklen`.
const SOCKADDR_IN_SIZE: u64 = SOCKADDR_IN_LEN as u64;

/// Resuelve el slot de descriptores del proceso actual.
///
/// Los hilos comparten la tabla de su líder de grupo; los tests de host y el
/// arranque temprano caen en el slot 0.
fn slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Decodifica los 16 bytes de un `sockaddr_in`.
pub(super) fn decode_sockaddr(bytes: &[u8]) -> Result<(Ipv4Addr, u16), Errno> {
    if bytes.len() < SOCKADDR_IN_LEN {
        return Err(Errno::EINVAL);
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_INET {
        return Err(Errno::EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    Ok((ip, port))
}

/// Codifica un `sockaddr_in` en su representación de 16 bytes.
pub(super) fn encode_sockaddr(ip: Ipv4Addr, port: u16) -> [u8; SOCKADDR_IN_LEN] {
    let mut bytes = [0u8; SOCKADDR_IN_LEN];
    bytes[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&ip.octets());
    bytes
}

/// Copia un `sockaddr_in` de usuario y lo decodifica.
fn parse_sockaddr(ptr: u64, len: u64) -> Result<(Ipv4Addr, u16), Errno> {
    if len < SOCKADDR_IN_SIZE {
        return Err(Errno::EINVAL);
    }
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes = user_slice(ptr, SOCKADDR_IN_LEN).ok_or(Errno::EFAULT)?;
    decode_sockaddr(bytes)
}

/// Valida el buffer de salida de `getsockname`/`getpeername`/`recvfrom`.
///
/// Un puntero de dirección nulo se acepta como "no devolver origen". Si hay
/// dirección, `addrlen` debe caber en 16 bytes o el resultado no se escribe.
fn prepare_sockaddr_out(addr: u64, addrlen_ptr: u64, allow_null: bool) -> Result<(), Errno> {
    if addr == 0 {
        return if allow_null {
            Ok(())
        } else {
            Err(Errno::EFAULT)
        };
    }
    if addrlen_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let capacity: u32 = read_user(addrlen_ptr)?;
    if u64::from(capacity) < SOCKADDR_IN_SIZE {
        return Err(Errno::EINVAL);
    }
    if user_slice_mut(addr, SOCKADDR_IN_LEN).is_none() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Escribe el origen y la longitud (16) en los buffers de usuario.
fn store_sockaddr(addr: u64, addrlen_ptr: u64, ip: Ipv4Addr, port: u16) -> Result<(), Errno> {
    if addr == 0 {
        return Ok(());
    }
    let bytes = encode_sockaddr(ip, port);
    let buffer = user_slice_mut(addr, SOCKADDR_IN_LEN).ok_or(Errno::EFAULT)?;
    buffer.copy_from_slice(&bytes);
    if write_user(addrlen_ptr, SOCKADDR_IN_SIZE as u32) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Clona el socket (UDP o TCP) de `fd` o devuelve el errno correspondiente.
fn socket_for(fd: u64) -> Result<alloc::sync::Arc<NetSocket>, Errno> {
    crate::fd::fd_socket(slot(), fd).map_err(KernelError::as_errno)
}

/// Validate `sendto` flags.
///
/// `MSG_DONTWAIT` and `MSG_NOSIGNAL` are benign here: sends never sleep in
/// this phase, and there is no SIGPIPE delivery to suppress. Every other bit
/// (including `MSG_PEEK`, which is receive-only) is `EINVAL`.
fn send_flags(flags: u64) -> Result<(), Errno> {
    if flags & !SEND_FLAGS != 0 {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}

/// Validate `recvfrom` flags and report whether `MSG_DONTWAIT` was requested.
///
/// `MSG_NOSIGNAL` is ignored because Linux tolerates the send-side flag on a
/// receive. `MSG_PEEK` is intentionally still `EINVAL`: the receive queues do
/// not expose a non-destructive peek yet.
fn recv_flags(flags: u64) -> Result<bool, Errno> {
    if flags & MSG_PEEK != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & !RECV_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(flags & MSG_DONTWAIT != 0)
}

/// Validate `accept4` flags and return `(cloexec, nonblock)`.
///
/// Only `SOCK_CLOEXEC` and `SOCK_NONBLOCK` are defined for the new descriptor.
/// The nonblocking bit is stored on the accepted socket even though reads still
/// block in this phase.
fn accept_flags(flags: u64) -> Result<(bool, bool), Errno> {
    if flags & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok((flags & SOCK_CLOEXEC != 0, flags & SOCK_NONBLOCK != 0))
}

/// Decode `listen(2)`'s signed backlog and clamp it to the stack limit.
///
/// Linux treats a non-positive backlog as a minimal queue; `kernel-net`
/// rejects zero, so it becomes one. Values above [`TCP_MAX_BACKLOG`] are
/// capped before reaching the stack.
fn listen_backlog(backlog: u64) -> usize {
    let backlog = backlog as u32 as i32;
    if backlog <= 0 {
        1
    } else {
        (backlog as usize).min(TCP_MAX_BACKLOG)
    }
}

/// `socket(domain, type, protocol)` for `AF_INET`/`SOCK_DGRAM`/`SOCK_STREAM`.
///
/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK` are accepted in `type`; the flag bits
/// are stripped before matching the socket semantics. Only the close-on-exec
/// bit is recorded because socket descriptors are still blocking in this
/// phase. Protocol 0 is valid for both types; explicit `IPPROTO_TCP` and
/// `IPPROTO_UDP` are accepted only for their matching socket type.
pub(super) fn sys_socket(domain: u64, kind: u64, protocol: u64) -> i64 {
    if domain != u64::from(AF_INET) {
        return Errno::EAFNOSUPPORT.as_i64();
    }
    let sock_type = kind & SOCK_TYPE_MASK;
    let cloexec = kind & SOCK_CLOEXEC != 0;
    let allocated = match sock_type {
        SOCK_DGRAM if protocol == 0 || protocol == IPPROTO_UDP => {
            crate::fd::fd_socket_alloc(slot(), cloexec)
        }
        SOCK_STREAM if protocol == 0 || protocol == IPPROTO_TCP => {
            crate::fd::fd_tcp_socket_alloc(slot(), cloexec)
        }
        SOCK_DGRAM | SOCK_STREAM => return Errno::EPROTONOSUPPORT.as_i64(),
        _ => return Errno::EINVAL.as_i64(),
    };
    match allocated {
        Ok(fd) => fd as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `bind(fd, sockaddr, len)`.
pub(super) fn sys_bind(fd: u64, addr: u64, len: u64) -> i64 {
    let (ip, port) = match parse_sockaddr(addr, len) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let result = match &*socket {
        NetSocket::Udp(socket) => socket.bind(ip, port),
        NetSocket::Tcp(socket) => socket.bind(ip, port),
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `connect(fd, sockaddr, len)` para UDP y TCP cliente.
pub(super) fn sys_connect(fd: u64, addr: u64, len: u64) -> i64 {
    let (ip, port) = match parse_sockaddr(addr, len) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let result = match &*socket {
        NetSocket::Udp(socket) => socket.connect((ip, port)),
        NetSocket::Tcp(socket) => socket.connect((ip, port)),
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sendto(fd, buf, len, flags, sockaddr, addrlen)` for UDP and TCP.
///
/// `MSG_DONTWAIT` and `MSG_NOSIGNAL` are accepted and ignored (sends never
/// block in this phase); `MSG_PEEK` and unknown bits are `EINVAL`. UDP
/// requires a destination address; TCP writes to the connected stream when
/// `addr` is null and rejects a destination with `EISCONN`, matching Linux.
/// The user buffer is validated once for both socket types.
pub(super) fn sys_sendto(fd: u64, buf: u64, len: u64, flags: u64, addr: u64, addrlen: u64) -> i64 {
    if let Err(errno) = send_flags(flags) {
        return errno.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    let data: &[u8] = if len == 0 {
        &[]
    } else {
        match user_slice(buf, len) {
            Some(data) => data,
            None => return Errno::EFAULT.as_i64(),
        }
    };
    match &*socket {
        NetSocket::Udp(socket) => {
            if addr == 0 {
                return Errno::ENOTCONN.as_i64();
            }
            let (ip, port) = match parse_sockaddr(addr, addrlen) {
                Ok(value) => value,
                Err(errno) => return errno.as_i64(),
            };
            match socket.send_to((ip, port), data) {
                Ok(()) => len as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Tcp(socket) => {
            // A connected stream already fixes the peer in connect(2).
            if addr != 0 {
                return Errno::EISCONN.as_i64();
            }
            match socket.send(data) {
                Ok(written) => written as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
    }
}

/// `recvfrom(fd, buf, len, flags, sockaddr, addrlen_ptr)` blocking read.
///
/// The buffer is validated before sleeping. `MSG_NOSIGNAL` is ignored and
/// `MSG_DONTWAIT` turns a would-block into `EAGAIN`; `MSG_PEEK` and unknown
/// bits are `EINVAL`. UDP returns the datagram source through
/// `sockaddr`/`addrlen_ptr`; TCP ignores both pointers and reads the
/// connected stream. Without data (and without `MSG_DONTWAIT`) the call
/// registers [`crate::process::Pending::NetRead`] and returns 0; the
/// completion writes the bytes and the optional UDP source, and overwrites
/// `rax`.
pub(super) fn sys_recvfrom(
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    addrlen_ptr: u64,
) -> i64 {
    let nonblock = match recv_flags(flags) {
        Ok(nonblock) => nonblock,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    let buffer: &mut [u8] = if len == 0 {
        &mut []
    } else {
        match user_slice_mut(buf, len) {
            Some(buffer) => buffer,
            None => return Errno::EFAULT.as_i64(),
        }
    };
    if matches!(&*socket, NetSocket::Tcp(_)) {
        // TCP has no datagram source: `addr`/`addrlen_ptr` may be null and
        // are ignored, as Linux does for recvfrom on a connected stream.
        return match socket.read(buffer) {
            Ok(read) => match i64::try_from(read) {
                Ok(read) => read,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            },
            Err(KernelError::WouldBlock) if nonblock => Errno::EAGAIN.as_i64(),
            Err(KernelError::WouldBlock) => {
                match crate::process::block_on_net_read(socket, buf, len as u64, None) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, true) {
        return errno.as_i64();
    }
    match socket.recv_from(buffer) {
        Ok(Some((src, src_port, read))) => {
            if let Err(errno) = store_sockaddr(addr, addrlen_ptr, src, src_port) {
                return errno.as_i64();
            }
            match i64::try_from(read) {
                Ok(read) => read,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            }
        }
        Ok(None) if nonblock => Errno::EAGAIN.as_i64(),
        // All sockets are blocking: store the validated pointers and let the
        // completion retry with CR3 active. `from` carries the optional source
        // address pair even when the caller passed a null sockaddr.
        Ok(None) => match crate::process::block_on_net_read(
            socket,
            buf,
            len as u64,
            Some((addr, addrlen_ptr)),
        ) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Answers one `getsockopt` option.
///
/// The informational `SOL_SOCKET` options keep their historical values and
/// never touch the stored options. Everything else is resolved by
/// [`NetSocket::get_option`], which reports `ENOPROTOOPT` for unknown or
/// protocol-mismatched level/option pairs.
fn socket_option_value(
    socket: &NetSocket,
    level: u64,
    optname: u64,
) -> Result<SockOptValue, Errno> {
    if level == SOL_SOCKET {
        match optname {
            SO_ERROR => return Ok(SockOptValue::Int(0)),
            SO_TYPE => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Udp(_) => SOCK_DGRAM as i32,
                    NetSocket::Tcp(_) => SOCK_STREAM as i32,
                }));
            }
            SO_DOMAIN => return Ok(SockOptValue::Int(i32::from(AF_INET))),
            SO_PROTOCOL => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Udp(_) => IPPROTO_UDP as i32,
                    NetSocket::Tcp(_) => IPPROTO_TCP as i32,
                }));
            }
            _ => {}
        }
    }
    socket.get_option(level, optname)
}

/// `setsockopt(fd, level, optname, optval, optlen)` for the common
/// `SOL_SOCKET`, `IPPROTO_IP`/`IP_TOS` and `IPPROTO_TCP`/`TCP_NODELAY`
/// knobs.
///
/// The option is resolved before user memory is touched, so an unknown
/// level/option reports `ENOPROTOOPT` even with a bad value pointer. A known
/// option needs `optlen` bytes at `optval` (`4` for integer options, `16` for
/// `struct timeval`); a shorter length is `EINVAL` and an invalid pointer is
/// `EFAULT`. Values are stored per socket for [`sys_getsockopt`]; buffer
/// sizes and timeouts are hints and do not change queue or blocking behavior
/// yet. A non-socket descriptor is `ENOTSOCK`.
pub(super) fn sys_setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let is_tcp = matches!(&*socket, NetSocket::Tcp(_));
    let expected = match SockOptions::set_len(level, optname, is_tcp) {
        Ok(expected) => expected,
        Err(errno) => return errno.as_i64(),
    };
    if optlen < u64::from(expected) {
        return Errno::EINVAL.as_i64();
    }
    let value = if expected == SOCKOPT_TIMEVAL_LEN {
        match read_user::<Timeval>(optval) {
            Ok(timeout) => SockOptValue::Timeval(timeout),
            Err(errno) => return errno.as_i64(),
        }
    } else {
        match read_user::<i32>(optval) {
            Ok(value) => SockOptValue::Int(value),
            Err(errno) => return errno.as_i64(),
        }
    };
    match socket.set_option(level, optname, value) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `getsockopt(fd, level, optname, optval, optlen)` for the stored options
/// and the `SOL_SOCKET` queries used by plain HTTP clients.
///
/// The option is resolved before user memory is touched, so an unknown option
/// reports `ENOPROTOOPT` even with a null output buffer. For a supported
/// option, `optlen` must point to a readable `socklen_t` of at least the
/// option size (four bytes or one `struct timeval`); exactly that many bytes
/// are written to `optval` and back to `optlen`, even when the caller supplied
/// a larger buffer. A non-socket descriptor is `ENOTSOCK`.
pub(super) fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let value = match socket_option_value(&socket, level, optname) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let size = value.size();
    let capacity: u32 = match read_user(optlen) {
        Ok(capacity) => capacity,
        Err(errno) => return errno.as_i64(),
    };
    if capacity < size {
        return Errno::EINVAL.as_i64();
    }
    let written = match value {
        SockOptValue::Int(value) => write_user(optval, value),
        SockOptValue::Timeval(timeout) => write_user(optval, timeout),
    };
    if written != 0 {
        return Errno::EFAULT.as_i64();
    }
    if write_user(optlen, size) != 0 {
        return Errno::EFAULT.as_i64();
    }
    0
}

/// `shutdown(fd, how)`: `SHUT_WR`/`SHUT_RDWR` cierran un TCP; UDP es no-op.
pub(super) fn sys_shutdown(fd: u64, how: u64) -> i64 {
    if how > 2 {
        return Errno::EINVAL.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let result = match &*socket {
        NetSocket::Udp(_) => Ok(()),
        NetSocket::Tcp(socket) => socket.shutdown(how),
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `getsockname(fd, sockaddr, addrlen_ptr)`.
pub(super) fn sys_getsockname(fd: u64, addr: u64, addrlen_ptr: u64) -> i64 {
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, false) {
        return errno.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let (ip, port) = socket.local_addr().unwrap_or((Ipv4Addr::ANY, 0));
    match store_sockaddr(addr, addrlen_ptr, ip, port) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `getpeername(fd, sockaddr, addrlen_ptr)`.
pub(super) fn sys_getpeername(fd: u64, addr: u64, addrlen_ptr: u64) -> i64 {
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, false) {
        return errno.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let Some((ip, port)) = socket.peer_addr() else {
        return Errno::ENOTCONN.as_i64();
    };
    match store_sockaddr(addr, addrlen_ptr, ip, port) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `accept(2)`/`accept4(2)` on a TCP listener.
///
/// Validates the `accept4` flags and the optional output `sockaddr_in` before
/// touching the listener, then pops one established connection. With an empty
/// accept queue the call registers [`crate::process::Pending::NetAccept`] and
/// returns 0; completion installs the new descriptor with CR3 active. A null
/// `addr` is allowed and suppresses the peer address; `addrlen_ptr` is only
/// required when `addr` is non-null. UDP is `EOPNOTSUPP` and a non-listening
/// TCP descriptor is `EINVAL`.
pub(super) fn sys_accept(fd: u64, addr: u64, addrlen_ptr: u64, flags: u64) -> i64 {
    let (cloexec, nonblock) = match accept_flags(flags) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, true) {
        return errno.as_i64();
    }
    match socket.accept(nonblock) {
        Ok(Some(accepted)) => {
            let Some((ip, port)) = accepted.peer_addr() else {
                return Errno::EINVAL.as_i64();
            };
            if let Err(errno) = store_sockaddr(addr, addrlen_ptr, ip, port) {
                return errno.as_i64();
            }
            match crate::fd::fd_tcp_accepted(slot(), accepted, cloexec) {
                Ok(fd) => fd as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Ok(None) => {
            match crate::process::block_on_net_accept(socket, addr, addrlen_ptr, cloexec, nonblock)
            {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `listen(2)` on a TCP socket.
///
/// A bound socket converts its idle bind reservation into a listener; an
/// unbound socket reserves an ephemeral port first. The backlog is clamped to
/// the stack's bounded pending/accept queues. UDP is `EOPNOTSUPP` and a
/// non-socket descriptor keeps `ENOTSOCK`.
pub(super) fn sys_listen(fd: u64, backlog: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    match socket.listen(listen_backlog(backlog)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sendmsg(2)`: los vectores de socket aún no están soportados.
pub(super) fn sys_sendmsg() -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

/// `recvmsg(2)`: los vectores de socket aún no están soportados.
pub(super) fn sys_recvmsg() -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

/// `socketpair(2)`: los pares de sockets aún no están soportados.
pub(super) fn sys_socketpair() -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

#[cfg(test)]
mod tests;
