//! Syscalls de sockets UDP/TCP sobre la pila IPv4 global.
//!
//! Implementa el subconjunto de la ABI Linux x86_64 necesario para
//! `AF_INET`/`SOCK_DGRAM` y `AF_INET`/`SOCK_STREAM` cliente: `socket`, `bind`,
//! `connect`, `sendto`, `recvfrom`, `shutdown`, `getsockname` y
//! `getpeername`. `sendto`/`recvfrom` accept only `flags = 0`
//! (`MSG_DONTWAIT` included returns `EINVAL`) and the buffers are validated
//! with the [`super::user`] helpers. On a TCP socket `sendto`/`recvfrom`
//! operate on the connected stream, mirroring `write(2)`/`read(2)`.
//!
//! `recvfrom` and `read(2)` on a socket sleep (`Pending::NetRead`) until data
//! arrives or a signal cancels them with `EINTR`; `O_NONBLOCK` is not modelled
//! and `MSG_DONTWAIT` is still rejected. `sendto`/`write` do not sleep: TCP
//! sends at most one MSS and UDP retries ARP in a bounded loop. TCP `connect`
//! is a bounded loop over the stack and can return `EAGAIN`/`ECONNREFUSED`;
//! `listen`/`accept`, `sendmsg`, `recvmsg` and `socketpair` still return
//! `EOPNOTSUPP`. Addresses are only accepted in `AF_INET`. `getsockopt` covers
//! the `SOL_SOCKET` error/type/domain/protocol queries used by HTTP clients.
//!
//! Formato `sockaddr_in`: `sin_family` en orden de host, `sin_port` y
//! `sin_addr` en orden de red, tal como los escribe Linux en x86_64.

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_net::Ipv4Addr;

use crate::net::NetSocket;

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
/// `SOL_SOCKET`.
const SOL_SOCKET: u64 = 1;
/// `SO_TYPE`.
const SO_TYPE: u64 = 3;
/// `SO_ERROR`.
const SO_ERROR: u64 = 4;
/// `SO_PROTOCOL`.
const SO_PROTOCOL: u64 = 38;
/// `SO_DOMAIN`.
const SO_DOMAIN: u64 = 39;
/// Size of every option value modelled by `getsockopt`.
const SOCKOPT_LEN: u32 = 4;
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
/// A non-zero `flags` is rejected. UDP requires a destination address; TCP
/// writes to the connected stream when `addr` is null and rejects a
/// destination with `EISCONN`, matching Linux. The user buffer is validated
/// once for both socket types.
pub(super) fn sys_sendto(fd: u64, buf: u64, len: u64, flags: u64, addr: u64, addrlen: u64) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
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
/// The buffer is validated before sleeping. UDP returns the datagram source
/// through `sockaddr`/`addrlen_ptr`; TCP ignores both pointers and reads the
/// connected stream. Without data the call registers
/// [`crate::process::Pending::NetRead`] and returns 0; the completion writes
/// the bytes and the optional UDP source, and overwrites `rax`.
pub(super) fn sys_recvfrom(
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    addrlen_ptr: u64,
) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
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

/// Maps a `SOL_SOCKET` option to its four-byte integer value.
fn socket_option_value(socket: &NetSocket, level: u64, optname: u64) -> Result<i32, Errno> {
    if level != SOL_SOCKET {
        return Err(Errno::ENOPROTOOPT);
    }
    match optname {
        SO_ERROR => Ok(0),
        SO_TYPE => Ok(match socket {
            NetSocket::Udp(_) => SOCK_DGRAM as i32,
            NetSocket::Tcp(_) => SOCK_STREAM as i32,
        }),
        SO_DOMAIN => Ok(i32::from(AF_INET)),
        SO_PROTOCOL => Ok(match socket {
            NetSocket::Udp(_) => IPPROTO_UDP as i32,
            NetSocket::Tcp(_) => IPPROTO_TCP as i32,
        }),
        _ => Err(Errno::ENOPROTOOPT),
    }
}

/// `getsockopt(fd, level, optname, optval, optlen)` for the `SOL_SOCKET`
/// queries used by plain HTTP clients.
///
/// The option is resolved before user memory is touched, so an unknown option
/// reports `ENOPROTOOPT` even with a null output buffer. For a supported
/// option, `optlen` must point to a readable `socklen_t` of at least four
/// bytes; exactly four bytes are written to `optval` and back to `optlen`,
/// even when the caller supplied a larger buffer. A non-socket descriptor is
/// `ENOTSOCK`.
pub(super) fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let value = match socket_option_value(&socket, level, optname) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let capacity: u32 = match read_user(optlen) {
        Ok(capacity) => capacity,
        Err(errno) => return errno.as_i64(),
    };
    if u64::from(capacity) < u64::from(SOCKOPT_LEN) {
        return Errno::EINVAL.as_i64();
    }
    if write_user(optval, value) != 0 {
        return Errno::EFAULT.as_i64();
    }
    if write_user(optlen, SOCKOPT_LEN) != 0 {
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

/// `accept(2)`: el servidor TCP no está implementado.
pub(super) fn sys_accept() -> i64 {
    Errno::EOPNOTSUPP.as_i64()
}

/// `listen(2)`: el servidor TCP no está implementado.
pub(super) fn sys_listen() -> i64 {
    Errno::EOPNOTSUPP.as_i64()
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
mod tests {
    use kernel_abi::structs::SockaddrIn;

    use super::*;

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
}
