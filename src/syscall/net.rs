//! Syscalls de sockets UDP/TCP sobre la pila IPv4 global.
//!
//! Implementa el subconjunto de la ABI Linux x86_64 necesario para
//! `AF_INET`/`SOCK_DGRAM` y `AF_INET`/`SOCK_STREAM` cliente: `socket`, `bind`,
//! `connect`, `sendto`, `recvfrom`, `shutdown`, `getsockname` y
//! `getpeername`. `sendto`/`recvfrom` aceptan solo `flags = 0`
//! (`MSG_DONTWAIT` incluido devuelve `EINVAL`) y los buffers se validan con
//! los helpers de [`super::user`]. En un socket TCP `sendto`/`recvfrom`
//! devuelven `EOPNOTSUPP`: el stream se usa con `read(2)`/`write(2)`.
//!
//! `recvfrom` y `read(2)` sobre un socket duermen (`Pending::NetRead`) hasta
//! que llega datos o una señal cancela con `EINTR`; no se modela `O_NONBLOCK`
//! y `MSG_DONTWAIT` sigue rechazándose. `sendto`/`write` no duermen: TCP envía
//! como mucho un MSS y UDP reintenta el ARP de forma acotada. `connect` TCP es
//! un bucle acotado sobre la pila y puede devolver `EAGAIN`/`ECONNREFUSED`;
//! `listen`/`accept`, `sendmsg`, `recvmsg` y `socketpair` siguen devolviendo
//! `EOPNOTSUPP`. Las direcciones solo se aceptan en `AF_INET`.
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

/// `socket(domain, type, protocol)` para `AF_INET`/`SOCK_DGRAM`/`SOCK_STREAM`.
pub(super) fn sys_socket(domain: u64, kind: u64, protocol: u64) -> i64 {
    if domain != u64::from(AF_INET) {
        return Errno::EAFNOSUPPORT.as_i64();
    }
    if protocol != 0 {
        return Errno::EPROTONOSUPPORT.as_i64();
    }
    let allocated = match kind {
        SOCK_DGRAM => crate::fd::fd_socket_alloc(slot(), false),
        SOCK_STREAM => crate::fd::fd_tcp_socket_alloc(slot(), false),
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

/// `sendto(fd, buf, len, flags, sockaddr, addrlen)` para UDP.
///
/// `flags` distinto de cero y un `sockaddr` nulo se rechazan; para el peer de
/// un socket conectado está `write(2)`. En TCP devuelve `EOPNOTSUPP` porque el
/// stream se escribe con `write(2)`.
pub(super) fn sys_sendto(fd: u64, buf: u64, len: u64, flags: u64, addr: u64, addrlen: u64) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let NetSocket::Udp(socket) = &*socket else {
        return Errno::EOPNOTSUPP.as_i64();
    };
    if addr == 0 {
        return Errno::ENOTCONN.as_i64();
    }
    let (ip, port) = match parse_sockaddr(addr, addrlen) {
        Ok(value) => value,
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
    match socket.send_to((ip, port), data) {
        Ok(()) => len as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `recvfrom(fd, buf, len, flags, sockaddr, addrlen_ptr)` bloqueante UDP.
///
/// Valida el buffer y el `sockaddr_in` de salida antes de dormir. Sin
/// datagrama registra [`crate::process::Pending::NetRead`] con el origen y
/// devuelve 0; el completion escribe los datos, el `sockaddr_in` y la
/// longitud, y sobreescribe `rax`. En TCP devuelve `EOPNOTSUPP`; el stream se
/// lee con `read(2)`.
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
    if !matches!(&*socket, NetSocket::Udp(_)) {
        return Errno::EOPNOTSUPP.as_i64();
    }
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
