//! Syscalls de sockets IPv4 (UDP/TCP), locales `AF_UNIX` y `AF_NETLINK`.
//!
//! Implementa el subconjunto de la ABI Linux x86_64 necesario para
//! `AF_INET`/`SOCK_DGRAM`, `AF_INET`/`SOCK_STREAM` cliente y servidor, los
//! sockets locales `AF_UNIX` (`SOCK_STREAM`/`SOCK_DGRAM`, pathname y abstract)
//! y los netlink `NETLINK_ROUTE`/`NETLINK_KOBJECT_UEVENT` que systemd y udev
//! abren al arrancar: `socket`, `bind`, `connect`, `listen`, `accept`/`accept4`,
//! `sendto`, `recvfrom`, `shutdown`, `getsockname`, `getpeername`,
//! `setsockopt` y `getsockopt`. `socket(AF_NETLINK, SOCK_RAW|SOCK_DGRAM, 0|15)`
//! crea un socket netlink; `bind` valida un `sockaddr_nl` y guarda pid/grupos,
//! `getsockname` los devuelve, `sendto`/`send` descartan el datagrama (los
//! grupos multicast no permitidos dan `EPERM`), `recvfrom` copia un uevent y
//! `recvmsg` lo reparte entre iovecs con un `sockaddr_nl` del kernel como
//! origen. La cola se llena al enlazar el grupo kernel con el inventario de
//! dispositivos; una cola vacía devuelve `EAGAIN`. `sendto`/`recvfrom` accept
//! `MSG_NOSIGNAL` (ignored, as Rust's `TcpStream::write` sends it) and
//! `MSG_DONTWAIT` (`recvfrom` returns `EAGAIN` instead of sleeping; sends never
//! sleep in this phase). `MSG_PEEK` and any other unknown bit stay `EINVAL`
//! because the receive queues only expose destructive pops. The buffers are
//! validated with the [`super::user`] helpers. On a TCP socket
//! `sendto`/`recvfrom` operate on the connected stream, mirroring
//! `write(2)`/`read(2)`.
//!
//! `recvfrom`, `read(2)` and `accept(2)` on a socket sleep
//! (`Pending::NetRead`/`Pending::NetAccept`) until data/a handshake arrives or
//! a signal cancels them with `EINTR`, unless `MSG_DONTWAIT` asks for `EAGAIN`.
//! `O_NONBLOCK`/`SOCK_NONBLOCK` is modelled for `AF_UNIX` sockets and their
//! accepted connections; the TCP/UDP descriptors still block. `sendto`/`write`
//! do not sleep: TCP sends at
//! most one MSS and UDP retries ARP in a bounded loop. TCP `connect` is a
//! bounded loop over the stack and can return `EAGAIN`/`ECONNREFUSED`.
//! `listen` creates a passive listener with a backlog clamped to the stack
//! limit; `accept4` only accepts `SOCK_CLOEXEC`/`SOCK_NONBLOCK` (the latter is
//! stored on the new UNIX descriptor and on accepted TCP handles).
//! `sendmsg` (and therefore `SCM_RIGHTS`/credential passing) still returns
//! `EOPNOTSUPP`; `recvmsg` only supports `NETLINK_KOBJECT_UEVENT`.
//! `socketpair(2)` creates connected `AF_UNIX` stream or
//! datagram pairs. Addresses may be `AF_INET` or `AF_UNIX` (`sockaddr_un`,
//! family 1, path up to 107 bytes plus NUL, or the abstract namespace).
//! `setsockopt` stores the usual `SOL_SOCKET`, `IPPROTO_IP`/`IP_TOS` and
//! `IPPROTO_TCP`/`TCP_NODELAY` values on the socket;
//! `getsockopt` reports them together with the error/type/domain/protocol
//! queries used by HTTP clients. Unknown level/option pairs return
//! `ENOPROTOOPT`.
//!
//! Formato `sockaddr_in`: `sin_family` en orden de host, `sin_port` y
//! `sin_addr` en orden de red, tal como los escribe Linux en x86_64.
//!
//! Límites de esta fase: el pathname UNIX no materializa un inodo en el VFS
//! (el registro del kernel es el espacio de nombres); `recvfrom` bloqueante
//! sobre UNIX no escribe la dirección de origen (el camino inmediato sí);
//! `accept` bloqueante comparte con TCP el completion que escribe
//! `sockaddr_in`, así que el llamante debería usar `SOCK_NONBLOCK` si necesita
//! `sockaddr_un`; `sendmsg`, `SCM_RIGHTS`, `SO_PEERCRED` y la entrega de
//! credenciales no están implementados (`SO_PASSCRED` se acepta y almacena;
//! `recvmsg` fuera de netlink sigue devolviendo `EOPNOTSUPP`).

use kernel_abi::Errno;
use kernel_abi::structs::Timeval;
use kernel_core::KernelError;
use kernel_net::Ipv4Addr;
use kernel_net::netlink::{self, NetlinkProtocol, NetlinkSocketType};
use kernel_net::unix::{self, UnixAddr, UnixSocketType};

use crate::net::{
    NetSocket, NetlinkSocket, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_PROTOCOL, SO_TYPE,
    SOCKOPT_TIMEVAL_LEN, SOL_SOCKET, SockOptValue, SockOptions, TCP_MAX_BACKLOG,
};

use super::user::{read_user, user_slice, user_slice_mut, write_user};

/// `AF_INET`.
const AF_INET: u16 = 2;
/// `AF_UNIX`.
const AF_UNIX: u16 = unix::AF_UNIX;
/// `AF_NETLINK`.
const AF_NETLINK: u16 = netlink::AF_NETLINK;
/// `SOCK_STREAM`.
const SOCK_STREAM: u64 = 1;
/// `SOCK_DGRAM`.
const SOCK_DGRAM: u64 = 2;
/// `SOCK_RAW`.
const SOCK_RAW: u64 = 3;
/// `sizeof(struct sockaddr_nl)`.
const SOCKADDR_NL_LEN: usize = netlink::SOCKADDR_NL_LEN;
/// La misma longitud como argumento `socklen`.
const SOCKADDR_NL_SIZE: u64 = SOCKADDR_NL_LEN as u64;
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
/// `sizeof(struct msghdr)` on x86_64.
const MSGHDR_SIZE: usize = 56;
/// Byte offsets inside `struct msghdr`.
const MSGHDR_NAME: u64 = 0;
const MSGHDR_NAMELEN: u64 = 8;
const MSGHDR_IOV: u64 = 16;
const MSGHDR_IOVLEN: u64 = 24;
const MSGHDR_CONTROLLEN: u64 = 40;
const MSGHDR_FLAGS: u64 = 48;
/// Upper bound for one scattered netlink `recvmsg` datagram.
const RECVMSG_MAX_BYTES: usize = 256 * 1024;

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

/// Decoded socket address of either supported family.
enum SocketAddress {
    /// `AF_INET` address.
    Inet(Ipv4Addr, u16),
    /// `AF_UNIX` pathname or abstract name.
    Unix(UnixAddr),
    /// `AF_NETLINK` port id and group mask.
    Netlink { pid: u32, groups: u32 },
}

/// Fetch `sa_family` without touching more user memory than necessary.
fn sockaddr_family(ptr: u64, len: u64) -> Result<u16, Errno> {
    if len < 2 {
        return Err(Errno::EINVAL);
    }
    if ptr == 0 {
        // Keep the historical short-IPv4 answer before dereferencing a null
        // address; a full-length address cannot be decoded and is EFAULT.
        return Err(if len < SOCKADDR_IN_SIZE {
            Errno::EINVAL
        } else {
            Errno::EFAULT
        });
    }
    let bytes = user_slice(ptr, 2).ok_or(Errno::EFAULT)?;
    Ok(u16::from_ne_bytes([bytes[0], bytes[1]]))
}

/// Decode a `sockaddr_un` from user memory.
///
/// Linux rejects lengths at or below `offsetof(sun_path)` (2) and above
/// `sizeof(struct sockaddr_un)` (110). The bytes are copied once and decoded
/// by [`kernel_net::unix::decode_addr`].
fn parse_unix_sockaddr(ptr: u64, len: u64) -> Result<UnixAddr, Errno> {
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let Ok(len) = usize::try_from(len) else {
        return Err(Errno::EINVAL);
    };
    if len <= 2 || len > unix::SOCKADDR_UN_LEN {
        return Err(Errno::EINVAL);
    }
    let bytes = user_slice(ptr, len).ok_or(Errno::EFAULT)?;
    unix::decode_addr(bytes).map_err(KernelError::as_errno)
}

/// Decode a `sockaddr_nl` from user memory.
///
/// Linux requires at least `sizeof(struct sockaddr_nl)` bytes and rejects a
/// foreign family with `EINVAL`; `nl_pad` is ignored and the caller may pass a
/// longer `addrlen`.
fn parse_sockaddr_nl(ptr: u64, len: u64) -> Result<(u32, u32), Errno> {
    if len < SOCKADDR_NL_SIZE {
        return Err(Errno::EINVAL);
    }
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes = user_slice(ptr, SOCKADDR_NL_LEN).ok_or(Errno::EFAULT)?;
    netlink::decode_sockaddr_nl(bytes).map_err(KernelError::as_errno)
}

/// Decode an `AF_INET`, `AF_UNIX` or `AF_NETLINK` address.
fn parse_address(ptr: u64, len: u64) -> Result<SocketAddress, Errno> {
    match sockaddr_family(ptr, len)? {
        AF_INET => parse_sockaddr(ptr, len).map(|(ip, port)| SocketAddress::Inet(ip, port)),
        AF_UNIX => parse_unix_sockaddr(ptr, len).map(SocketAddress::Unix),
        AF_NETLINK => {
            parse_sockaddr_nl(ptr, len).map(|(pid, groups)| SocketAddress::Netlink { pid, groups })
        }
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

/// Validate the output buffer of a UNIX `getsockname`/`getpeername`/`accept`.
///
/// A null `addr` is accepted as "do not return the address" when `allow_null`
/// is set. Otherwise `addrlen` must name at least the two family bytes and
/// the first `min(addrlen, 110)` bytes must be writable.
fn prepare_unix_sockaddr_out(addr: u64, addrlen_ptr: u64, allow_null: bool) -> Result<(), Errno> {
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
    if capacity < 2 {
        return Err(Errno::EINVAL);
    }
    let capacity = (capacity as usize).min(unix::SOCKADDR_UN_LEN);
    if user_slice_mut(addr, capacity).is_none() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Write a `sockaddr_un` and its truncated length to user memory.
fn store_unix_sockaddr(addr: u64, addrlen_ptr: u64, name: Option<&UnixAddr>) -> Result<(), Errno> {
    if addr == 0 {
        return Ok(());
    }
    let capacity: u32 = read_user(addrlen_ptr)?;
    let capacity = (capacity as usize).min(unix::SOCKADDR_UN_LEN);
    let (bytes, len) = unix::encode_addr(name);
    let written = len.min(capacity);
    if written == 0 {
        return Err(Errno::EINVAL);
    }
    let buffer = user_slice_mut(addr, written).ok_or(Errno::EFAULT)?;
    buffer.copy_from_slice(&bytes[..written]);
    if write_user(addrlen_ptr, written as u32) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(())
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

/// Validate the output buffer of a netlink `getsockname`.
///
/// A null `addr` is accepted as "do not return the address" when `allow_null`
/// is set. Otherwise `addrlen` must name a whole `sockaddr_nl` and the twelve
/// bytes must be writable.
fn prepare_sockaddr_nl_out(addr: u64, addrlen_ptr: u64, allow_null: bool) -> Result<(), Errno> {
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
    if u64::from(capacity) < SOCKADDR_NL_SIZE {
        return Err(Errno::EINVAL);
    }
    if user_slice_mut(addr, SOCKADDR_NL_LEN).is_none() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Write a `sockaddr_nl` and its length (12) to user memory.
fn store_sockaddr_nl(addr: u64, addrlen_ptr: u64, pid: u32, groups: u32) -> Result<(), Errno> {
    if addr == 0 {
        return Ok(());
    }
    let bytes = netlink::encode_sockaddr_nl(pid, groups);
    let buffer = user_slice_mut(addr, SOCKADDR_NL_LEN).ok_or(Errno::EFAULT)?;
    buffer.copy_from_slice(&bytes);
    if write_user(addrlen_ptr, SOCKADDR_NL_SIZE as u32) != 0 {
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

/// `socket(domain, type, protocol)` for `AF_INET`, `AF_UNIX` and `AF_NETLINK`.
///
/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK` are accepted in `type`; the flag bits
/// are stripped before matching the socket semantics. The close-on-exec bit
/// is recorded on the descriptor and, for `AF_UNIX`/`AF_NETLINK`, the
/// non-blocking bit is stored on the socket so reads return `EAGAIN` instead
/// of sleeping.
/// Protocol 0 is valid for every type; explicit `IPPROTO_TCP`/`IPPROTO_UDP`
/// are accepted only for their matching `AF_INET` socket type. `AF_UNIX`
/// supports `SOCK_STREAM` and `SOCK_DGRAM`. `AF_NETLINK` supports
/// `SOCK_RAW`/`SOCK_DGRAM` with `NETLINK_ROUTE` (0) or
/// `NETLINK_KOBJECT_UEVENT` (15); other protocols are `EPROTONOSUPPORT` and
/// other types `ESOCKTNOSUPPORT`.
pub(super) fn sys_socket(domain: u64, kind: u64, protocol: u64) -> i64 {
    let sock_type = kind & SOCK_TYPE_MASK;
    let cloexec = kind & SOCK_CLOEXEC != 0;
    let nonblock = kind & SOCK_NONBLOCK != 0;
    let allocated = match domain {
        domain if domain == u64::from(AF_UNIX) => {
            if protocol != 0 {
                return Errno::EPROTONOSUPPORT.as_i64();
            }
            match sock_type {
                SOCK_DGRAM => crate::fd::fd_unix_socket_alloc(
                    slot(),
                    UnixSocketType::Datagram,
                    nonblock,
                    cloexec,
                ),
                SOCK_STREAM => crate::fd::fd_unix_socket_alloc(
                    slot(),
                    UnixSocketType::Stream,
                    nonblock,
                    cloexec,
                ),
                _ => return Errno::EINVAL.as_i64(),
            }
        }
        domain if domain == u64::from(AF_INET) => match sock_type {
            SOCK_DGRAM if protocol == 0 || protocol == IPPROTO_UDP => {
                crate::fd::fd_socket_alloc(slot(), cloexec)
            }
            SOCK_STREAM if protocol == 0 || protocol == IPPROTO_TCP => {
                crate::fd::fd_tcp_socket_alloc(slot(), cloexec)
            }
            SOCK_DGRAM | SOCK_STREAM => return Errno::EPROTONOSUPPORT.as_i64(),
            _ => return Errno::EINVAL.as_i64(),
        },
        domain if domain == u64::from(AF_NETLINK) => {
            let Ok(raw_protocol) = u32::try_from(protocol) else {
                return Errno::EPROTONOSUPPORT.as_i64();
            };
            let Some(protocol) = NetlinkProtocol::from_raw(raw_protocol) else {
                return Errno::EPROTONOSUPPORT.as_i64();
            };
            let socket_type = match sock_type {
                SOCK_RAW => NetlinkSocketType::Raw,
                SOCK_DGRAM => NetlinkSocketType::Datagram,
                _ => return Errno::ESOCKTNOSUPPORT.as_i64(),
            };
            let socket = NetlinkSocket::new(protocol, socket_type);
            socket.set_nonblock(nonblock);
            crate::fd::fd_socket_install(slot(), NetSocket::Netlink(socket), cloexec)
        }
        _ => return Errno::EAFNOSUPPORT.as_i64(),
    };
    match allocated {
        Ok(fd) => fd as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `bind(fd, sockaddr, len)` for IPv4, UNIX and netlink sockets.
///
/// The address family must match the socket: an `AF_INET` address on a UNIX
/// socket (or the reverse) is `EINVAL`, like Linux. Duplicate UNIX pathname or
/// abstract names are `EADDRINUSE` and live in the kernel registry. A netlink
/// bind accepts a `sockaddr_nl` and stores its pid/group mask; pid 0 asks the
/// kernel for a unique port id.
pub(super) fn sys_bind(fd: u64, addr: u64, len: u64) -> i64 {
    let address = match parse_address(addr, len) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let result = match (&*socket, address) {
        (NetSocket::Udp(socket), SocketAddress::Inet(ip, port)) => socket.bind(ip, port),
        (NetSocket::Tcp(socket), SocketAddress::Inet(ip, port)) => socket.bind(ip, port),
        (NetSocket::Unix(socket), SocketAddress::Unix(address)) => socket.bind(address),
        (NetSocket::Netlink(socket), SocketAddress::Netlink { pid, groups }) => {
            socket.bind(pid, groups)
        }
        _ => return Errno::EINVAL.as_i64(),
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `connect(fd, sockaddr, len)` for UDP/TCP clients and UNIX sockets.
///
/// A UNIX stream connection completes synchronously when the listener exists
/// and its backlog has room; the syscall layer wakes blocked acceptors through
/// the socket wrapper.
pub(super) fn sys_connect(fd: u64, addr: u64, len: u64) -> i64 {
    let address = match parse_address(addr, len) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let result = match (&*socket, address) {
        (NetSocket::Udp(socket), SocketAddress::Inet(ip, port)) => socket.connect((ip, port)),
        (NetSocket::Tcp(socket), SocketAddress::Inet(ip, port)) => socket.connect((ip, port)),
        (NetSocket::Unix(socket), SocketAddress::Unix(address)) => socket.connect(&address),
        _ => return Errno::EINVAL.as_i64(),
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `sendto(fd, buf, len, flags, sockaddr, addrlen)` for UDP, TCP, UNIX and
/// netlink sockets.
///
/// `MSG_DONTWAIT` and `MSG_NOSIGNAL` are accepted and ignored (sends never
/// block in this phase); `MSG_PEEK` and unknown bits are `EINVAL`. UDP
/// requires a destination address; TCP writes to the connected stream when
/// `addr` is null and rejects a destination with `EISCONN`, matching Linux.
/// UNIX streams behave like TCP; UNIX datagrams accept an explicit
/// `sockaddr_un` or use the peer fixed by `connect`. Netlink messages accept
/// an explicit `sockaddr_nl` (pid 0 is the kernel) or a null address, are
/// validated and discarded; a non-zero group mask is `EPERM`. The user buffer
/// is validated once for every socket type.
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
        NetSocket::Unix(socket) => {
            if addr == 0 {
                return match socket.write(data) {
                    Ok(written) => written as i64,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            // A connected stream fixes the peer; only datagrams accept a
            // destination on each send.
            if socket.kind() == UnixSocketType::Stream {
                return Errno::EISCONN.as_i64();
            }
            let destination = match parse_address(addr, addrlen) {
                Ok(SocketAddress::Unix(address)) => address,
                Ok(SocketAddress::Inet(_, _) | SocketAddress::Netlink { .. }) => {
                    return Errno::EINVAL.as_i64();
                }
                Err(errno) => return errno.as_i64(),
            };
            match socket.send_to(&destination, data) {
                Ok(written) => written as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Netlink(socket) => {
            // A null destination behaves like `send(2)` on a socket with the
            // kernel as default peer; an explicit sockaddr_nl must be netlink.
            let (pid, groups) = if addr == 0 {
                (0, 0)
            } else {
                match parse_address(addr, addrlen) {
                    Ok(SocketAddress::Netlink { pid, groups }) => (pid, groups),
                    Ok(SocketAddress::Inet(_, _) | SocketAddress::Unix(_)) => {
                        return Errno::EINVAL.as_i64();
                    }
                    Err(errno) => return errno.as_i64(),
                }
            };
            match socket.send_to(pid, groups) {
                Ok(()) => len as i64,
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
/// `rax`. Netlink copies one queued uevent payload and writes a kernel
/// `sockaddr_nl` source; an empty queue returns `EAGAIN` so a poll-driven
/// udev/systemd retries instead of parking (there is no hotplug wake yet).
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
    if let NetSocket::Unix(unix) = &*socket {
        let nonblocking = nonblock || unix.nonblock();
        if let Err(errno) = prepare_unix_sockaddr_out(addr, addrlen_ptr, true) {
            return errno.as_i64();
        }
        return match unix.recv_from(buffer) {
            Ok(Some((source, read))) => {
                if let Err(errno) = store_unix_sockaddr(addr, addrlen_ptr, source.as_ref()) {
                    return errno.as_i64();
                }
                match i64::try_from(read) {
                    Ok(read) => read,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                }
            }
            Ok(None) if nonblocking => Errno::EAGAIN.as_i64(),
            // A blocking UNIX receive stores no source address in the pending
            // completion; the immediate (non-blocking or ready) path above
            // does write it. Connected streams are normally read with
            // `read(2)`/`recvmsg(2)`, so this keeps `read` and the blocking
            // retry on the same queue without extending `Pending`.
            Ok(None) => {
                match crate::process::block_on_net_read(socket.clone(), buf, len as u64, None) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if let NetSocket::Netlink(netlink) = &*socket {
        if let Err(errno) = prepare_sockaddr_nl_out(addr, addrlen_ptr, true) {
            return errno.as_i64();
        }
        return match netlink.recv(buffer) {
            Ok(read) => {
                if let Err(errno) = store_sockaddr_nl(addr, addrlen_ptr, 0, 0) {
                    return errno.as_i64();
                }
                match i64::try_from(read) {
                    Ok(read) => read,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                }
            }
            // An empty netlink queue has no wake source for later uevents
            // yet; poll-driven callers retry instead of parking forever.
            Err(KernelError::WouldBlock) if nonblock || netlink.nonblock() => {
                Errno::EAGAIN.as_i64()
            }
            Err(KernelError::WouldBlock) => Errno::EAGAIN.as_i64(),
            Err(error) => error.as_errno().as_i64(),
        };
    }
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
                    NetSocket::Unix(socket) => match socket.kind() {
                        UnixSocketType::Datagram => SOCK_DGRAM as i32,
                        UnixSocketType::Stream => SOCK_STREAM as i32,
                    },
                    NetSocket::Netlink(socket) => socket.socket_type().raw() as i32,
                }));
            }
            SO_DOMAIN => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Unix(_) => i32::from(AF_UNIX),
                    NetSocket::Netlink(_) => i32::from(AF_NETLINK),
                    NetSocket::Udp(_) | NetSocket::Tcp(_) => i32::from(AF_INET),
                }));
            }
            SO_PROTOCOL => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Udp(_) => IPPROTO_UDP as i32,
                    NetSocket::Tcp(_) => IPPROTO_TCP as i32,
                    NetSocket::Unix(_) => 0,
                    NetSocket::Netlink(socket) => socket.protocol().raw() as i32,
                }));
            }
            SO_ACCEPTCONN => {
                return Ok(SockOptValue::Int(i32::from(socket.is_listening())));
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

/// `shutdown(fd, how)`: TCP and UNIX streams close a direction; UDP and
/// netlink are no-ops, as in the current IP stack.
pub(super) fn sys_shutdown(fd: u64, how: u64) -> i64 {
    if how > 2 {
        return Errno::EINVAL.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    match socket.shutdown(how) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `getsockname(fd, sockaddr, addrlen_ptr)` for IPv4, UNIX and netlink
/// sockets.
///
/// An unbound UNIX socket reports the unnamed address (family only, length 2).
/// An unbound netlink socket reports pid 0 and no groups, like Linux before
/// `bind`.
pub(super) fn sys_getsockname(fd: u64, addr: u64, addrlen_ptr: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    if let NetSocket::Unix(socket) = &*socket {
        if let Err(errno) = prepare_unix_sockaddr_out(addr, addrlen_ptr, false) {
            return errno.as_i64();
        }
        return match store_unix_sockaddr(addr, addrlen_ptr, socket.local_addr().as_ref()) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        };
    }
    if let NetSocket::Netlink(socket) = &*socket {
        if let Err(errno) = prepare_sockaddr_nl_out(addr, addrlen_ptr, false) {
            return errno.as_i64();
        }
        let (pid, groups) = socket.local_addr().unwrap_or((0, 0));
        return match store_sockaddr_nl(addr, addrlen_ptr, pid, groups) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        };
    }
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, false) {
        return errno.as_i64();
    }
    let (ip, port) = socket.local_addr().unwrap_or((Ipv4Addr::ANY, 0));
    match store_sockaddr(addr, addrlen_ptr, ip, port) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `getpeername(fd, sockaddr, addrlen_ptr)`.
///
/// A connected UNIX socket with an unnamed peer (socketpair, unbound client)
/// reports the family-only address; an unconnected socket is `ENOTCONN`.
/// Netlink sockets have no connect semantics here, so they are `ENOTCONN` too.
pub(super) fn sys_getpeername(fd: u64, addr: u64, addrlen_ptr: u64) -> i64 {
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    if matches!(&*socket, NetSocket::Netlink(_)) {
        return Errno::ENOTCONN.as_i64();
    }
    if let NetSocket::Unix(socket) = &*socket {
        if !socket.is_connected() {
            return Errno::ENOTCONN.as_i64();
        }
        if let Err(errno) = prepare_unix_sockaddr_out(addr, addrlen_ptr, false) {
            return errno.as_i64();
        }
        return match store_unix_sockaddr(addr, addrlen_ptr, socket.peer_addr().as_ref()) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        };
    }
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, false) {
        return errno.as_i64();
    }
    let Some((ip, port)) = socket.peer_addr() else {
        return Errno::ENOTCONN.as_i64();
    };
    match store_sockaddr(addr, addrlen_ptr, ip, port) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `accept(2)`/`accept4(2)` on a TCP or UNIX stream listener.
///
/// Validates the `accept4` flags and the optional output address for the
/// listener family before touching the accept queue, then pops one established
/// connection. With an empty queue a blocking call registers
/// [`crate::process::Pending::NetAccept`] and returns 0; completion installs
/// the new descriptor with CR3 active. A null `addr` is allowed and suppresses
/// the peer address. `SOCK_NONBLOCK`/`O_NONBLOCK` (including the listener's
/// stored flag) turns an empty queue into `EAGAIN`. UDP is `EOPNOTSUPP` and a
/// non-listening stream descriptor is `EINVAL`.
///
/// The shared completion path writes a `sockaddr_in` for accepted TCP
/// connections; a UNIX listener that blocks in `accept` therefore only gets an
/// exact `sockaddr_un` on the immediate path. Callers that care about the
/// peer address should use `NONBLOCK` and retry after `poll` (systemd does).
pub(super) fn sys_accept(fd: u64, addr: u64, addrlen_ptr: u64, flags: u64) -> i64 {
    let (cloexec, nonblock) = match accept_flags(flags) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let unix = matches!(&*socket, NetSocket::Unix(_));
    if unix {
        if let Err(errno) = prepare_unix_sockaddr_out(addr, addrlen_ptr, true) {
            return errno.as_i64();
        }
    } else if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, true) {
        return errno.as_i64();
    }
    let nonblocking = nonblock || socket.nonblock();
    match socket.accept(nonblocking) {
        Ok(Some(accepted)) => {
            if unix {
                if let Err(errno) =
                    store_unix_sockaddr(addr, addrlen_ptr, accepted.peer_unix().as_ref())
                {
                    return errno.as_i64();
                }
            } else {
                let Some((ip, port)) = accepted.peer_addr() else {
                    return Errno::EINVAL.as_i64();
                };
                if let Err(errno) = store_sockaddr(addr, addrlen_ptr, ip, port) {
                    return errno.as_i64();
                }
            }
            match crate::fd::fd_tcp_accepted(slot(), accepted, cloexec) {
                Ok(fd) => fd as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Ok(None) => {
            if nonblocking {
                return Errno::EAGAIN.as_i64();
            }
            match crate::process::block_on_net_accept(socket, addr, addrlen_ptr, cloexec, nonblock)
            {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `listen(2)` on a TCP or UNIX stream socket.
///
/// A bound TCP socket converts its idle bind reservation into a listener; an
/// unbound socket reserves an ephemeral port first. A UNIX stream must already
/// be bound to a pathname or abstract name. The backlog is clamped to the
/// stack/registry limit. Datagrams are `EOPNOTSUPP` and a non-socket descriptor
/// keeps `ENOTSOCK`.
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

/// `recvmsg(2)` para `NETLINK_KOBJECT_UEVENT`.
///
/// Copia un datagrama de uevent en los iovecs del llamante y devuelve un
/// `sockaddr_nl` del kernel (pid 0, grupos 0). El resto de familias sigue
/// devolviendo `EOPNOTSUPP` porque `SCM_RIGHTS`/credenciales no están
/// implementados. `msg_controllen` se pone a cero y `msg_flags` también.
pub(super) fn sys_recvmsg(fd: u64, msg: u64, flags: u64) -> i64 {
    let nonblock = match recv_flags(flags) {
        Ok(nonblock) => nonblock,
        Err(errno) => return errno.as_i64(),
    };
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let NetSocket::Netlink(netlink) = &*socket else {
        return Errno::EOPNOTSUPP.as_i64();
    };
    if msg == 0 || user_slice(msg, MSGHDR_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let name_ptr = match read_msghdr_u64(msg, MSGHDR_NAME) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let name_len = match read_user::<u32>(msg + MSGHDR_NAMELEN) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let iov_ptr = match read_msghdr_u64(msg, MSGHDR_IOV) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let iov_len = match read_msghdr_u64(msg, MSGHDR_IOVLEN) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let count = match super::io::iovec_count(iov_len) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = super::io::validate_iovecs(iov_ptr, count, true) {
        return errno.as_i64();
    }
    let mut total = 0usize;
    for index in 0..count {
        let (_, len) = match super::io::read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        total = match total.checked_add(len) {
            Some(total) => total,
            None => return Errno::EINVAL.as_i64(),
        };
    }
    let total = total.min(RECVMSG_MAX_BYTES);
    if total == 0 {
        return 0;
    }
    let mut buffer = alloc::vec![0u8; total];
    let read = match netlink.recv(&mut buffer) {
        Ok(read) => read,
        Err(KernelError::WouldBlock) if nonblock || netlink.nonblock() => {
            return Errno::EAGAIN.as_i64();
        }
        // No hotplug producer wakes a parked netlink reader yet: follow the
        // recvfrom contract and let poll-based callers retry.
        Err(KernelError::WouldBlock) => return Errno::EAGAIN.as_i64(),
        Err(error) => return error.as_errno().as_i64(),
    };
    let mut copied = 0usize;
    for index in 0..count {
        if copied >= read {
            break;
        }
        let (base, len) = match super::io::read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let chunk = (read - copied).min(len);
        if chunk == 0 {
            continue;
        }
        let Some(destination) = user_slice_mut(base, chunk) else {
            return Errno::EFAULT.as_i64();
        };
        destination.copy_from_slice(&buffer[copied..copied + chunk]);
        copied += chunk;
    }
    if name_ptr != 0 {
        if name_len >= SOCKADDR_NL_SIZE as u32 {
            let bytes = netlink::encode_sockaddr_nl(0, 0);
            let Some(destination) = user_slice_mut(name_ptr, SOCKADDR_NL_LEN) else {
                return Errno::EFAULT.as_i64();
            };
            destination.copy_from_slice(&bytes);
            if write_user(msg + MSGHDR_NAMELEN, SOCKADDR_NL_SIZE as u32) != 0 {
                return Errno::EFAULT.as_i64();
            }
        } else if write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
            return Errno::EFAULT.as_i64();
        }
    }
    if write_user(msg + MSGHDR_CONTROLLEN, 0u64) != 0 {
        return Errno::EFAULT.as_i64();
    }
    if write_user(msg + MSGHDR_FLAGS, 0u32) != 0 {
        return Errno::EFAULT.as_i64();
    }
    match i64::try_from(copied) {
        Ok(copied) => copied,
        Err(_) => Errno::EOVERFLOW.as_i64(),
    }
}

/// Read one 64-bit field of a user `struct msghdr`.
fn read_msghdr_u64(msg: u64, offset: u64) -> Result<u64, Errno> {
    read_user::<u64>(msg.checked_add(offset).ok_or(Errno::EFAULT)?)
}

/// `socketpair(2)` for `AF_UNIX` stream and datagram pairs.
///
/// Both descriptors are installed before `sv` is written; a failure after the
/// first insert closes the already-created descriptor, and a bad `sv` pointer
/// leaves no descriptor behind. `SOCK_CLOEXEC` is stored on both slots and
/// `SOCK_NONBLOCK` on both socket ends. Unknown domains keep the Linux
/// `EOPNOTSUPP` answer, which also keeps the historical syscall smoke passing.
pub(super) fn sys_socketpair(domain: u64, kind: u64, protocol: u64, sv: u64) -> i64 {
    if domain != u64::from(AF_UNIX) {
        return Errno::EOPNOTSUPP.as_i64();
    }
    if protocol != 0 {
        return Errno::EPROTONOSUPPORT.as_i64();
    }
    let sock_type = kind & SOCK_TYPE_MASK;
    let cloexec = kind & SOCK_CLOEXEC != 0;
    let nonblock = kind & SOCK_NONBLOCK != 0;
    let kind = match sock_type {
        SOCK_STREAM => UnixSocketType::Stream,
        SOCK_DGRAM => UnixSocketType::Datagram,
        _ => return Errno::EINVAL.as_i64(),
    };
    if sv == 0 {
        return Errno::EFAULT.as_i64();
    }
    if user_slice_mut(sv, 8).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let (first, second) = crate::net::UnixSocket::pair(kind);
    first.set_nonblock(nonblock);
    second.set_nonblock(nonblock);
    let first_fd =
        match crate::fd::fd_socket_install(slot(), crate::net::NetSocket::Unix(first), cloexec) {
            Ok(fd) => fd,
            Err(error) => return error.as_errno().as_i64(),
        };
    let second_fd =
        match crate::fd::fd_socket_install(slot(), crate::net::NetSocket::Unix(second), cloexec) {
            Ok(fd) => fd,
            Err(error) => {
                let _ = crate::fd::fd_close(slot(), first_fd);
                return error.as_errno().as_i64();
            }
        };
    let Some(slots) = user_slice_mut(sv, 8) else {
        let _ = crate::fd::fd_close(slot(), first_fd);
        let _ = crate::fd::fd_close(slot(), second_fd);
        return Errno::EFAULT.as_i64();
    };
    slots[0..4].copy_from_slice(&(first_fd as i32).to_ne_bytes());
    slots[4..8].copy_from_slice(&(second_fd as i32).to_ne_bytes());
    0
}

#[cfg(test)]
mod tests;

/// Host integration tests for the `AF_UNIX` syscall surface.
///
/// The generic dispatcher tests in `syscall/tests.rs` predate local sockets;
/// these tests exercise `socketpair(2)` and the pathname/abstract stream and
/// datagram paths through the real syscall dispatcher. The scratch page is
/// mapped inside the modelled user window because the user-memory helpers
/// really dereference host pointers.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod unix_tests {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use kernel_abi::Errno;
    use kernel_abi::syscall::nr;

    use crate::fd::{
        POLLIN, fd_close, fd_close_all, fd_get_cloexec, fd_init, fd_poll, fd_read, fd_status_flags,
        fd_write,
    };
    use crate::net::SO_PASSCRED;
    use crate::syscall::dispatch;

    use super::*;

    const ADDR: usize = 0x0052_0000;
    const PAGE: usize = 0x1000;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
    const MAP_ANONYMOUS: i32 = 0x20;

    const SOCKADDR: usize = 16;
    const ADDRLEN: usize = 128;
    const SOCKADDR2: usize = 136;
    const ADDRLEN2: usize = 248;
    const DATA: usize = 256;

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
        assert_ne!(ptr as isize, -1, "mmap of the UNIX test page failed");
        assert_eq!(ptr as usize, ADDR);
        PAGE_PTR.store(ptr as usize, Ordering::Relaxed);
        ptr as u64
    }

    fn cleanup() {
        fd_close_all(0);
        fd_init(0).unwrap();
    }

    fn put(page: u64, offset: usize, bytes: &[u8]) {
        // SAFETY: every offset stays inside the single mapped test page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (page as usize + offset) as *mut u8,
                bytes.len(),
            )
        };
    }

    fn get_i32(page: u64, offset: usize) -> i32 {
        // SAFETY: every offset stays inside the single mapped test page.
        unsafe { ((page as usize + offset) as *const i32).read_unaligned() }
    }

    fn get_u32(page: u64, offset: usize) -> u32 {
        // SAFETY: every offset stays inside the single mapped test page.
        unsafe { ((page as usize + offset) as *const u32).read_unaligned() }
    }

    fn put_u32(page: u64, offset: usize, value: u32) {
        // SAFETY: every offset stays inside the single mapped test page.
        unsafe { ((page as usize + offset) as *mut u32).write_unaligned(value) };
    }

    fn bytes(page: u64, offset: usize, length: usize) -> &'static [u8] {
        // SAFETY: the range stays inside the single mapped test page and is
        // only read while the test owns it.
        unsafe { core::slice::from_raw_parts((page as usize + offset) as *const u8, length) }
    }

    /// Encode a `sockaddr_un` at `offset`; returns `(ptr, len)`.
    fn unix_address(page: u64, offset: usize, name: &[u8], abstract_namespace: bool) -> (u64, u32) {
        let mut bytes = [0u8; unix::SOCKADDR_UN_LEN];
        bytes[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
        let length = if abstract_namespace {
            bytes[2] = 0;
            bytes[3..3 + name.len()].copy_from_slice(name);
            3 + name.len()
        } else {
            bytes[2..2 + name.len()].copy_from_slice(name);
            2 + name.len() + 1
        };
        put(page, offset, &bytes[..length]);
        (page + offset as u64, length as u32)
    }

    fn new_socket(kind: u64) -> u64 {
        let fd = dispatch(nr::SOCKET, u64::from(unix::AF_UNIX), kind, 0, 0, 0, 0);
        assert!(fd >= 0, "AF_UNIX socket type {kind}: {fd}");
        fd as u64
    }

    fn assert_unix_path(page: u64, length: u32, expected: &[u8]) {
        assert_eq!(length as usize, 2 + expected.len() + 1);
        assert_eq!(
            u16::from_ne_bytes([bytes(page, SOCKADDR, 2)[0], bytes(page, SOCKADDR, 2)[1]]),
            1
        );
        assert_eq!(bytes(page, SOCKADDR + 2, expected.len()), expected);
        assert_eq!(bytes(page, SOCKADDR + 2 + expected.len(), 1)[0], 0);
    }

    #[test]
    fn socketpair_stream_roundtrip_eof_and_cloexec() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page;
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1 | SOCK_CLOEXEC, 0, sv, 0, 0),
            0
        );
        let first = get_i32(page, 0) as u64;
        let second = get_i32(page, 4) as u64;
        assert!(first >= 3 && second >= 3);
        assert!(fd_get_cloexec(0, first).unwrap());
        assert!(fd_get_cloexec(0, second).unwrap());
        assert_eq!(fd_status_flags(0, first).unwrap(), 0);

        assert_eq!(fd_write(0, first, b"ping").unwrap(), 4);
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 4);
        assert_eq!(&buffer[..4], b"ping");
        assert_eq!(fd_poll(0, second, POLLIN), 0);

        fd_close(0, first).unwrap();
        let revents = fd_poll(0, second, POLLIN);
        assert_ne!(revents & POLLIN, 0, "EOF must be readable: {revents:#x}");
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 0);
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn socketpair_nonblock_returns_eagain_until_data() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page;
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1 | SOCK_NONBLOCK, 0, sv, 0, 0),
            0
        );
        let first = get_i32(page, 0) as u64;
        let second = get_i32(page, 4) as u64;
        let flags = kernel_abi::flags::OpenFlags::NONBLOCK.bits();
        assert_eq!(fd_status_flags(0, first).unwrap(), flags);
        assert_eq!(fd_status_flags(0, second).unwrap(), flags);
        assert_eq!(
            fd_read(0, second, &mut [0u8; 4]).unwrap_err(),
            KernelError::Abi(Errno::EAGAIN)
        );
        assert_eq!(fd_write(0, first, b"x").unwrap(), 1);
        assert_eq!(fd_poll(0, second, POLLIN), POLLIN);
        let mut buffer = [0u8; 1];
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 1);
        fd_close(0, first).unwrap();
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn socketpair_epoll_reports_data_and_eof() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let first = get_i32(page, 0) as u64;
        let second = get_i32(page, 4) as u64;
        let epfd = crate::fd::fd_epoll_create(0, false).unwrap();
        crate::fd::fd_epoll_ctl(
            0,
            epfd,
            crate::fd::EPOLL_CTL_ADD,
            second,
            POLLIN as u32,
            0x42,
        )
        .unwrap();
        let state = crate::fd::fd_epoll_state(0, epfd).unwrap();
        assert!(crate::fd::epoll_collect(0, &state, 8).is_empty());

        fd_write(0, first, b"x").unwrap();
        let ready = crate::fd::epoll_collect(0, &state, 8);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].0 & POLLIN as u32, POLLIN as u32);
        assert_eq!(ready[0].1, 0x42);

        let mut buffer = [0u8; 1];
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 1);
        fd_close(0, first).unwrap();
        let ready = crate::fd::epoll_collect(0, &state, 8);
        assert_eq!(ready.len(), 1);
        assert_ne!(ready[0].0 & POLLIN as u32, 0, "EOF wakes epoll");
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 0);

        fd_close(0, second).unwrap();
        fd_close(0, epfd).unwrap();
        cleanup();
    }

    #[test]
    fn socketpair_datagram_preserves_message_boundaries() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 2, 0, sv, 0, 0), 0);
        let first = get_i32(page, 0) as u64;
        let second = get_i32(page, 4) as u64;
        assert_eq!(fd_write(0, first, b"one").unwrap(), 3);
        assert_eq!(fd_write(0, first, b"two").unwrap(), 3);
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 3);
        assert_eq!(&buffer[..3], b"one");
        assert_eq!(fd_read(0, second, &mut buffer).unwrap(), 3);
        assert_eq!(&buffer[..3], b"two");
        fd_close(0, first).unwrap();
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn socketpair_rejects_bad_domain_type_protocol_and_pointer() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 0, 1, 0, page, 0, 0),
            Errno::EOPNOTSUPP.as_i64()
        );
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1, 6, page, 0, 0),
            Errno::EPROTONOSUPPORT.as_i64()
        );
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 5, 0, page, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        cleanup();
    }

    #[test]
    fn unix_stream_bind_listen_connect_accept_syscalls() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let name = b"/run/x-kernel-unix-stream.sock";
        let (address, length) = unix_address(page, SOCKADDR, name, false);
        let server = new_socket(SOCK_STREAM);
        assert_eq!(
            dispatch(nr::BIND, server, address, length as u64, 0, 0, 0),
            0
        );

        let duplicate = new_socket(SOCK_STREAM);
        assert_eq!(
            dispatch(nr::BIND, duplicate, address, length as u64, 0, 0, 0),
            Errno::EADDRINUSE.as_i64()
        );
        assert_eq!(dispatch(nr::LISTEN, server, 4, 0, 0, 0, 0), 0);

        let client = new_socket(SOCK_STREAM);
        assert_eq!(
            dispatch(nr::CONNECT, client, address, length as u64, 0, 0, 0),
            0
        );
        put_u32(page, ADDRLEN2, 128);
        let accepted = dispatch(
            nr::ACCEPT4,
            server,
            page + SOCKADDR2 as u64,
            page + ADDRLEN2 as u64,
            SOCK_CLOEXEC | SOCK_NONBLOCK,
            0,
            0,
        );
        assert!(accepted >= 0, "accept4: {accepted}");
        let accepted = accepted as u64;
        assert!(fd_get_cloexec(0, accepted).unwrap());
        assert_eq!(
            fd_status_flags(0, accepted).unwrap(),
            kernel_abi::flags::OpenFlags::NONBLOCK.bits()
        );

        let mut buffer = [0u8; 8];
        assert_eq!(fd_write(0, client, b"ping").unwrap(), 4);
        assert_eq!(fd_read(0, accepted, &mut buffer).unwrap(), 4);
        assert_eq!(&buffer[..4], b"ping");
        assert_eq!(fd_write(0, accepted, b"pong").unwrap(), 4);
        assert_eq!(fd_read(0, client, &mut buffer).unwrap(), 4);
        assert_eq!(&buffer[..4], b"pong");
        assert_eq!(
            fd_read(0, accepted, &mut buffer).unwrap_err(),
            KernelError::Abi(Errno::EAGAIN)
        );

        put_u32(page, ADDRLEN, 128);
        assert_eq!(
            dispatch(
                nr::GETSOCKNAME,
                server,
                page + SOCKADDR as u64,
                page + ADDRLEN as u64,
                0,
                0,
                0,
            ),
            0
        );
        assert_unix_path(page, get_u32(page, ADDRLEN), name);

        put_u32(page, ADDRLEN, 128);
        assert_eq!(
            dispatch(
                nr::GETPEERNAME,
                client,
                page + SOCKADDR as u64,
                page + ADDRLEN as u64,
                0,
                0,
                0,
            ),
            0
        );
        assert_unix_path(page, get_u32(page, ADDRLEN), name);

        fd_close(0, accepted).unwrap();
        fd_close(0, client).unwrap();
        fd_close(0, duplicate).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }

    #[test]
    fn unix_abstract_namespace_stream_syscalls() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let name = b"x-kernel-abstract-stream";
        let (address, length) = unix_address(page, SOCKADDR, name, true);
        let server = new_socket(SOCK_STREAM);
        assert_eq!(
            dispatch(nr::BIND, server, address, length as u64, 0, 0, 0),
            0
        );
        assert_eq!(dispatch(nr::LISTEN, server, 2, 0, 0, 0, 0), 0);

        let client = new_socket(SOCK_STREAM);
        assert_eq!(
            dispatch(nr::CONNECT, client, address, length as u64, 0, 0, 0),
            0
        );
        let accepted = dispatch(nr::ACCEPT, server, 0, 0, 0, 0, 0);
        assert!(accepted >= 0, "accept: {accepted}");
        let accepted = accepted as u64;

        fd_write(0, client, b"abstract").unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(0, accepted, &mut buffer).unwrap(), 8);
        assert_eq!(&buffer, b"abstract");

        fd_close(0, accepted).unwrap();
        fd_close(0, client).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }

    #[test]
    fn unix_sockaddr_rejects_overlong_and_unterminated_paths() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let socket = new_socket(SOCK_STREAM);

        // 108 non-NUL bytes: the pathname does not fit with its terminator.
        let mut long = [b'a'; unix::SOCKADDR_UN_LEN];
        long[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
        put(page, SOCKADDR, &long);
        assert_eq!(
            dispatch(nr::BIND, socket, page + SOCKADDR as u64, 110, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // Lengths at or below offsetof(sun_path) and above sizeof(sockaddr_un)
        // are rejected before the registry is touched.
        assert_eq!(
            dispatch(nr::BIND, socket, page + SOCKADDR as u64, 2, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::BIND, socket, page + SOCKADDR as u64, 111, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // IPv4 addresses do not bind a UNIX socket.
        let ipv4 = encode_sockaddr(Ipv4Addr::LOOPBACK, 80);
        put(page, SOCKADDR, &ipv4);
        assert_eq!(
            dispatch(nr::BIND, socket, page + SOCKADDR as u64, 16, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        fd_close(0, socket).unwrap();
        cleanup();
    }

    #[test]
    fn unix_datagram_sendto_and_recvfrom_syscalls() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let server_name = b"/run/x-kernel-unix-dgram-server.sock";
        let client_name = b"/run/x-kernel-unix-dgram-client.sock";
        let (server_address, server_length) = unix_address(page, SOCKADDR, server_name, false);
        let (client_address, client_length) = unix_address(page, SOCKADDR2, client_name, false);

        let server = new_socket(SOCK_DGRAM);
        let client = new_socket(SOCK_DGRAM);
        assert_eq!(
            dispatch(
                nr::BIND,
                server,
                server_address,
                server_length as u64,
                0,
                0,
                0
            ),
            0
        );
        assert_eq!(
            dispatch(
                nr::BIND,
                client,
                client_address,
                client_length as u64,
                0,
                0,
                0
            ),
            0
        );

        put(page, DATA, b"notify");
        assert_eq!(
            dispatch(
                nr::SENDTO,
                client,
                page + DATA as u64,
                6,
                0,
                server_address,
                server_length as u64,
            ),
            6
        );

        put_u32(page, ADDRLEN, 128);
        let read = dispatch(
            nr::RECVFROM,
            server,
            page + DATA as u64,
            32,
            0,
            page + SOCKADDR as u64,
            page + ADDRLEN as u64,
        );
        assert_eq!(read, 6);
        assert_eq!(bytes(page, DATA, 6), b"notify");
        assert_unix_path(page, get_u32(page, ADDRLEN), client_name);

        fd_close(0, client).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }

    #[test]
    fn unix_socket_getsockopt_reports_local_answers() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let socket = new_socket(SOCK_DGRAM);
        let len = page + ADDRLEN as u64;
        let value = page + DATA as u64;
        for (option, expected) in [
            (SO_DOMAIN, i32::from(AF_UNIX)),
            (SO_TYPE, SOCK_DGRAM as i32),
            (SO_PROTOCOL, 0),
            (SO_ACCEPTCONN, 0),
        ] {
            put_u32(page, ADDRLEN, 4);
            assert_eq!(
                dispatch(nr::GETSOCKOPT, socket, SOL_SOCKET, option, value, len, 0),
                0
            );
            assert_eq!(get_i32(page, DATA), expected);
        }
        // SO_PASSCRED is stored even though credential delivery is not
        // implemented (sendmsg/recvmsg remain EOPNOTSUPP).
        put_u32(page, DATA, 1);
        assert_eq!(
            dispatch(nr::SETSOCKOPT, socket, SOL_SOCKET, SO_PASSCRED, value, 4, 0,),
            0
        );
        put_u32(page, ADDRLEN, 4);
        assert_eq!(
            dispatch(
                nr::GETSOCKOPT,
                socket,
                SOL_SOCKET,
                SO_PASSCRED,
                value,
                len,
                0
            ),
            0
        );
        assert_eq!(get_i32(page, DATA), 1);
        fd_close(0, socket).unwrap();
        cleanup();
    }
}
