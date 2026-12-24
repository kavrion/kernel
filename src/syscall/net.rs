//! Syscalls de sockets IPv4 (UDP/TCP), locales `AF_UNIX` y `AF_NETLINK`.
//!
//! Implementa `socket`, `socketpair`, `bind`, `connect`, `listen`,
//! `accept`/`accept4`, `sendto`, `recvfrom`, `sendmsg`, `sendmmsg`, `recvmsg`,
//! `shutdown`,
//! `getsockname`, `getpeername`, `setsockopt` y `getsockopt` sobre `AF_INET`,
//! `AF_UNIX` (stream/datagram/seqpacket, pathname y abstract) y `AF_NETLINK`
//! (`NETLINK_ROUTE`, `NETLINK_KOBJECT_UEVENT` y `NETLINK_GENERIC` mínimo).
//! `socket(AF_NETLINK, SOCK_RAW|SOCK_DGRAM, 0|15|16)` crea un socket netlink; `bind` valida un
//! `sockaddr_nl` y guarda pid/grupos, `getsockname` los devuelve y
//! `sendto`/`sendmsg` reparten unicast por `nl_pid` y multicast por
//! `nl_groups` (el kernel uevent recibe solo grupo 1, con pid 0 y credenciales
//! 0/0/0; el grupo 2 es el multicast de udev). `bind` con el grupo 1 reproduce
//! el inventario de dispositivos y `recvfrom`/`recvmsg` entregan el
//! `sockaddr_nl` real de origen; una cola vacía devuelve `EAGAIN`.
//!
//! `recvfrom`, `read(2)` y `accept(2)` duermen con `Pending::NetRead`/
//! `Pending::NetAccept` salvo `MSG_DONTWAIT`/`O_NONBLOCK`, que devuelven
//! `EAGAIN`; los sockets UNIX respetan `SOCK_NONBLOCK`. `sendto`/`write` no
//! duermen: TCP envía como mucho un MSS y UDP reintenta ARP de forma acotada;
//! `connect` TCP usa un bucle acotado de drenajes. `recvfrom` de netlink
//! responde a la sonda `MSG_PEEK|MSG_TRUNC` con `len = 0` devolviendo la
//! longitud pendiente sin consumir; en el resto de casos `MSG_PEEK` y flags
//! desconocidos son `EINVAL`. Los buffers se validan con [`super::user`].
//!
//! `sendmsg`/`recvmsg` recorren iovecs y validan el control de usuario; `sendmmsg`
//! reutiliza la misma ruta por cada entrada de `mmsghdr`, escribe `msg_len` y
//! devuelve el número de mensajes enviados. En `AF_UNIX`, `sendmsg` acepta un
//! destino `sockaddr_un` (pathname o abstracto, con o sin NUL final) en
//! datagramas o usa el peer conectado; streams y seqpacket encolan hacia el
//! peer conectado (seqpacket conserva el límite de cada mensaje; stream copia
//! como mucho la capacidad del canal y devuelve la escritura parcial); `recvmsg`
//! devuelve el origen, credenciales, derechos y truncado.
//! `SCM_RIGHTS` duplica los fds del emisor como referencias compartidas del
//! mismo `FdObject` y los instala en el receptor, también entre slots distintos
//! (con `O_CLOEXEC` bajo `MSG_CMSG_CLOEXEC`), cerrando los no entregados por
//! truncado (`MSG_CTRUNC`). En netlink y `AF_UNIX` con
//! `SO_PASSCRED` se entrega `SCM_CREDENTIALS` (`struct ucred`; el kernel usa
//! 0/0/0). `SO_TIMESTAMP(_NEW)`, `SO_TIMESTAMPNS(_NEW)` y
//! `SO_TIMESTAMPING(_NEW)` añaden al recibir `SCM_TIMESTAMP*`/
//! `SCM_TIMESTAMPING*` con `struct timeval`/`timespec` según la ABI OLD/NEW.
//! `SO_RCVBUF`/`SO_SNDBUF` y sus variantes `*BUFFORCE` (con `CAP_NET_ADMIN`)
//! duplican el valor como Linux; `SO_PEERCRED` devuelve el `ucred` del peer
//! `AF_UNIX` (0/0/0 si no se conoce) y `SO_PASSPIDFD` se almacena.
//! `SO_PASSRIGHTS` se acepta y `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` validan
//! el `sock_fprog` y lo aceptan como no-op (el filtrado BPF real queda en
//! userspace). `SOL_NETLINK` implementa `NETLINK_ADD_MEMBERSHIP`,
//! `NETLINK_DROP_MEMBERSHIP`, `NETLINK_LIST_MEMBERSHIPS` y las opciones
//! booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/
//! `CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`; `recvmsg` netlink admite
//! `MSG_PEEK`/`MSG_TRUNC` y añade `NETLINK_PKTINFO` cuando está activo.
//!
//! Cambios sintéticos en `/sys/.../uevent` se reenvían al grupo kernel 1
//! mediante el hook instalado por `crate::net::uevent`.
//!
//! Límites de esta fase: el pathname UNIX no materializa un inodo en el VFS
//! (el registro del kernel es el espacio de nombres); `recvfrom` bloqueante
//! sobre UNIX no escribe la dirección de origen (el camino inmediato sí); los
//! streams UNIX no propagan credenciales por escritura (los datagramas y
//! mensajes seqpacket sí) y entregan los `SCM_RIGHTS` del primer byte; el
//! timestamping de hardware y la entrega de `SCM_PIDFD` no están
//! implementados.

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_NET_ADMIN, CAP_NET_RAW, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN};
use kernel_abi::structs::{Timespec, Timeval, Ucred};
use kernel_core::KernelError;
use kernel_net::netlink::{self, NetlinkProtocol, NetlinkSocketType};
use kernel_net::unix::{self, UnixAddr, UnixSocketType};
use kernel_net::{IcmpKind, Ipv4Addr};

use crate::net::cmsg;
use crate::net::rights::{deliver_rights, intake_rights};
use crate::net::{
    IFNAMSIZ, NetSocket, NetlinkSocket, SO_ACCEPTCONN, SO_ATTACH_FILTER, SO_BINDTODEVICE,
    SO_DETACH_FILTER, SO_DOMAIN, SO_ERROR, SO_PEERCRED, SO_PEERGROUPS, SO_PRIORITY, SO_PROTOCOL,
    SO_RCVBUFFORCE, SO_SNDBUFFORCE, SO_TIMESTAMPING_NEW, SO_TIMESTAMPING_OLD, SO_TYPE,
    SOCKOPT_INT_LEN, SOCKOPT_TIMEVAL_LEN, SOL_SOCKET, SockOptValue, SockOptions, TCP_MAX_BACKLOG,
    TimestampState,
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
/// `SOCK_SEQPACKET`.
const SOCK_SEQPACKET: u64 = 5;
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
/// `IPPROTO_ICMP`.
const IPPROTO_ICMP: u64 = 1;
/// `IPPROTO_UDP`.
const IPPROTO_UDP: u64 = 17;
/// `MSG_PEEK`: the receive queues only expose destructive pops.
const MSG_PEEK: u64 = 0x2;
/// `MSG_CTRUNC`: control data was truncated to fit the buffer.
const MSG_CTRUNC: u32 = 0x8;
/// `MSG_TRUNC`: datagram payload was truncated to fit the iovecs.
const MSG_TRUNC: u32 = 0x20;
/// `MSG_DONTWAIT`.
const MSG_DONTWAIT: u64 = 0x40;
/// `MSG_NOSIGNAL`: accepted and ignored on this kernel.
const MSG_NOSIGNAL: u64 = 0x4000;
/// `MSG_WAITALL`: block until the requested buffer is filled (accepted; the
/// current blocking receive path completes once queued data is available).
const MSG_WAITALL: u64 = 0x100;
/// `MSG_CMSG_CLOEXEC`: install received `SCM_RIGHTS` descriptors close-on-exec.
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
/// Flags accepted by `sendto` and `sendmsg`.
const SEND_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL;
/// Flags accepted by `recvfrom` and `recvmsg` (`MSG_PEEK` stays rejected).
const RECV_FLAGS: u64 = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_CMSG_CLOEXEC | MSG_WAITALL;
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
const MSGHDR_CONTROL: u64 = 32;
const MSGHDR_CONTROLLEN: u64 = 40;
const MSGHDR_FLAGS: u64 = 48;
/// `sizeof(struct mmsghdr)` on x86_64 (`msghdr` plus `msg_len` and padding).
const MMSGHDR_SIZE: usize = 64;
/// Byte offset of `msg_len` inside `struct mmsghdr`.
const MMSGHDR_MSG_LEN: u64 = 56;
/// Upper bound for one scattered `recvmsg` buffer or netlink `sendmsg`
/// datagram. AF_UNIX stream sends use the channel capacity instead so large
/// stream messages are partially written rather than rejected with `EMSGSIZE`.
const RECVMSG_MAX_BYTES: usize = 256 * 1024;
/// Upper bound for a user control buffer length (`INT_MAX` on Linux).
const MAX_CONTROL_LEN: u64 = i32::MAX as u64;
/// Size of Linux `struct sock_fprog` on x86_64 (u16 len + padding + pointer).
const SOCK_FPROG_LEN: usize = 16;
/// Linux `BPF_MAXINSNS` bound for accepted classic filter programs.
const BPF_MAX_INSNS: usize = 4096;
/// `SOL_NETLINK` option level.
const SOL_NETLINK: u64 = 270;
/// `NETLINK_ADD_MEMBERSHIP`.
const NETLINK_ADD_MEMBERSHIP: u64 = 1;
/// `NETLINK_DROP_MEMBERSHIP`.
const NETLINK_DROP_MEMBERSHIP: u64 = 2;
/// `NETLINK_PKTINFO`.
const NETLINK_PKTINFO: u64 = 3;
/// `NETLINK_BROADCAST_ERROR`.
const NETLINK_BROADCAST_ERROR: u64 = 4;
/// `NETLINK_NO_ENOBUFS`.
const NETLINK_NO_ENOBUFS: u64 = 5;
/// `NETLINK_LISTEN_ALL_NSID`.
const NETLINK_LISTEN_ALL_NSID: u64 = 8;
/// `NETLINK_LIST_MEMBERSHIPS`.
const NETLINK_LIST_MEMBERSHIPS: u64 = 9;
/// `NETLINK_CAP_ACK`.
const NETLINK_CAP_ACK: u64 = 10;
/// `NETLINK_EXT_ACK`.
const NETLINK_EXT_ACK: u64 = 11;
/// `NETLINK_GET_STRICT_CHK`.
const NETLINK_GET_STRICT_CHK: u64 = 12;

/// Resuelve el slot de descriptores del proceso actual.
///
/// Los hilos comparten la tabla de su líder de grupo; los tests de host y el
/// arranque temprano caen en el slot 0.
fn slot() -> usize {
    #[cfg(test)]
    if let Some(slot) = tests::test_slot() {
        return slot;
    }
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
/// by [`kernel_net::unix::decode_addr`], which accepts pathnames with or
/// without a trailing NUL (using all supplied `sun_path` bytes in the latter
/// case).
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

/// Decoded `struct msghdr` fields used by `sendmsg` and `recvmsg`.
struct MsgHdrFields {
    name_ptr: u64,
    name_len: u32,
    iov_ptr: u64,
    iov_len: u64,
    control_ptr: u64,
    control_len: u64,
}

/// Validate and read the x86_64 `struct msghdr` at `msg`.
fn read_msghdr(msg: u64) -> Result<MsgHdrFields, Errno> {
    if msg == 0 || user_slice(msg, MSGHDR_SIZE).is_none() {
        return Err(Errno::EFAULT);
    }
    let name_len = read_user::<u32>(msg.checked_add(MSGHDR_NAMELEN).ok_or(Errno::EFAULT)?)?;
    Ok(MsgHdrFields {
        name_ptr: read_msghdr_u64(msg, MSGHDR_NAME)?,
        name_len,
        iov_ptr: read_msghdr_u64(msg, MSGHDR_IOV)?,
        iov_len: read_msghdr_u64(msg, MSGHDR_IOVLEN)?,
        control_ptr: read_msghdr_u64(msg, MSGHDR_CONTROL)?,
        control_len: read_msghdr_u64(msg, MSGHDR_CONTROLLEN)?,
    })
}

/// Sender `struct ucred` used for netlink `SCM_CREDENTIALS` and permissions.
///
/// Linux reports the thread-group id and real UID/GID. Before the process
/// table exists (host unit tests and very early boot) the same root fallback
/// used by `getuid`/`getgid` keeps the ABI observable.
fn current_netlink_credentials() -> Ucred {
    Ucred {
        pid: crate::process::current_tgid() as i32,
        uid: crate::process::current_uid().unwrap_or(0),
        gid: crate::process::current_gid().unwrap_or(0),
    }
}

/// Whether the caller may target a non-kernel netlink destination.
///
/// Linux requires `CAP_NET_ADMIN` for non-zero `nl_pid`/`nl_groups` on
/// `NETLINK_KOBJECT_UEVENT` and `NETLINK_ROUTE`. Host tests without a process
/// table behave as root.
fn netlink_send_allowed(pid: u32, groups: u32) -> bool {
    if pid == 0 && groups == 0 {
        return true;
    }
    socket_admin_allowed()
}

/// Whether the caller holds `CAP_NET_ADMIN`; host tests without a process
/// table behave as root, matching the netlink permission fallback above.
fn socket_admin_allowed() -> bool {
    match crate::process::current_credentials() {
        Ok(creds) => creds.has_cap_effective(CAP_NET_ADMIN),
        Err(_) => true,
    }
}

/// Whether the caller holds `CAP_NET_RAW` (required by `SO_BINDTODEVICE`).
fn socket_raw_allowed() -> bool {
    match crate::process::current_credentials() {
        Ok(creds) => creds.has_cap_effective(CAP_NET_RAW),
        Err(_) => true,
    }
}

/// Validate an explicit `SCM_CREDENTIALS` payload against the sender.
#[cfg_attr(not(test), allow(dead_code))]
fn validate_supplied_credentials(supplied: Ucred, sender: Ucred) -> Result<(), Errno> {
    let Ok(creds) = crate::process::current_credentials() else {
        return Ok(());
    };
    let pid_ok = supplied.pid == sender.pid || creds.has_cap_effective(CAP_SYS_ADMIN);
    let uid_ok = supplied.uid == sender.uid
        || supplied.uid == creds.uid
        || supplied.uid == creds.euid
        || supplied.uid == creds.suid
        || creds.has_cap_effective(CAP_SETUID);
    let gid_ok = supplied.gid == sender.gid
        || supplied.gid == creds.gid
        || supplied.gid == creds.egid
        || supplied.gid == creds.sgid
        || creds.has_cap_effective(CAP_SETGID);
    if pid_ok && uid_ok && gid_ok {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// Validate the optional classic BPF program passed to `SO_ATTACH_FILTER`.
/// The kernel has no packet filter engine yet; accepting a structurally valid
/// program keeps `sd_device_monitor_filter_update` working (the filter is
/// applied in userspace later).
fn validate_attach_filter(optval: u64, optlen: u64) -> Result<(), Errno> {
    if optlen != SOCK_FPROG_LEN as u64 {
        return Err(Errno::EINVAL);
    }
    if optval == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes = user_slice(optval, SOCK_FPROG_LEN).ok_or(Errno::EFAULT)?;
    let len = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    if len > BPF_MAX_INSNS {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[8..16]);
    let filter_ptr = u64::from_ne_bytes(raw);
    let filter_len = len.checked_mul(8).ok_or(Errno::EINVAL)?;
    if filter_ptr == 0 || user_slice(filter_ptr, filter_len).is_none() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Current realtime timestamp for receive ancillary data.
fn receive_timestamp_now() -> Timespec {
    super::time::nominal_timespec(kernel_abi::time::CLOCK_REALTIME).unwrap_or_default()
}

/// Append the enabled receive timestamp cmsgs to `writer`.
fn append_timestamp_cmsgs(
    writer: &mut cmsg::ControlWriter<'_>,
    state: TimestampState,
    now: Timespec,
) {
    if state.enabled {
        if state.nanosecond {
            let cmsg_type = if state.new_abi {
                cmsg::SCM_TIMESTAMPNS_NEW
            } else {
                cmsg::SCM_TIMESTAMPNS_OLD
            };
            writer.put(
                cmsg::SOL_SOCKET,
                cmsg_type,
                &cmsg::encode_timespec(now.tv_sec, now.tv_nsec),
            );
        } else {
            let cmsg_type = if state.new_abi {
                cmsg::SCM_TIMESTAMP_NEW
            } else {
                cmsg::SCM_TIMESTAMP_OLD
            };
            writer.put(
                cmsg::SOL_SOCKET,
                cmsg_type,
                &cmsg::encode_timeval(now.tv_sec, now.tv_nsec / 1_000),
            );
        }
    }
    let need_flags =
        crate::net::SOF_TIMESTAMPING_RX_SOFTWARE | crate::net::SOF_TIMESTAMPING_SOFTWARE;
    if state.timestamping_flags & need_flags == need_flags {
        let cmsg_type = if state.new_abi {
            cmsg::SCM_TIMESTAMPING_NEW
        } else {
            cmsg::SCM_TIMESTAMPING_OLD
        };
        writer.put(
            cmsg::SOL_SOCKET,
            cmsg_type,
            &cmsg::encode_timestamping(now.tv_sec, now.tv_nsec),
        );
    }
}

/// Validate a user control buffer before receiving ancillary data.
fn validate_recv_control(ptr: u64, len: u64) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    if len > MAX_CONTROL_LEN {
        return Err(Errno::EINVAL);
    }
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    if ptr == 0 || user_slice_mut(ptr, len).is_none() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Read a user control buffer and validate its cmsg chain for `sendmsg`.
#[cfg_attr(not(test), allow(dead_code))]
fn parse_user_send_control(ptr: u64, len: u64) -> Result<cmsg::SendControl, Errno> {
    if len == 0 {
        return Ok(cmsg::SendControl::default());
    }
    if len > MAX_CONTROL_LEN {
        return Err(Errno::EINVAL);
    }
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let control = user_slice(ptr, len).ok_or(Errno::EFAULT)?;
    cmsg::parse_send_control_full(control)
}

/// Validate the send iovec array and gather up to `limit` payload bytes.
///
/// Every iovec is validated first so a bad later entry fails with `EFAULT`
/// before any transfer. Streaming `AF_UNIX` sends use this to copy only the
/// prefix that can fit in the channel, respecting partial writes and
/// backpressure without staging a whole large message in kernel memory.
#[cfg_attr(not(test), allow(dead_code))]
fn collect_send_prefix(
    iov_ptr: u64,
    iov_len: u64,
    limit: usize,
) -> Result<alloc::vec::Vec<u8>, Errno> {
    let count = super::io::iovec_count(iov_len)?;
    if count == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    super::io::validate_iovecs(iov_ptr, count, false)?;
    let mut capacity = 0usize;
    for index in 0..count {
        if capacity == limit {
            break;
        }
        let (_, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        capacity += len.min(limit - capacity);
    }
    let mut payload = alloc::vec::Vec::with_capacity(capacity);
    let mut remaining = capacity;
    for index in 0..count {
        if remaining == 0 {
            break;
        }
        let (base, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        let take = len.min(remaining);
        if take == 0 {
            continue;
        }
        let bytes = user_slice(base, take).ok_or(Errno::EFAULT)?;
        payload.extend_from_slice(bytes);
        remaining -= take;
    }
    Ok(payload)
}

/// Validate the send iovecs and gather the complete payload up to `limit`.
///
/// Message-oriented sockets (datagrams, seqpacket and netlink) keep their
/// whole-message limit and report `EMSGSIZE` above it.
#[cfg_attr(not(test), allow(dead_code))]
fn collect_send_payload_limited(
    iov_ptr: u64,
    iov_len: u64,
    limit: usize,
) -> Result<alloc::vec::Vec<u8>, Errno> {
    let count = super::io::iovec_count(iov_len)?;
    if count == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    super::io::validate_iovecs(iov_ptr, count, false)?;
    let mut total = 0usize;
    for index in 0..count {
        let (_, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        total = total.checked_add(len).ok_or(Errno::EINVAL)?;
        if total > limit {
            return Err(Errno::EMSGSIZE);
        }
    }
    let mut payload = alloc::vec::Vec::with_capacity(total);
    for index in 0..count {
        let (base, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        if len == 0 {
            continue;
        }
        let bytes = user_slice(base, len).ok_or(Errno::EFAULT)?;
        payload.extend_from_slice(bytes);
    }
    Ok(payload)
}

/// Gather and validate the iovec payload of a netlink `sendmsg(2)`.
#[cfg_attr(not(test), allow(dead_code))]
fn collect_send_payload(iov_ptr: u64, iov_len: u64) -> Result<alloc::vec::Vec<u8>, Errno> {
    collect_send_payload_limited(iov_ptr, iov_len, RECVMSG_MAX_BYTES)
}

/// Validate `recvfrom` flags and report whether `MSG_DONTWAIT` was requested.
///
/// `MSG_NOSIGNAL` is ignored because Linux tolerates the send-side flag on a
/// receive. `MSG_CMSG_CLOEXEC` is accepted and ignored for the credential
/// cmsg. `MSG_PEEK` is intentionally still `EINVAL`: the receive queues do
/// not expose a non-destructive peek yet.
fn recv_flags(flags: u64) -> Result<(bool, bool), Errno> {
    if flags & !(RECV_FLAGS | MSG_PEEK | u64::from(MSG_TRUNC)) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok((flags & MSG_DONTWAIT != 0, flags & MSG_PEEK != 0))
}

/// Decode the supported boolean `SOL_NETLINK` options.
fn is_netlink_bool_option(optname: u64) -> bool {
    matches!(
        optname,
        NETLINK_PKTINFO
            | NETLINK_BROADCAST_ERROR
            | NETLINK_NO_ENOBUFS
            | NETLINK_LISTEN_ALL_NSID
            | NETLINK_CAP_ACK
            | NETLINK_EXT_ACK
            | NETLINK_GET_STRICT_CHK
    )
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
/// are accepted only for their matching `AF_INET` socket type, and
/// `IPPROTO_ICMP` is accepted for `SOCK_DGRAM`/`SOCK_RAW` ping sockets. `AF_UNIX`
/// supports `SOCK_STREAM`, `SOCK_DGRAM` and `SOCK_SEQPACKET`. `AF_NETLINK` supports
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
                SOCK_SEQPACKET => crate::fd::fd_unix_socket_alloc(
                    slot(),
                    UnixSocketType::Seqpacket,
                    nonblock,
                    cloexec,
                ),
                _ => return Errno::EINVAL.as_i64(),
            }
        }
        domain if domain == u64::from(AF_INET) => match sock_type {
            SOCK_DGRAM if protocol == IPPROTO_ICMP => {
                let creds = crate::process::current_credentials_or_root();
                if !crate::net::ping_dgram_allowed(&creds) {
                    return Errno::EACCES.as_i64();
                }
                crate::fd::fd_icmp_socket_alloc(slot(), IcmpKind::Datagram, nonblock, cloexec)
            }
            SOCK_DGRAM if protocol == 0 || protocol == IPPROTO_UDP => {
                let socket = crate::net::UdpSocket::new();
                socket.set_nonblock(nonblock);
                crate::fd::fd_socket_install(slot(), NetSocket::Udp(socket), cloexec)
            }
            SOCK_STREAM if protocol == 0 || protocol == IPPROTO_TCP => {
                let socket = crate::net::TcpSocket::new();
                socket.set_nonblock(nonblock);
                crate::fd::fd_socket_install(slot(), NetSocket::Tcp(socket), cloexec)
            }
            SOCK_RAW if protocol == IPPROTO_ICMP => {
                let creds = crate::process::current_credentials_or_root();
                if !crate::net::raw_icmp_allowed(&creds) {
                    return Errno::EPERM.as_i64();
                }
                crate::fd::fd_icmp_socket_alloc(slot(), IcmpKind::Raw, nonblock, cloexec)
            }
            SOCK_RAW | SOCK_DGRAM | SOCK_STREAM => return Errno::EPROTONOSUPPORT.as_i64(),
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
        (NetSocket::Icmp(socket), SocketAddress::Inet(ip, port)) => socket.bind(ip, port),
        (NetSocket::Tcp(socket), SocketAddress::Inet(ip, port)) => socket.bind(ip, port),
        (NetSocket::Unix(socket), SocketAddress::Unix(address)) => match &address {
            UnixAddr::Path(path) => {
                let node_path = match super::fs::resolve_user_path_nofollow(path) {
                    Ok(node_path) => node_path,
                    Err(errno) => return errno.as_i64(),
                };
                let result = socket.bind_path(address, &node_path);
                return match result {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            UnixAddr::Abstract(_) => socket.bind(address),
        },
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
        (NetSocket::Icmp(socket), SocketAddress::Inet(ip, _)) => socket.connect(ip),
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
            let result = if addr == 0 {
                socket.send(data)
            } else {
                let (ip, port) = match parse_sockaddr(addr, addrlen) {
                    Ok(value) => value,
                    Err(errno) => return errno.as_i64(),
                };
                socket.send_to((ip, port), data)
            };
            match result {
                Ok(()) => len as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Icmp(socket) => {
            let dst = if addr == 0 {
                match socket.peer_addr() {
                    Some((ip, _)) => ip,
                    None => return Errno::ENOTCONN.as_i64(),
                }
            } else {
                match parse_sockaddr(addr, addrlen) {
                    Ok((ip, _)) => ip,
                    Err(errno) => return errno.as_i64(),
                }
            };
            match socket.send_to(dst, data) {
                Ok(sent) => match i64::try_from(sent) {
                    Ok(sent) => sent,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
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
            // Connected streams and seqpackets fix the peer; only datagrams
            // accept a destination on each send.
            if matches!(
                socket.kind(),
                UnixSocketType::Stream | UnixSocketType::Seqpacket
            ) {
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
            if !netlink_send_allowed(pid, groups) {
                return Errno::EPERM.as_i64();
            }
            let creds = current_netlink_credentials();
            match socket.send_message(pid, groups, data, creds) {
                Ok(sent) => sent as i64,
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
    // systemd's `next_datagram_size_fd` probes the next netlink datagram with
    // `recv(fd, NULL, 0, MSG_PEEK | MSG_TRUNC)`. Report the queued length
    // without consuming it; other families keep rejecting `MSG_PEEK`.
    if flags & MSG_PEEK != 0 && flags & u64::from(MSG_TRUNC) != 0 && len == 0 && addr == 0 {
        if flags & !(MSG_PEEK | u64::from(MSG_TRUNC) | MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
            return Errno::EINVAL.as_i64();
        }
        let socket = match socket_for(fd) {
            Ok(socket) => socket,
            Err(errno) => return errno.as_i64(),
        };
        let NetSocket::Netlink(netlink) = &*socket else {
            return Errno::EINVAL.as_i64();
        };
        return match netlink.peek_len() {
            Some(len) => match i64::try_from(len) {
                Ok(len) => len,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            },
            None => Errno::EAGAIN.as_i64(),
        };
    }
    let (nonblock, peek) = match recv_flags(flags) {
        Ok(flags) => flags,
        Err(errno) => return errno.as_i64(),
    };
    let trunc_flag = flags & u64::from(MSG_TRUNC) != 0;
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
        if peek {
            return match unix.peek(buffer) {
                Ok(Some(read)) => {
                    if let Err(errno) = store_unix_sockaddr(addr, addrlen_ptr, None) {
                        return errno.as_i64();
                    }
                    match i64::try_from(read) {
                        Ok(read) => read,
                        Err(_) => Errno::EOVERFLOW.as_i64(),
                    }
                }
                Ok(None) if nonblocking => Errno::EAGAIN.as_i64(),
                Ok(None) => Errno::EAGAIN.as_i64(),
                Err(error) => error.as_errno().as_i64(),
            };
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
        let received = if peek {
            netlink.peek_message(buffer)
        } else {
            netlink.recv_message(buffer)
        };
        return match received {
            Ok(received) => {
                if let Err(errno) = store_sockaddr_nl(
                    addr,
                    addrlen_ptr,
                    received.source_pid,
                    received.source_groups,
                ) {
                    return errno.as_i64();
                }
                let length = if trunc_flag {
                    received.datagram_len
                } else {
                    received.len
                };
                match i64::try_from(length) {
                    Ok(read) => read,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                }
            }
            Err(KernelError::WouldBlock) if nonblock || netlink.nonblock() => {
                Errno::EAGAIN.as_i64()
            }
            Err(KernelError::WouldBlock) => Errno::EAGAIN.as_i64(),
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if let NetSocket::Tcp(tcp) = &*socket {
        // TCP has no datagram source: `addr`/`addrlen_ptr` may be null and
        // are ignored, as Linux does for recvfrom on a connected stream.
        // MSG_PEEK reads headers without consuming (wget probes headers).
        let result = match (peek, nonblock) {
            (true, true) => tcp.peek_nonblock(buffer),
            (true, false) => tcp.peek(buffer),
            (false, true) => tcp.read_nonblock(buffer),
            (false, false) => socket.read(buffer),
        };
        return match result {
            Ok(read) => match i64::try_from(read) {
                Ok(read) => read,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            },
            Err(KernelError::WouldBlock) if nonblock || socket.nonblock() => Errno::EAGAIN.as_i64(),
            Err(KernelError::WouldBlock) if peek => {
                // Blocking peek with an empty queue: drain once and retry
                // without consuming bytes; wget/curl already waited readable.
                crate::net::poll();
                match tcp.peek(buffer) {
                    Ok(read) => match i64::try_from(read) {
                        Ok(read) => read,
                        Err(_) => Errno::EOVERFLOW.as_i64(),
                    },
                    Err(KernelError::WouldBlock) => Errno::EAGAIN.as_i64(),
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(KernelError::WouldBlock) => {
                match crate::process::block_on_net_read(socket, buf, len as u64, None) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                }
            }
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if peek {
        return Errno::EINVAL.as_i64();
    }
    if let Err(errno) = prepare_sockaddr_out(addr, addrlen_ptr, true) {
        return errno.as_i64();
    }
    let received = if nonblock {
        socket.recv_from_nonblock(buffer)
    } else {
        socket.recv_from(buffer)
    };
    match received {
        Ok(Some((src, src_port, read))) => {
            if let Err(errno) = store_sockaddr(addr, addrlen_ptr, src, src_port) {
                return errno.as_i64();
            }
            match i64::try_from(read) {
                Ok(read) => read,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            }
        }
        Ok(None) if nonblock || socket.nonblock() => Errno::EAGAIN.as_i64(),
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
            SO_ERROR => return Ok(SockOptValue::Int(socket.take_error())),
            SO_TYPE => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Udp(_) => SOCK_DGRAM as i32,
                    NetSocket::Icmp(socket) => match socket.kind() {
                        IcmpKind::Datagram => SOCK_DGRAM as i32,
                        IcmpKind::Raw => SOCK_RAW as i32,
                    },
                    NetSocket::Tcp(_) => SOCK_STREAM as i32,
                    NetSocket::Unix(socket) => match socket.kind() {
                        UnixSocketType::Datagram => SOCK_DGRAM as i32,
                        UnixSocketType::Stream => SOCK_STREAM as i32,
                        UnixSocketType::Seqpacket => SOCK_SEQPACKET as i32,
                    },
                    NetSocket::Netlink(socket) => socket.socket_type().raw() as i32,
                }));
            }
            SO_DOMAIN => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Unix(_) => i32::from(AF_UNIX),
                    NetSocket::Netlink(_) => i32::from(AF_NETLINK),
                    NetSocket::Udp(_) | NetSocket::Icmp(_) | NetSocket::Tcp(_) => {
                        i32::from(AF_INET)
                    }
                }));
            }
            SO_PROTOCOL => {
                return Ok(SockOptValue::Int(match socket {
                    NetSocket::Udp(_) => IPPROTO_UDP as i32,
                    NetSocket::Icmp(_) => IPPROTO_ICMP as i32,
                    NetSocket::Tcp(_) => IPPROTO_TCP as i32,
                    NetSocket::Unix(_) => 0,
                    NetSocket::Netlink(socket) => socket.protocol().raw() as i32,
                }));
            }
            SO_ACCEPTCONN => {
                return Ok(SockOptValue::Int(i32::from(socket.is_listening())));
            }
            SO_PEERCRED => {
                let Some(peer) = socket.peer_cred() else {
                    return Err(Errno::ENOPROTOOPT);
                };
                return Ok(SockOptValue::Ucred(peer));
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
    if level == SOL_NETLINK {
        let NetSocket::Netlink(netlink) = &*socket else {
            return Errno::ENOPROTOOPT.as_i64();
        };
        if matches!(optname, NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP) {
            if optlen < 4 {
                return Errno::EINVAL.as_i64();
            }
            let group = match read_user::<i32>(optval) {
                Ok(group) if group > 0 => group as u32,
                Ok(_) => return Errno::EINVAL.as_i64(),
                Err(errno) => return errno.as_i64(),
            };
            return match netlink.set_membership(group, optname == NETLINK_ADD_MEMBERSHIP) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            };
        }
        if !is_netlink_bool_option(optname) {
            return Errno::ENOPROTOOPT.as_i64();
        }
        if optlen < 4 {
            return Errno::EINVAL.as_i64();
        }
        let value = match read_user::<i32>(optval) {
            Ok(value) => value != 0,
            Err(errno) => return errno.as_i64(),
        };
        return match netlink.set_netlink_option(optname as u32, value) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if level == SOL_SOCKET && optname == SO_BINDTODEVICE {
        if optlen == 0 || optlen > IFNAMSIZ as u64 {
            return Errno::EINVAL.as_i64();
        }
        if optval == 0 {
            return Errno::EFAULT.as_i64();
        }
        let optlen = match usize::try_from(optlen) {
            Ok(len) => len,
            Err(_) => return Errno::EINVAL.as_i64(),
        };
        let bytes = match user_slice(optval, optlen) {
            Some(bytes) => bytes,
            None => return Errno::EFAULT.as_i64(),
        };
        let mut len = bytes.len();
        while len > 0 && bytes[len - 1] == 0 {
            len -= 1;
        }
        if len >= IFNAMSIZ {
            return Errno::ENODEV.as_i64();
        }
        if len > 0 {
            if !socket_raw_allowed() {
                return Errno::EPERM.as_i64();
            }
            let name = match core::str::from_utf8(&bytes[..len]) {
                Ok(name) => name,
                Err(_) => return Errno::ENODEV.as_i64(),
            };
            if !crate::net::interface_exists(name) {
                return Errno::ENODEV.as_i64();
            }
        }
        let mut device = [0u8; IFNAMSIZ];
        device[..len].copy_from_slice(&bytes[..len]);
        return match socket.set_option(level, optname, SockOptValue::Device(device, len as u8)) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        };
    }
    if level == SOL_SOCKET && optname == SO_ATTACH_FILTER {
        return match validate_attach_filter(optval, optlen) {
            Ok(()) => 0,
            Err(errno) => errno.as_i64(),
        };
    }
    if level == SOL_SOCKET && optname == SO_DETACH_FILTER {
        return 0;
    }
    let is_tcp = matches!(&*socket, NetSocket::Tcp(_));
    let expected = match SockOptions::set_len(level, optname, is_tcp) {
        Ok(expected) => expected,
        Err(errno) => return errno.as_i64(),
    };
    if optlen < u64::from(expected) {
        return Errno::EINVAL.as_i64();
    }
    let value =
        if level == SOL_SOCKET && matches!(optname, SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW) {
            let flags = match read_user::<i32>(optval) {
                Ok(flags) => flags,
                Err(errno) => return errno.as_i64(),
            };
            let bind_phc = if optlen == 8 {
                let ptr = match optval.checked_add(4) {
                    Some(ptr) => ptr,
                    None => return Errno::EFAULT.as_i64(),
                };
                match read_user::<i32>(ptr) {
                    Ok(value) => value,
                    Err(errno) => return errno.as_i64(),
                }
            } else {
                0
            };
            SockOptValue::Timestamping { flags, bind_phc }
        } else if expected == SOCKOPT_TIMEVAL_LEN {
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
    if level == SOL_SOCKET
        && matches!(optname, SO_RCVBUFFORCE | SO_SNDBUFFORCE)
        && !socket_admin_allowed()
    {
        return Errno::EPERM.as_i64();
    }
    if level == SOL_SOCKET
        && optname == SO_PRIORITY
        && let SockOptValue::Int(priority) = value
    {
        if priority < 0 {
            return Errno::EINVAL.as_i64();
        }
        if priority > 6 && !socket_admin_allowed() {
            return Errno::EPERM.as_i64();
        }
    }
    match socket.set_option(level, optname, value) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// Answer `SO_PEERGROUPS`: the connected `AF_UNIX` peer's supplementary
/// groups as an array of native `gid_t` values.
///
/// A socket without a recorded peer identity (unconnected or non-local
/// families) returns `ENOTCONN`, matching Linux. The required byte length is
/// written back to `optlen`; a short buffer reports `ERANGE` without copying.
fn get_peer_groups(socket: &NetSocket, optval: u64, optlen: u64) -> i64 {
    let groups = match socket.peer_groups() {
        Some(groups) => groups,
        None => return Errno::ENOTCONN.as_i64(),
    };
    let some_required = groups.len().checked_mul(core::mem::size_of::<u32>());
    let required = match some_required.and_then(|bytes| u32::try_from(bytes).ok()) {
        Some(required) => required,
        None => return Errno::EOVERFLOW.as_i64(),
    };
    let capacity: u32 = match read_user(optlen) {
        Ok(capacity) => capacity,
        Err(errno) => return errno.as_i64(),
    };
    if capacity < required {
        if write_user(optlen, required) != 0 {
            return Errno::EFAULT.as_i64();
        }
        return Errno::ERANGE.as_i64();
    }
    if required > 0 {
        if optval == 0 {
            return Errno::EFAULT.as_i64();
        }
        let Some(destination) = user_slice_mut(optval, required as usize) else {
            return Errno::EFAULT.as_i64();
        };
        for (index, gid) in groups.iter().enumerate() {
            let offset = index * core::mem::size_of::<u32>();
            destination[offset..offset + core::mem::size_of::<u32>()]
                .copy_from_slice(&gid.to_ne_bytes());
        }
    }
    if write_user(optlen, required) != 0 {
        return Errno::EFAULT.as_i64();
    }
    0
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
    if level == SOL_SOCKET && optname == SO_PEERGROUPS {
        return get_peer_groups(&socket, optval, optlen);
    }
    if level == SOL_NETLINK {
        let NetSocket::Netlink(netlink) = &*socket else {
            return Errno::ENOPROTOOPT.as_i64();
        };
        if optname == NETLINK_LIST_MEMBERSHIPS {
            let capacity: u32 = match read_user(optlen) {
                Ok(capacity) => capacity,
                Err(errno) => return errno.as_i64(),
            };
            if capacity >= SOCKOPT_INT_LEN {
                if optval == 0 {
                    return Errno::EFAULT.as_i64();
                }
                if write_user(optval, netlink.groups_mask()) != 0 {
                    return Errno::EFAULT.as_i64();
                }
            }
            if write_user(optlen, SOCKOPT_INT_LEN) != 0 {
                return Errno::EFAULT.as_i64();
            }
            return 0;
        }
        if !is_netlink_bool_option(optname) {
            return Errno::ENOPROTOOPT.as_i64();
        }
        let value = match netlink.netlink_option(optname as u32) {
            Ok(value) => i32::from(value),
            Err(error) => return error.as_errno().as_i64(),
        };
        let capacity: u32 = match read_user(optlen) {
            Ok(capacity) => capacity,
            Err(errno) => return errno.as_i64(),
        };
        if capacity < SOCKOPT_INT_LEN {
            return Errno::EINVAL.as_i64();
        }
        if optval == 0 {
            return Errno::EFAULT.as_i64();
        }
        if write_user(optval, value) != 0 {
            return Errno::EFAULT.as_i64();
        }
        if write_user(optlen, SOCKOPT_INT_LEN) != 0 {
            return Errno::EFAULT.as_i64();
        }
        return 0;
    }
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
        SockOptValue::Timestamping { flags, bind_phc } => write_user(optval, [flags, bind_phc]),
        SockOptValue::Timeval(timeout) => write_user(optval, timeout),
        SockOptValue::Ucred(creds) => write_user(optval, creds),
        SockOptValue::Device(bytes, len) => {
            let len = usize::from(len);
            let Some(destination) = user_slice_mut(optval, len + 1) else {
                return Errno::EFAULT.as_i64();
            };
            destination[..len].copy_from_slice(&bytes[..len]);
            destination[len] = 0;
            0
        }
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

/// `accept(2)`/`accept4(2)` on a TCP or UNIX stream/seqpacket listener.
///
/// Validates the `accept4` flags and the optional output address for the
/// listener family before touching the accept queue, then pops one established
/// connection. With an empty queue a blocking call registers
/// [`crate::process::Pending::NetAccept`] and returns 0; completion installs
/// the new descriptor with CR3 active and writes `sockaddr_in` for TCP or
/// `sockaddr_un` for UNIX. A null `addr` is allowed and suppresses the peer
/// address. Per Linux, `accept4`'s `SOCK_NONBLOCK` applies to the **new**
/// descriptor; only `O_NONBLOCK` on the listening socket turns an empty queue
/// into `EAGAIN` (otherwise the call blocks). `systemd-userwork` relies on
/// this: it calls `accept4(..., SOCK_NONBLOCK|SOCK_CLOEXEC)` on a blocking
/// listener. UDP is `EOPNOTSUPP` and a non-listening stream descriptor is
/// `EINVAL`.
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
    let listener_nonblock = socket.nonblock();
    // `accept4`'s SOCK_NONBLOCK is an accepted-descriptor flag, not a request
    // to make accept itself non-blocking. Only the listener's O_NONBLOCK
    // decides whether an empty queue returns EAGAIN, and the accepted
    // descriptor inherits only `accept4`'s flag.
    let nonblocking = listener_nonblock;
    let accepted = socket.accept(nonblock);
    match accepted {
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

/// Decode the optional `msg_name` destination of a netlink `sendmsg`.
#[cfg_attr(not(test), allow(dead_code))]
fn parse_sendmsg_name(ptr: u64, len: u64) -> Result<(u32, u32), Errno> {
    if ptr == 0 {
        return Err(Errno::EFAULT);
    }
    parse_sockaddr_nl(ptr, len)
}

/// Apply the Linux pathname-missing answer to an `AF_UNIX` send failure.
///
/// The local-socket registry has no VFS inode, so a missing pathname and a
/// bound-but-closed pathname both look like `ECONNREFUSED` in `kernel-net`.
/// Linux reports `ENOENT` when the pathname does not exist; keep
/// `ECONNREFUSED` for abstract names and other failures.
fn unix_send_errno(error: KernelError, dest: Option<&UnixAddr>) -> Errno {
    let errno = error.as_errno();
    if errno == Errno::ECONNREFUSED && matches!(dest, Some(UnixAddr::Path(_))) {
        Errno::ENOENT
    } else {
        errno
    }
}

/// `sendmsg(2)` for IPv4, `AF_UNIX` and `AF_NETLINK`.
///
/// Validates the control cmsgs and dispatches by socket family. IPv4 TCP
/// gathers a bounded prefix across the iovecs and forwards it to the connected
/// stream (partial writes are reported to the caller); IPv4 UDP accepts a
/// `sockaddr_in` destination or falls back to the connected peer. `AF_UNIX`
/// datagrams and seqpacket flatten their bounded payload, while streams copy
/// only a bounded prefix (the channel capacity) and return the partial write;
/// datagrams accept an explicit `sockaddr_un` (pathname or abstract namespace)
/// or fall back to the peer fixed by `connect(2)`. Streams and seqpacket
/// require a connected peer and attach `SCM_RIGHTS` handles to the first byte
/// written. `AF_NETLINK` validates an optional `sockaddr_nl` destination,
/// rejects `SCM_RIGHTS`, applies an explicit `SCM_CREDENTIALS` override after
/// permission checks and uses the unicast/multicast path. Other families
/// remain `EOPNOTSUPP`.
pub(super) fn sys_sendmsg(fd: u64, msg: u64, flags: u64) -> i64 {
    if let Err(errno) = send_flags(flags) {
        return errno.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    sendmsg_with_socket(socket.as_ref(), msg)
}

/// `sendmsg(2)` body after descriptor lookup and flag validation.
///
/// Shared with [`sys_sendmmsg`], which supplies each `mmsghdr` message
/// pointer in sequence.
fn sendmsg_with_socket(socket: &NetSocket, msg: u64) -> i64 {
    let header = match read_msghdr(msg) {
        Ok(header) => header,
        Err(errno) => return errno.as_i64(),
    };
    match socket {
        NetSocket::Unix(unix) => {
            let control = match parse_user_send_control(header.control_ptr, header.control_len) {
                Ok(control) => control,
                Err(errno) => return errno.as_i64(),
            };
            let sender = current_netlink_credentials();
            if let Some(supplied) = control.credentials
                && let Err(errno) = validate_supplied_credentials(supplied, sender)
            {
                return errno.as_i64();
            }
            let creds = control.credentials.unwrap_or(sender);
            let rights = match intake_rights(slot(), &control.rights) {
                Ok(rights) => rights,
                Err(errno) => return errno.as_i64(),
            };
            let kind = unix.kind();
            let payload = match kind {
                UnixSocketType::Stream => {
                    collect_send_prefix(header.iov_ptr, header.iov_len, unix::UNIX_STREAM_CAPACITY)
                }
                UnixSocketType::Seqpacket => collect_send_payload_limited(
                    header.iov_ptr,
                    header.iov_len,
                    unix::UNIX_SEQPACKET_MAX_MESSAGE,
                ),
                UnixSocketType::Datagram => collect_send_payload_limited(
                    header.iov_ptr,
                    header.iov_len,
                    unix::UNIX_DATAGRAM_SIZE,
                ),
            };
            let payload = match payload {
                Ok(payload) => payload,
                Err(errno) => return errno.as_i64(),
            };
            let named = header.name_len != 0;
            match kind {
                UnixSocketType::Stream | UnixSocketType::Seqpacket => {
                    if named {
                        return if unix.is_connected() {
                            Errno::EISCONN.as_i64()
                        } else {
                            Errno::EOPNOTSUPP.as_i64()
                        };
                    }
                    match unix.send_with_rights_and_creds(&payload, creds, rights) {
                        Ok(sent) => match i64::try_from(sent) {
                            Ok(sent) => sent,
                            Err(_) => Errno::EOVERFLOW.as_i64(),
                        },
                        Err(error) => error.as_errno().as_i64(),
                    }
                }
                UnixSocketType::Datagram => {
                    if named {
                        let destination =
                            match parse_address(header.name_ptr, u64::from(header.name_len)) {
                                Ok(SocketAddress::Unix(address)) => address,
                                Ok(SocketAddress::Inet(_, _) | SocketAddress::Netlink { .. }) => {
                                    return Errno::EINVAL.as_i64();
                                }
                                Err(errno) => return errno.as_i64(),
                            };
                        match unix.send_to_with_rights_and_creds(
                            &destination,
                            &payload,
                            creds,
                            rights,
                        ) {
                            Ok(sent) => match i64::try_from(sent) {
                                Ok(sent) => sent,
                                Err(_) => Errno::EOVERFLOW.as_i64(),
                            },
                            Err(error) => unix_send_errno(error, Some(&destination)).as_i64(),
                        }
                    } else {
                        if !unix.is_connected() {
                            return Errno::EDESTADDRREQ.as_i64();
                        }
                        match unix.send_with_rights_and_creds(&payload, creds, rights) {
                            Ok(sent) => match i64::try_from(sent) {
                                Ok(sent) => sent,
                                Err(_) => Errno::EOVERFLOW.as_i64(),
                            },
                            Err(error) => unix_send_errno(error, None).as_i64(),
                        }
                    }
                }
            }
        }
        NetSocket::Icmp(icmp) => {
            let destination = if header.name_len == 0 {
                match icmp.peer_addr() {
                    Some((ip, _)) => ip,
                    None => return Errno::ENOTCONN.as_i64(),
                }
            } else {
                match parse_address(header.name_ptr, u64::from(header.name_len)) {
                    Ok(SocketAddress::Inet(ip, _)) => ip,
                    Ok(SocketAddress::Unix(_) | SocketAddress::Netlink { .. }) => {
                        return Errno::EINVAL.as_i64();
                    }
                    Err(errno) => return errno.as_i64(),
                }
            };
            let control = match parse_user_send_control(header.control_ptr, header.control_len) {
                Ok(control) => control,
                Err(errno) => return errno.as_i64(),
            };
            if !control.rights.is_empty() {
                return Errno::EINVAL.as_i64();
            }
            let payload = match collect_send_payload(header.iov_ptr, header.iov_len) {
                Ok(payload) => payload,
                Err(errno) => return errno.as_i64(),
            };
            match icmp.send_to(destination, &payload) {
                Ok(sent) => match i64::try_from(sent) {
                    Ok(sent) => sent,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Netlink(netlink) => {
            let (pid, groups) = if header.name_len == 0 {
                (0, 0)
            } else {
                match parse_sendmsg_name(header.name_ptr, u64::from(header.name_len)) {
                    Ok(destination) => destination,
                    Err(errno) => return errno.as_i64(),
                }
            };
            let control = match parse_user_send_control(header.control_ptr, header.control_len) {
                Ok(control) => control,
                Err(errno) => return errno.as_i64(),
            };
            if !control.rights.is_empty() {
                return Errno::EINVAL.as_i64();
            }
            let payload = match collect_send_payload(header.iov_ptr, header.iov_len) {
                Ok(payload) => payload,
                Err(errno) => return errno.as_i64(),
            };
            let sender = current_netlink_credentials();
            let sender = match control.credentials {
                Some(creds) => match validate_supplied_credentials(creds, sender) {
                    Ok(()) => creds,
                    Err(errno) => return errno.as_i64(),
                },
                None => sender,
            };
            if !netlink_send_allowed(pid, groups) {
                return Errno::EPERM.as_i64();
            }
            match netlink.send_message(pid, groups, &payload, sender) {
                Ok(sent) => match i64::try_from(sent) {
                    Ok(sent) => sent,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Tcp(tcp) => {
            if header.name_len != 0 {
                return Errno::EISCONN.as_i64();
            }
            let control = match parse_user_send_control(header.control_ptr, header.control_len) {
                Ok(control) => control,
                Err(errno) => return errno.as_i64(),
            };
            if !control.rights.is_empty() || control.credentials.is_some() {
                return Errno::EINVAL.as_i64();
            }
            let payload =
                match collect_send_prefix(header.iov_ptr, header.iov_len, RECVMSG_MAX_BYTES) {
                    Ok(payload) => payload,
                    Err(errno) => return errno.as_i64(),
                };
            match tcp.send(&payload) {
                Ok(sent) => match i64::try_from(sent) {
                    Ok(sent) => sent,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
        NetSocket::Udp(udp) => {
            let destination = if header.name_len == 0 {
                match udp.peer_addr() {
                    Some(peer) => peer,
                    None => return Errno::ENOTCONN.as_i64(),
                }
            } else {
                match parse_address(header.name_ptr, u64::from(header.name_len)) {
                    Ok(SocketAddress::Inet(ip, port)) => (ip, port),
                    Ok(SocketAddress::Unix(_) | SocketAddress::Netlink { .. }) => {
                        return Errno::EINVAL.as_i64();
                    }
                    Err(errno) => return errno.as_i64(),
                }
            };
            let control = match parse_user_send_control(header.control_ptr, header.control_len) {
                Ok(control) => control,
                Err(errno) => return errno.as_i64(),
            };
            if !control.rights.is_empty() || control.credentials.is_some() {
                return Errno::EINVAL.as_i64();
            }
            let payload = match collect_send_payload(header.iov_ptr, header.iov_len) {
                Ok(payload) => payload,
                Err(errno) => return errno.as_i64(),
            };
            match udp.send_to(destination, &payload) {
                Ok(()) => match i64::try_from(payload.len()) {
                    Ok(sent) => sent,
                    Err(_) => Errno::EOVERFLOW.as_i64(),
                },
                Err(error) => error.as_errno().as_i64(),
            }
        }
    }
}

/// `sendmmsg(2)`: transmit a vector of messages on one socket.
///
/// `vlen` is capped to Linux's `UIO_MAXIOV` (1024). Each sent message stores
/// its byte count in the entry's `msg_len` field and the call returns the
/// number of entries sent; an error on the first entry is returned as-is,
/// while a later failure stops the batch and preserves the successful count.
/// User pointers and the message array are validated with `EFAULT`.
pub(super) fn sys_sendmmsg(fd: u64, msgvec: u64, vlen: u64, flags: u64) -> i64 {
    if let Err(errno) = send_flags(flags) {
        return errno.as_i64();
    }
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let requested = (vlen as u32) as usize;
    let count = requested.min(super::MAX_IOV_COUNT as usize);
    if count == 0 {
        return 0;
    }
    let mut sent = 0usize;
    let mut last_error = 0i64;
    for index in 0..count {
        let entry = match u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(MMSGHDR_SIZE as u64))
            .and_then(|offset| msgvec.checked_add(offset))
        {
            Some(entry) => entry,
            None => {
                last_error = Errno::EFAULT.as_i64();
                break;
            }
        };
        let result = sendmsg_with_socket(socket.as_ref(), entry);
        if result < 0 {
            last_error = result;
            break;
        }
        let length = match u32::try_from(result) {
            Ok(length) => length,
            Err(_) => {
                last_error = Errno::EOVERFLOW.as_i64();
                break;
            }
        };
        let Some(msg_len_ptr) = entry.checked_add(MMSGHDR_MSG_LEN) else {
            last_error = Errno::EFAULT.as_i64();
            break;
        };
        if write_user::<u32>(msg_len_ptr, length) != 0 {
            last_error = Errno::EFAULT.as_i64();
            break;
        }
        sent += 1;
    }
    if sent > 0 {
        match i64::try_from(sent) {
            Ok(sent) => sent,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        }
    } else {
        last_error
    }
}

/// Copy one received buffer into the user iovecs.
fn scatter_iovecs(iov_ptr: u64, count: usize, data: &[u8]) -> Result<usize, Errno> {
    let mut copied = 0usize;
    for index in 0..count {
        if copied >= data.len() {
            break;
        }
        let (base, len) = super::io::read_iovec(iov_ptr, index as u64)?;
        let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
        let chunk = (data.len() - copied).min(len);
        if chunk == 0 {
            continue;
        }
        let destination = user_slice_mut(base, chunk).ok_or(Errno::EFAULT)?;
        destination.copy_from_slice(&data[copied..copied + chunk]);
        copied += chunk;
    }
    Ok(copied)
}

/// Write the optional `sockaddr_un` source address into a `recvmsg` header.
fn store_recvmsg_unix_name(
    msg: u64,
    name_ptr: u64,
    name_len: u32,
    source: Option<&UnixAddr>,
) -> Result<(), Errno> {
    if name_ptr == 0 {
        return Ok(());
    }
    if name_len < 2 {
        if write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
            return Err(Errno::EFAULT);
        }
        return Ok(());
    }
    let (bytes, actual) = unix::encode_addr(source);
    let capacity = name_len as usize;
    let written = actual.min(capacity).min(unix::SOCKADDR_UN_LEN);
    let destination = user_slice_mut(name_ptr, written).ok_or(Errno::EFAULT)?;
    destination.copy_from_slice(&bytes[..written]);
    if write_user(msg + MSGHDR_NAMELEN, written as u32) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Write the optional `sockaddr_in` source address into a `recvmsg` header.
fn store_recvmsg_inet_name(
    msg: u64,
    name_ptr: u64,
    name_len: u32,
    ip: Ipv4Addr,
    port: u16,
) -> Result<(), Errno> {
    if name_ptr == 0 {
        return Ok(());
    }
    if name_len < SOCKADDR_IN_SIZE as u32 {
        if write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
            return Err(Errno::EFAULT);
        }
        return Ok(());
    }
    let bytes = encode_sockaddr(ip, port);
    let destination = user_slice_mut(name_ptr, SOCKADDR_IN_LEN).ok_or(Errno::EFAULT)?;
    destination.copy_from_slice(&bytes);
    if write_user(msg + MSGHDR_NAMELEN, SOCKADDR_IN_SIZE as u32) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// Ancillary-data state for one `recvmsg(2)` control buffer.
struct RecvmsgControl<'a> {
    msg: u64,
    control_ptr: u64,
    control_len: u64,
    creds: Option<Ucred>,
    timestamp_state: TimestampState,
    rights: &'a [kernel_net::unix::UnixRights],
    cloexec: bool,
    base_flags: u32,
    pktinfo_group: Option<u32>,
}

/// Emit the enabled ancillary cmsgs (credentials, timestamps and received
/// `SCM_RIGHTS`) into the validated control buffer and update
/// `msg_controllen`/`msg_flags`.
///
/// Only the descriptors that fit completely in the remaining control buffer
/// are installed; the rest are closed and `MSG_CTRUNC` is set. `cloexec`
/// comes from `MSG_CMSG_CLOEXEC`.
fn write_recvmsg_control(control_msg: RecvmsgControl<'_>) -> Result<(), Errno> {
    let RecvmsgControl {
        msg,
        control_ptr,
        control_len,
        creds,
        timestamp_state,
        rights,
        cloexec,
        base_flags,
        pktinfo_group,
    } = control_msg;
    let mut empty_control: [u8; 0] = [];
    let control: &mut [u8] = if control_ptr != 0 && control_len >= cmsg::CMSG_HDR_LEN as u64 {
        let len = usize::try_from(control_len).map_err(|_| Errno::EINVAL)?;
        user_slice_mut(control_ptr, len).ok_or(Errno::EFAULT)?
    } else {
        &mut empty_control
    };
    let mut writer = cmsg::ControlWriter::new(control);
    if let Some(creds) = creds {
        writer.put_credentials(creds);
    }
    let need_flags =
        crate::net::SOF_TIMESTAMPING_RX_SOFTWARE | crate::net::SOF_TIMESTAMPING_SOFTWARE;
    if timestamp_state.enabled || timestamp_state.timestamping_flags & need_flags == need_flags {
        append_timestamp_cmsgs(&mut writer, timestamp_state, receive_timestamp_now());
    }
    if let Some(group) = pktinfo_group {
        writer.put(
            cmsg::SOL_NETLINK,
            cmsg::NETLINK_PKTINFO,
            &group.to_ne_bytes(),
        );
    }
    if !rights.is_empty() {
        let remaining = writer.remaining();
        let max_fds = if remaining > cmsg::CMSG_HDR_LEN {
            (remaining - cmsg::CMSG_HDR_LEN) / core::mem::size_of::<i32>()
        } else {
            0
        };
        let (installed, truncated) = deliver_rights(slot(), rights, max_fds, cloexec);
        if !installed.is_empty() {
            writer.put_rights(&installed);
        }
        if truncated {
            writer.mark_truncated();
        }
    }
    let mut flags = base_flags;
    if writer.truncated() {
        flags |= MSG_CTRUNC;
    }
    if write_user(msg + MSGHDR_CONTROLLEN, writer.written() as u64) != 0 {
        return Err(Errno::EFAULT);
    }
    if write_user(msg + MSGHDR_FLAGS, flags) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// `recvmsg(2)` for netlink, AF_UNIX, UDP and TCP sockets.
///
/// Copies one datagram or stream read into the iovecs, writes the available
/// source address and fills the validated control buffer with the enabled
/// `SCM_CREDENTIALS` (netlink with `SO_PASSCRED`, AF_UNIX with `SO_PASSCRED`)
/// and receive timestamp cmsgs (`SO_TIMESTAMP`, `SO_TIMESTAMPNS`,
/// `SO_TIMESTAMPING` and their `_NEW` variants). Truncated payload data sets
/// `MSG_TRUNC`; a short control buffer sets `MSG_CTRUNC`. Non-blocking sockets
/// return `EAGAIN` on an empty queue.
pub(super) fn sys_recvmsg(fd: u64, msg: u64, flags: u64) -> i64 {
    let (nonblock, peek) = match recv_flags(flags) {
        Ok(flags) => flags,
        Err(errno) => return errno.as_i64(),
    };
    let trunc_flag = flags & u64::from(MSG_TRUNC) != 0;
    let socket = match socket_for(fd) {
        Ok(socket) => socket,
        Err(errno) => return errno.as_i64(),
    };
    let header = match read_msghdr(msg) {
        Ok(header) => header,
        Err(errno) => return errno.as_i64(),
    };
    let name_ptr = header.name_ptr;
    let name_len = header.name_len;
    let control_ptr = header.control_ptr;
    let control_len = header.control_len;
    let count = match super::io::iovec_count(header.iov_len) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = super::io::validate_iovecs(header.iov_ptr, count, true) {
        return errno.as_i64();
    }
    if let Err(errno) = validate_recv_control(control_ptr, control_len) {
        return errno.as_i64();
    }
    let mut total = 0usize;
    let mut first_iovec: Option<(u64, usize)> = None;
    for index in 0..count {
        let (base, len) = match super::io::read_iovec(header.iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        if index == 0 {
            first_iovec = Some((base, len));
        }
        total = match total.checked_add(len) {
            Some(total) => total,
            None => return Errno::EINVAL.as_i64(),
        };
    }
    let total = total.min(RECVMSG_MAX_BYTES);
    if total == 0 && !matches!(&*socket, NetSocket::Unix(_) | NetSocket::Netlink(_)) {
        return 0;
    }

    let copied = match &*socket {
        NetSocket::Netlink(netlink) => {
            if name_ptr != 0
                && name_len >= SOCKADDR_NL_SIZE as u32
                && user_slice_mut(name_ptr, SOCKADDR_NL_LEN).is_none()
            {
                return Errno::EFAULT.as_i64();
            }
            let mut buffer = alloc::vec![0u8; total];
            let received = if peek {
                netlink.peek_message(&mut buffer)
            } else {
                netlink.recv_message(&mut buffer)
            };
            let received = match received {
                Ok(received) => received,
                Err(KernelError::WouldBlock) if nonblock || netlink.nonblock() => {
                    return Errno::EAGAIN.as_i64();
                }
                Err(KernelError::WouldBlock) => return Errno::EAGAIN.as_i64(),
                Err(error) => return error.as_errno().as_i64(),
            };
            let copied = match scatter_iovecs(header.iov_ptr, count, &buffer[..received.len]) {
                Ok(copied) => copied,
                Err(errno) => return errno.as_i64(),
            };
            if name_ptr != 0 {
                if name_len >= SOCKADDR_NL_SIZE as u32 {
                    let bytes =
                        netlink::encode_sockaddr_nl(received.source_pid, received.source_groups);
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
            let creds = netlink.passcred().then_some(received.creds);
            let base_flags = if received.truncated { MSG_TRUNC } else { 0 };
            let pktinfo_group = netlink.pktinfo().then_some(received.source_groups);
            if let Err(errno) = write_recvmsg_control(RecvmsgControl {
                msg,
                control_ptr,
                control_len,
                creds,
                timestamp_state: netlink.timestamp_state(),
                rights: &[],
                cloexec: false,
                base_flags,
                pktinfo_group,
            }) {
                return errno.as_i64();
            }
            if trunc_flag {
                received.datagram_len
            } else {
                copied
            }
        }
        NetSocket::Unix(unix) => {
            if peek {
                return Errno::EINVAL.as_i64();
            }
            let mut buffer = alloc::vec![0u8; total];
            let received = match unix.recv_with_metadata(&mut buffer) {
                Ok(Some(value)) => value,
                Ok(None) => return Errno::EAGAIN.as_i64(),
                Err(KernelError::WouldBlock) => return Errno::EAGAIN.as_i64(),
                Err(error) => return error.as_errno().as_i64(),
            };
            let copied = match scatter_iovecs(header.iov_ptr, count, &buffer[..received.len]) {
                Ok(copied) => copied,
                Err(errno) => return errno.as_i64(),
            };
            if let Err(errno) =
                store_recvmsg_unix_name(msg, name_ptr, name_len, received.source.as_ref())
            {
                return errno.as_i64();
            }
            let creds = unix.passcred().then_some(received.creds);
            let base_flags = if received.truncated { MSG_TRUNC } else { 0 };
            let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
            if let Err(errno) = write_recvmsg_control(RecvmsgControl {
                msg,
                control_ptr,
                control_len,
                creds,
                timestamp_state: unix.timestamp_state(),
                rights: &received.rights,
                cloexec,
                base_flags,
                pktinfo_group: None,
            }) {
                return errno.as_i64();
            }
            copied
        }
        NetSocket::Udp(udp) => {
            if peek {
                return Errno::EINVAL.as_i64();
            }
            let mut buffer = alloc::vec![0u8; total];
            let received = if nonblock {
                udp.recv_from_nonblock(&mut buffer)
            } else {
                udp.recv_from(&mut buffer)
            };
            let (source_ip, source_port, read) = match received {
                Ok(Some(value)) => value,
                Ok(None) => return Errno::EAGAIN.as_i64(),
                Err(KernelError::WouldBlock) => return Errno::EAGAIN.as_i64(),
                Err(error) => return error.as_errno().as_i64(),
            };
            let copied = match scatter_iovecs(header.iov_ptr, count, &buffer[..read]) {
                Ok(copied) => copied,
                Err(errno) => return errno.as_i64(),
            };
            if let Err(errno) =
                store_recvmsg_inet_name(msg, name_ptr, name_len, source_ip, source_port)
            {
                return errno.as_i64();
            }
            if let Err(errno) = write_recvmsg_control(RecvmsgControl {
                msg,
                control_ptr,
                control_len,
                creds: None,
                timestamp_state: udp.timestamp_state(),
                rights: &[],
                cloexec: false,
                base_flags: 0,
                pktinfo_group: None,
            }) {
                return errno.as_i64();
            }
            copied
        }
        NetSocket::Icmp(icmp) => {
            if peek {
                return Errno::EINVAL.as_i64();
            }
            let mut buffer = alloc::vec![0u8; total];
            match icmp.recv_from_detail(&mut buffer) {
                Ok(Some((source_ip, copied, full_len))) => {
                    let copied = match scatter_iovecs(header.iov_ptr, count, &buffer[..copied]) {
                        Ok(copied) => copied,
                        Err(errno) => return errno.as_i64(),
                    };
                    if let Err(errno) =
                        store_recvmsg_inet_name(msg, name_ptr, name_len, source_ip, 0)
                    {
                        return errno.as_i64();
                    }
                    let base_flags = if copied < full_len { MSG_TRUNC } else { 0 };
                    if let Err(errno) = write_recvmsg_control(RecvmsgControl {
                        msg,
                        control_ptr,
                        control_len,
                        creds: None,
                        timestamp_state: icmp.timestamp_state(),
                        rights: &[],
                        cloexec: false,
                        base_flags,
                        pktinfo_group: None,
                    }) {
                        return errno.as_i64();
                    }
                    if trunc_flag { full_len } else { copied }
                }
                Ok(None) => {
                    let nonblocking = nonblock || icmp.nonblock();
                    if nonblocking {
                        return Errno::EAGAIN.as_i64();
                    }
                    let Some((base, len)) = first_iovec else {
                        return Errno::EAGAIN.as_i64();
                    };
                    if count != 1 {
                        return Errno::EAGAIN.as_i64();
                    }
                    let block_len = len.min(RECVMSG_MAX_BYTES) as u64;
                    if control_ptr != 0 && write_user(msg + MSGHDR_CONTROLLEN, 0u64) != 0 {
                        return Errno::EFAULT.as_i64();
                    }
                    if write_user(msg + MSGHDR_FLAGS, 0u32) != 0 {
                        return Errno::EFAULT.as_i64();
                    }
                    let from = if name_ptr != 0 && name_len >= SOCKADDR_IN_SIZE as u32 {
                        Some((name_ptr, msg + MSGHDR_NAMELEN))
                    } else {
                        if name_ptr != 0 && write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
                            return Errno::EFAULT.as_i64();
                        }
                        None
                    };
                    return match crate::process::block_on_net_read(
                        alloc::sync::Arc::clone(&socket),
                        base,
                        block_len,
                        from,
                    ) {
                        Ok(()) => 0,
                        Err(error) => error.as_errno().as_i64(),
                    };
                }
                Err(error) => return error.as_errno().as_i64(),
            }
        }
        NetSocket::Tcp(tcp) => {
            let mut buffer = alloc::vec![0u8; total];
            let result = match (peek, nonblock) {
                (true, true) => tcp.peek_nonblock(&mut buffer),
                (true, false) => tcp.peek(&mut buffer),
                (false, true) => tcp.read_nonblock(&mut buffer),
                (false, false) => tcp.read(&mut buffer),
            };
            let read = match result {
                Ok(read) => read,
                Err(KernelError::WouldBlock) => {
                    if nonblock || tcp.nonblock() || peek {
                        return Errno::EAGAIN.as_i64();
                    }
                    if count != 1 {
                        return Errno::EAGAIN.as_i64();
                    }
                    let Some((base, len)) = first_iovec else {
                        return Errno::EAGAIN.as_i64();
                    };
                    let block_len = len.min(RECVMSG_MAX_BYTES) as u64;
                    if control_ptr != 0 && write_user(msg + MSGHDR_CONTROLLEN, 0u64) != 0 {
                        return Errno::EFAULT.as_i64();
                    }
                    if write_user(msg + MSGHDR_FLAGS, 0u32) != 0 {
                        return Errno::EFAULT.as_i64();
                    }
                    if name_ptr != 0 && write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
                        return Errno::EFAULT.as_i64();
                    }
                    return match crate::process::block_on_net_read(
                        alloc::sync::Arc::clone(&socket),
                        base,
                        block_len,
                        None,
                    ) {
                        Ok(()) => 0,
                        Err(error) => error.as_errno().as_i64(),
                    };
                }
                Err(error) => return error.as_errno().as_i64(),
            };
            let copied = match scatter_iovecs(header.iov_ptr, count, &buffer[..read]) {
                Ok(copied) => copied,
                Err(errno) => return errno.as_i64(),
            };
            if name_ptr != 0 && write_user(msg + MSGHDR_NAMELEN, 0u32) != 0 {
                return Errno::EFAULT.as_i64();
            }
            if let Err(errno) = write_recvmsg_control(RecvmsgControl {
                msg,
                control_ptr,
                control_len,
                creds: None,
                timestamp_state: tcp.timestamp_state(),
                rights: &[],
                cloexec: false,
                base_flags: 0,
                pktinfo_group: None,
            }) {
                return errno.as_i64();
            }
            copied
        }
    };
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
        SOCK_SEQPACKET => UnixSocketType::Seqpacket,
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

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod seqpacket_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod mmsg_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod unterminated_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod rights_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod route_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod vector_tests;

#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod icmp_tests;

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
    const MSGHDR: usize = 512;
    const MSG_IOV: usize = 768;
    const MSG_CONTROL: usize = 832;
    const PAYLOAD: usize = 1536;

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

    fn put_u64(page: u64, offset: usize, value: u64) {
        put(page, offset, &value.to_ne_bytes());
    }

    fn get_u64(page: u64, offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes(page, offset, 8));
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
        put(page, MSGHDR, &[0u8; 56]);
        put_u64(page, MSGHDR, name_ptr);
        put_u32(page, MSGHDR + 8, name_len);
        put_u64(page, MSGHDR + 16, iov_ptr);
        put_u64(page, MSGHDR + 24, iov_len);
        put_u64(page, MSGHDR + 32, control_ptr);
        put_u64(page, MSGHDR + 40, control_len);
    }

    fn put_iovec(page: u64, index: usize, base: u64, len: u64) {
        put_u64(page, MSG_IOV + index * 16, base);
        put_u64(page, MSG_IOV + index * 16 + 8, len);
    }

    /// Write one `SCM_RIGHTS` cmsg starting at `offset`; returns its
    /// `cmsg_len` (16 + 4 * fds.len()).
    fn put_rights_cmsg(page: u64, offset: usize, fds: &[i32]) -> usize {
        let length = 16 + fds.len() * 4;
        let aligned = (length + 7) & !7;
        put(page, offset, &alloc::vec![0u8; aligned + 8]);
        put(page, offset, &length.to_ne_bytes());
        put(page, offset + 8, &1i32.to_ne_bytes());
        put(page, offset + 12, &1i32.to_ne_bytes());
        for (index, fd) in fds.iter().enumerate() {
            put(page, offset + 16 + index * 4, &fd.to_ne_bytes());
        }
        length
    }

    fn sendmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
        dispatch(nr::SENDMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
    }

    fn recvmsg_page(fd: u64, page: u64, flags: u64) -> i64 {
        dispatch(nr::RECVMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
    }

    fn setsockopt_i32(page: u64, fd: u64, option: u64, value: i32) -> i64 {
        put(page, DATA, &value.to_ne_bytes());
        dispatch(
            nr::SETSOCKOPT,
            fd,
            SOL_SOCKET,
            option,
            page + DATA as u64,
            4,
            0,
        )
    }

    fn getsockopt_i32(page: u64, fd: u64, option: u64) -> (i64, i32, u32) {
        put_u32(page, ADDRLEN, 4);
        let result = dispatch(
            nr::GETSOCKOPT,
            fd,
            SOL_SOCKET,
            option,
            page + DATA as u64,
            page + ADDRLEN as u64,
            0,
        );
        (result, get_i32(page, DATA), get_u32(page, ADDRLEN))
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
    fn inet_sockets_store_and_update_nonblock() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let _page = setup();
        let nonblock = kernel_abi::flags::OpenFlags::NONBLOCK.bits();
        let tcp = dispatch(
            nr::SOCKET,
            AF_INET as u64,
            SOCK_STREAM | SOCK_NONBLOCK,
            0,
            0,
            0,
            0,
        );
        assert!(tcp >= 3, "tcp fd = {tcp}");
        let tcp = tcp as u64;
        assert_eq!(fd_status_flags(0, tcp).unwrap() & nonblock, nonblock);
        assert!(crate::fd::fd_socket(0, tcp).unwrap().nonblock());
        assert_eq!(dispatch(nr::FCNTL, tcp, 4, 0, 0, 0, 0), 0);
        assert_eq!(fd_status_flags(0, tcp).unwrap() & nonblock, 0);
        assert!(!crate::fd::fd_socket(0, tcp).unwrap().nonblock());
        fd_close(0, tcp).unwrap();

        let udp = dispatch(
            nr::SOCKET,
            AF_INET as u64,
            SOCK_DGRAM | SOCK_NONBLOCK,
            0,
            0,
            0,
            0,
        );
        assert!(udp >= 3, "udp fd = {udp}");
        let udp = udp as u64;
        assert_eq!(fd_status_flags(0, udp).unwrap() & nonblock, nonblock);
        assert!(crate::fd::fd_socket(0, udp).unwrap().nonblock());
        fd_close(0, udp).unwrap();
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
            dispatch(nr::SOCKETPAIR, 1, 6, 0, page, 0, 0),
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
    fn unix_sockaddr_accepts_unterminated_and_rejects_bad_lengths() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let socket = new_socket(SOCK_STREAM);

        // 108 non-NUL pathname bytes use the full sun_path (Linux accept).
        let mut long = [b'a'; unix::SOCKADDR_UN_LEN];
        long[0..2].copy_from_slice(&unix::AF_UNIX.to_ne_bytes());
        put(page, SOCKADDR, &long);
        assert_eq!(
            dispatch(nr::BIND, socket, page + SOCKADDR as u64, 110, 0, 0, 0),
            0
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
    #[test]
    fn unix_sendmsg_dgram_notify_pathname_abstract_and_errors() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let _ = crate::vfs::mkdir("/run/systemd", kernel_abi::types::Mode::new(0o755));
        put(page, PAYLOAD, b"READY=1");
        put_iovec(page, 0, page + PAYLOAD as u64, 7);

        // sd_notify style sendmsg to a pathname datagram socket.
        let path = b"/run/systemd/notify";
        let (address, length) = unix_address(page, SOCKADDR, path, false);
        let server = new_socket(SOCK_DGRAM);
        assert_eq!(
            dispatch(nr::BIND, server, address, length as u64, 0, 0, 0),
            0
        );
        let client = new_socket(SOCK_DGRAM);
        put_msghdr(
            page,
            page + SOCKADDR as u64,
            length,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(client, page, 0), 7);
        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 32);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(recvmsg_page(server, page, super::MSG_DONTWAIT), 7);
        assert_eq!(bytes(page, PAYLOAD + 128, 7), b"READY=1");
        assert_eq!(get_u32(page, MSGHDR + 40), 0);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);

        // Abstract namespace destination.
        let abstract_name = b"systemd-notify-abstract";
        let (abstract_addr, abstract_len) = unix_address(page, SOCKADDR2, abstract_name, true);
        let server2 = new_socket(SOCK_DGRAM);
        assert_eq!(
            dispatch(
                nr::BIND,
                server2,
                abstract_addr,
                abstract_len as u64,
                0,
                0,
                0
            ),
            0
        );
        let client2 = new_socket(SOCK_DGRAM);
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            abstract_len,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(client2, page, 0), 7);
        put_iovec(page, 0, page + (PAYLOAD + 160) as u64, 32);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(recvmsg_page(server2, page, super::MSG_DONTWAIT), 7);
        assert_eq!(bytes(page, PAYLOAD + 160, 7), b"READY=1");

        // Connected datagram uses the peer when msg_name is absent.
        let connected_path = b"/run/x-kernel-notify-connected.sock";
        let (connected_addr, connected_len) = unix_address(page, SOCKADDR, connected_path, false);
        let server3 = new_socket(SOCK_DGRAM);
        assert_eq!(
            dispatch(
                nr::BIND,
                server3,
                connected_addr,
                connected_len as u64,
                0,
                0,
                0
            ),
            0
        );
        let client3 = new_socket(SOCK_DGRAM);
        assert_eq!(
            dispatch(
                nr::CONNECT,
                client3,
                connected_addr,
                connected_len as u64,
                0,
                0,
                0
            ),
            0
        );
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(client3, page, 0), 7);
        put_iovec(page, 0, page + (PAYLOAD + 192) as u64, 32);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(recvmsg_page(server3, page, super::MSG_DONTWAIT), 7);
        assert_eq!(bytes(page, PAYLOAD + 192, 7), b"READY=1");

        // Error paths: missing destination, missing names, stream state and
        // malformed pointers/addresses.
        let lone = new_socket(SOCK_DGRAM);
        put_iovec(page, 0, page + PAYLOAD as u64, 7);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(lone, page, 0), Errno::EDESTADDRREQ.as_i64());

        let (_, missing_len) = unix_address(page, SOCKADDR, b"/run/missing-notify.sock", false);
        put_msghdr(
            page,
            page + SOCKADDR as u64,
            missing_len,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(lone, page, 0), Errno::ENOENT.as_i64());

        let (_, missing_abs_len) = unix_address(page, SOCKADDR2, b"missing-abstract", true);
        put_msghdr(
            page,
            page + SOCKADDR2 as u64,
            missing_abs_len,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(lone, page, 0), Errno::ECONNREFUSED.as_i64());

        let stream = new_socket(SOCK_STREAM);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(stream, page, 0), Errno::ENOTCONN.as_i64());

        put_msghdr(page, 0, 20, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(lone, page, 0), Errno::EFAULT.as_i64());
        put_msghdr(
            page,
            page + SOCKADDR as u64,
            2,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(lone, page, 0), Errno::EINVAL.as_i64());
        let ipv4 = encode_sockaddr(Ipv4Addr::LOOPBACK, 80);
        put(page, SOCKADDR, &ipv4);
        put_msghdr(
            page,
            page + SOCKADDR as u64,
            ipv4.len() as u32,
            page + MSG_IOV as u64,
            1,
            0,
            0,
        );
        assert_eq!(sendmsg_page(lone, page, 0), Errno::EINVAL.as_i64());

        for fd in [
            client, client2, client3, lone, stream, server, server2, server3,
        ] {
            fd_close(0, fd).unwrap();
        }
        cleanup();
    }

    #[test]
    fn unix_sendmsg_stream_attaches_rights_to_first_byte() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let first = get_i32(page, 3000) as u64;
        let second = get_i32(page, 3004) as u64;

        let (read_end, write_end) = crate::fd::fd_pipe(0, false, false).unwrap();
        put(page, PAYLOAD, b"ab");
        put_iovec(page, 0, page + PAYLOAD as u64, 2);
        let cmsg_len = put_rights_cmsg(page, MSG_CONTROL, &[read_end as i32]);
        assert_eq!(cmsg_len, 20);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), 2);
        fd_close(0, read_end).unwrap();

        // A one-byte read receives the ancillary fd with the first byte only.
        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 1);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(second, page, super::MSG_DONTWAIT), 1);
        assert_eq!(bytes(page, PAYLOAD + 128, 1), b"a");
        assert_eq!(get_u32(page, MSGHDR + 40), 24);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);
        assert_eq!(get_u64(page, MSG_CONTROL), 20);
        assert_eq!(get_i32(page, MSG_CONTROL + 8), 1);
        assert_eq!(get_i32(page, MSG_CONTROL + 12), 1);
        let received_fd = get_i32(page, MSG_CONTROL + 16) as u64;
        assert!(received_fd >= 3);
        assert!(!fd_get_cloexec(0, received_fd).unwrap());

        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 1);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(recvmsg_page(second, page, super::MSG_DONTWAIT), 1);
        assert_eq!(bytes(page, PAYLOAD + 128, 1), b"b");
        assert_eq!(get_u32(page, MSGHDR + 40), 0);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);

        assert_eq!(fd_write(0, write_end, b"stream").unwrap(), 6);
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(0, received_fd, &mut buffer).unwrap(), 6);
        assert_eq!(&buffer[..6], b"stream");
        fd_close(0, write_end).unwrap();
        assert_eq!(fd_read(0, received_fd, &mut buffer).unwrap(), 0);
        fd_close(0, received_fd).unwrap();
        fd_close(0, first).unwrap();
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn unix_sendmsg_scm_rights_dgram_cloexec_truncation_and_malformed() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 2, 0, sv, 0, 0), 0);
        let first = get_i32(page, 3000) as u64;
        let second = get_i32(page, 3004) as u64;

        // File descriptor kept alive across a sharing dup; MSG_CMSG_CLOEXEC
        // marks only the installed descriptor.
        let file = crate::fd::fd_memfd_alloc(0, false, false).unwrap();
        assert_eq!(fd_write(0, file, b"file-data").unwrap(), 9);
        put(page, PAYLOAD, b"fd");
        put_iovec(page, 0, page + PAYLOAD as u64, 2);
        put_rights_cmsg(page, MSG_CONTROL, &[file as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), 2);
        fd_close(0, file).unwrap();

        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 16);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_page(
                second,
                page,
                super::MSG_DONTWAIT | 0x4000_0000, // MSG_CMSG_CLOEXEC
            ),
            2
        );
        assert_eq!(get_u32(page, MSGHDR + 40), 24);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);
        let received = get_i32(page, MSG_CONTROL + 16) as u64;
        assert!(fd_get_cloexec(0, received).unwrap());
        let mut readback = [0u8; 16];
        assert_eq!(
            crate::fd::fd_pread(0, received, &mut readback, 0).unwrap(),
            9
        );
        assert_eq!(&readback[..9], b"file-data");
        fd_close(0, received).unwrap();

        // Rejecting the second fd because the control buffer is short must
        // drop that shared reference too: the delivered read end sees EOF.
        let (read_end, write_end) = crate::fd::fd_pipe(0, false, false).unwrap();
        put(page, PAYLOAD, b"x");
        put_iovec(page, 0, page + PAYLOAD as u64, 1);
        put_rights_cmsg(page, MSG_CONTROL, &[read_end as i32, write_end as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), 1);
        fd_close(0, read_end).unwrap();
        fd_close(0, write_end).unwrap();

        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 4);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            20,
        );
        assert_eq!(recvmsg_page(second, page, super::MSG_DONTWAIT), 1);
        assert_ne!(get_u32(page, MSGHDR + 48) & super::MSG_CTRUNC, 0);
        assert_eq!(get_u32(page, MSGHDR + 40), 20);
        assert_eq!(get_u64(page, MSG_CONTROL), 20);
        let only_read = get_i32(page, MSG_CONTROL + 16) as u64;
        let mut buffer = [0u8; 4];
        assert_eq!(fd_read(0, only_read, &mut buffer).unwrap(), 0);
        fd_close(0, only_read).unwrap();

        // A control buffer below sizeof(cmsghdr) receives no fd and closes
        // the undelivered read end, so the surviving writer gets EPIPE.
        let (read_end, write_end) = crate::fd::fd_pipe(0, false, false).unwrap();
        put(page, PAYLOAD, b"y");
        put_iovec(page, 0, page + PAYLOAD as u64, 1);
        put_rights_cmsg(page, MSG_CONTROL, &[read_end as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), 1);
        fd_close(0, read_end).unwrap();
        put_iovec(page, 0, page + (PAYLOAD + 128) as u64, 4);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            8,
        );
        assert_eq!(recvmsg_page(second, page, super::MSG_DONTWAIT), 1);
        assert_ne!(get_u32(page, MSGHDR + 48) & super::MSG_CTRUNC, 0);
        assert_eq!(get_u32(page, MSGHDR + 40), 0);
        assert_eq!(
            fd_write(0, write_end, b"z").unwrap_err(),
            KernelError::Abi(Errno::EPIPE)
        );
        fd_close(0, write_end).unwrap();

        // Malformed SCM_RIGHTS payloads and invalid descriptors are send errors.
        put(page, PAYLOAD, b"m");
        put_iovec(page, 0, page + PAYLOAD as u64, 1);
        put(page, MSG_CONTROL, &[0u8; 32]);
        put(page, MSG_CONTROL, &16usize.to_ne_bytes());
        put(page, MSG_CONTROL + 8, &1i32.to_ne_bytes());
        put(page, MSG_CONTROL + 12, &1i32.to_ne_bytes());
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            16,
        );
        assert_eq!(sendmsg_page(first, page, 0), Errno::EINVAL.as_i64());
        put(page, MSG_CONTROL, &18usize.to_ne_bytes());
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), Errno::EINVAL.as_i64());
        put_rights_cmsg(page, MSG_CONTROL, &[-1]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), Errno::EBADF.as_i64());
        put_rights_cmsg(page, MSG_CONTROL, &[400]);
        assert_eq!(sendmsg_page(first, page, 0), Errno::EBADF.as_i64());

        // A destination lookup failure drops the freshly duplicated fd.
        let (read_end, write_end) = crate::fd::fd_pipe(0, false, false).unwrap();
        let (missing_addr, missing_len) =
            unix_address(page, SOCKADDR, b"/run/missing-rights.sock", false);
        put_rights_cmsg(page, MSG_CONTROL, &[read_end as i32]);
        put_msghdr(
            page,
            missing_addr,
            missing_len,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(first, page, 0), Errno::ENOENT.as_i64());
        fd_close(0, read_end).unwrap();
        assert_eq!(
            fd_write(0, write_end, b"q").unwrap_err(),
            KernelError::Abi(Errno::EPIPE)
        );
        fd_close(0, write_end).unwrap();

        fd_close(0, first).unwrap();
        fd_close(0, second).unwrap();
        cleanup();
    }

    #[test]
    fn unix_socket_buffers_force_passpidfd_and_peercred() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let socket = new_socket(SOCK_DGRAM);

        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_RCVBUF, 65_536),
            0
        );
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_RCVBUF),
            (0, 131_072, 4)
        );
        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_SNDBUF, 1_000),
            0
        );
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_SNDBUF),
            (0, 4_608, 4)
        );
        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_RCVBUF, i32::MAX),
            0
        );
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_RCVBUF),
            (0, 8 * 1024 * 1024, 4)
        );
        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_RCVBUFFORCE, i32::MAX),
            0
        );
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_RCVBUF),
            (0, (i32::MAX / 2) * 2, 4)
        );
        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_SNDBUFFORCE, 70_000),
            0
        );
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_SNDBUF),
            (0, 140_000, 4)
        );
        assert_eq!(
            setsockopt_i32(page, socket, crate::net::SO_RCVBUF, -1),
            Errno::EINVAL.as_i64()
        );

        assert_eq!(setsockopt_i32(page, socket, crate::net::SO_PASSPIDFD, 1), 0);
        assert_eq!(
            getsockopt_i32(page, socket, crate::net::SO_PASSPIDFD),
            (0, 1, 4)
        );

        // An unconnected AF_UNIX socket reports zero peer credentials.
        put_u32(page, ADDRLEN, 12);
        assert_eq!(
            dispatch(
                nr::GETSOCKOPT,
                socket,
                SOL_SOCKET,
                crate::net::SO_PEERCRED,
                page + DATA as u64,
                page + ADDRLEN as u64,
                0,
            ),
            0
        );
        assert_eq!(get_u32(page, ADDRLEN), 12);
        assert_eq!(get_i32(page, DATA), 0);
        assert_eq!(get_u32(page, DATA + 4), 0);
        assert_eq!(get_u32(page, DATA + 8), 0);

        // socketpair reports the peer creds supplied by the wrapper.
        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let first = get_i32(page, 3000) as u64;
        let second = get_i32(page, 3004) as u64;
        put_u32(page, ADDRLEN, 12);
        assert_eq!(
            dispatch(
                nr::GETSOCKOPT,
                first,
                SOL_SOCKET,
                crate::net::SO_PEERCRED,
                page + DATA as u64,
                page + ADDRLEN as u64,
                0,
            ),
            0
        );
        let expected = crate::net::current_ucred();
        assert_eq!(get_i32(page, DATA), expected.pid);
        assert_eq!(get_u32(page, DATA + 4), expected.uid);
        assert_eq!(get_u32(page, DATA + 8), expected.gid);

        // SO_PEERCRED is UNIX-only.
        let inet = dispatch(nr::SOCKET, 2, SOCK_DGRAM, 0, 0, 0, 0) as u64;
        put_u32(page, ADDRLEN, 12);
        assert_eq!(
            dispatch(
                nr::GETSOCKOPT,
                inet,
                SOL_SOCKET,
                crate::net::SO_PEERCRED,
                page + DATA as u64,
                page + ADDRLEN as u64,
                0,
            ),
            Errno::ENOPROTOOPT.as_i64()
        );

        for fd in [socket, first, second, inet] {
            fd_close(0, fd).unwrap();
        }
        cleanup();
    }
    #[test]
    fn unix_stream_two_request_response_cycles_same_connection() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let client = get_i32(page, 3000) as u64;
        let server = get_i32(page, 3004) as u64;
        put(page, PAYLOAD, b"req1\0");
        assert_eq!(
            dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 5, 0, 0, 0),
            5
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                server,
                page + (PAYLOAD + 128) as u64,
                64,
                MSG_DONTWAIT,
                0,
                0,
            ),
            5
        );
        assert_eq!(bytes(page, PAYLOAD + 128, 5), b"req1\0");
        put(page, PAYLOAD + 32, b"resp1\0");
        assert_eq!(
            dispatch(nr::SENDTO, server, page + (PAYLOAD + 32) as u64, 6, 0, 0, 0),
            6
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                client,
                page + (PAYLOAD + 160) as u64,
                64,
                MSG_DONTWAIT,
                0,
                0,
            ),
            6
        );
        assert_eq!(bytes(page, PAYLOAD + 160, 6), b"resp1\0");

        put(page, PAYLOAD, b"req2\0");
        assert_eq!(
            dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 5, 0, 0, 0),
            5
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                server,
                page + (PAYLOAD + 128) as u64,
                64,
                MSG_DONTWAIT,
                0,
                0,
            ),
            5
        );
        assert_eq!(bytes(page, PAYLOAD + 128, 5), b"req2\0");
        put(page, PAYLOAD + 32, b"resp2\0");
        assert_eq!(
            dispatch(nr::SENDTO, server, page + (PAYLOAD + 32) as u64, 6, 0, 0, 0),
            6
        );
        assert_eq!(
            dispatch(
                nr::RECVFROM,
                client,
                page + (PAYLOAD + 160) as u64,
                64,
                MSG_DONTWAIT,
                0,
                0,
            ),
            6
        );
        assert_eq!(bytes(page, PAYLOAD + 160, 6), b"resp2\0");
        fd_close(0, client).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }

    #[test]
    fn unix_stream_listener_accepts_two_sequential_connections() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let path = b"/run/x-kernel-two-connections.sock";
        let (addr, len) = unix_address(page, SOCKADDR, path, false);
        let listener = new_socket(SOCK_STREAM);
        assert_eq!(dispatch(nr::BIND, listener, addr, len as u64, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::LISTEN, listener, 8, 0, 0, 0, 0), 0);
        for round in 0..2 {
            let client = new_socket(SOCK_STREAM | SOCK_NONBLOCK);
            assert_eq!(dispatch(nr::CONNECT, client, addr, len as u64, 0, 0, 0), 0);
            let server = dispatch(
                nr::ACCEPT4,
                listener,
                0,
                0,
                SOCK_NONBLOCK | SOCK_CLOEXEC,
                0,
                0,
            );
            assert!(server >= 0, "accept4 round {round}: {server}");
            let server = server as u64;
            put(page, PAYLOAD, b"hello\0");
            assert_eq!(
                dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 6, 0, 0, 0),
                6
            );
            assert_eq!(
                dispatch(
                    nr::RECVFROM,
                    server,
                    page + (PAYLOAD + 128) as u64,
                    64,
                    MSG_DONTWAIT,
                    0,
                    0,
                ),
                6
            );
            assert_eq!(bytes(page, PAYLOAD + 128, 6), b"hello\0");
            put(page, PAYLOAD + 32, b"world\0");
            assert_eq!(
                dispatch(nr::SENDTO, server, page + (PAYLOAD + 32) as u64, 6, 0, 0, 0),
                6
            );
            put(page, PAYLOAD + 64, b"x");
            assert_eq!(
                dispatch(
                    nr::RECVFROM,
                    client,
                    page + (PAYLOAD + 160) as u64,
                    64,
                    MSG_DONTWAIT,
                    0,
                    0,
                ),
                6
            );
            assert_eq!(bytes(page, PAYLOAD + 160, 6), b"world\0");
            fd_close(0, client).unwrap();
            fd_close(0, server).unwrap();
        }
        fd_close(0, listener).unwrap();
        cleanup();
    }
    #[test]
    fn cross_slot_stream_two_connections_and_close_wake() {
        use crate::fd::{fd_copy, fd_socket, fd_socket_install, fd_unix_socket_alloc};
        use crate::net::{NetSocket, UnixSocketType};
        use crate::process::test_support;
        use kernel_core::task::TaskState;

        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = test_support::TABLE_TEST_LOCK.lock();
        let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
        test_support::clear();
        crate::vfs::init().unwrap();
        fd_close_all(0);
        fd_init(0).unwrap();
        fd_close_all(1);
        fd_init(1).unwrap();
        fd_close_all(2);
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Running);
        test_support::install(2, 3, TaskState::Running);
        test_support::set_current(0);

        let listen_fd = fd_unix_socket_alloc(0, UnixSocketType::Stream, false, false).unwrap();
        let listener = fd_socket(0, listen_fd).unwrap();
        let addr = UnixAddr::Path(String::from("/run/x-kernel-cross-slot.sock"));
        let NetSocket::Unix(listener_unix) = &*listener else {
            unreachable!()
        };
        listener_unix.bind(addr.clone()).unwrap();
        listener_unix.listen(8).unwrap();
        fd_copy(0, 2).unwrap();

        for round in 0..2 {
            test_support::set_current(1);
            let client_fd = fd_unix_socket_alloc(1, UnixSocketType::Stream, true, true).unwrap();
            let client = fd_socket(1, client_fd).unwrap();
            let NetSocket::Unix(client_unix) = &*client else {
                unreachable!()
            };
            client_unix.connect(&addr).unwrap();
            drop(client);

            test_support::set_current(2);
            let listener2 = fd_socket(2, listen_fd).unwrap();
            let accepted = listener2.accept(true).unwrap().expect("pending connection");
            let server_fd = fd_socket_install(2, accepted.into_net_socket(), true).unwrap();

            // Worker blocks in poll; client writes; worker wakes and reads.
            test_support::install(2, 3, TaskState::Blocked);
            crate::process::set_pending(
                2,
                crate::process::Pending::Poll {
                    fds_ptr: 0,
                    nfds: 0,
                    deadline: None,
                },
            );
            assert_eq!(fd_write(1, client_fd, b"request1\0").unwrap(), 9);
            assert_eq!(
                test_support::state(2),
                Some(TaskState::Runnable),
                "request wake round {round}"
            );
            crate::process::clear_pending(2);
            test_support::install(2, 3, TaskState::Running);
            let mut buf = [0u8; 64];
            assert_eq!(fd_read(2, server_fd, &mut buf).unwrap(), 9);
            assert_eq!(&buf[..9], b"request1\0");

            // Client blocks; server replies; client wakes.
            test_support::install(1, 2, TaskState::Blocked);
            crate::process::set_pending(
                1,
                crate::process::Pending::Poll {
                    fds_ptr: 0,
                    nfds: 0,
                    deadline: None,
                },
            );
            assert_eq!(fd_write(2, server_fd, b"response1\0").unwrap(), 10);
            assert_eq!(
                test_support::state(1),
                Some(TaskState::Runnable),
                "reply wake round {round}"
            );
            crate::process::clear_pending(1);
            test_support::install(1, 2, TaskState::Running);
            let mut buf2 = [0u8; 64];
            assert_eq!(fd_read(1, client_fd, &mut buf2).unwrap(), 10);
            assert_eq!(&buf2[..10], b"response1\0");

            // Server blocks on poll referencing server_fd implicitly; closing the
            // client must wake it.
            test_support::install(2, 3, TaskState::Blocked);
            crate::process::set_pending(
                2,
                crate::process::Pending::Poll {
                    fds_ptr: 0,
                    nfds: 0,
                    deadline: None,
                },
            );
            fd_close(1, client_fd).unwrap();
            assert_eq!(
                test_support::state(2),
                Some(TaskState::Runnable),
                "close wake round {round}"
            );
            crate::process::clear_pending(2);
            test_support::install(2, 3, TaskState::Running);
            assert_eq!(fd_read(2, server_fd, &mut buf).unwrap(), 0);
            fd_close(2, server_fd).unwrap();
            test_support::install(2, 3, TaskState::Running);
        }
        fd_close_all(0);
        fd_close_all(1);
        fd_close_all(2);
        test_support::clear();
        fd_init(0).unwrap();
    }
    #[test]
    fn unix_stream_two_cycles_recvmsg_rights_partial_and_poll_readiness() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page + 3000;
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1 | SOCK_NONBLOCK, 0, sv, 0, 0),
            0
        );
        let client = get_i32(page, 3000) as u64;
        let server = get_i32(page, 3004) as u64;
        let req1 = b"{\"m\":\"clock\"}\0";
        let resp1 = b"{\"r\":\"clock\"}\0";
        let req2 = b"{\"m\":\"tty\"}\0";
        let resp2 = b"{\"r\":\"tty\"}\0";

        let (r1, w1) = crate::fd::fd_pipe(0, false, false).unwrap();
        // Request 1 with rights, partial recvmsg of the first 4 bytes.
        put(page, PAYLOAD, req1);
        put_iovec(page, 0, page + PAYLOAD as u64, req1.len() as u64);
        put_rights_cmsg(page, MSG_CONTROL, &[r1 as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(client, page, 0), req1.len() as i64);
        fd_close(0, r1).unwrap();
        assert_eq!(fd_poll(0, server, POLLIN), POLLIN);

        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 4);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(server, page, MSG_DONTWAIT), 4);
        assert_eq!(bytes(page, PAYLOAD + 512, 4), &req1[..4]);
        assert_eq!(get_u32(page, MSGHDR + 40), 24);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);
        let got_r1 = get_i32(page, MSG_CONTROL + 16) as u64;
        assert_eq!(fd_write(0, w1, b"ok").unwrap(), 2);
        let mut tmp = [0u8; 2];
        assert_eq!(fd_read(0, got_r1, &mut tmp).unwrap(), 2);
        assert_eq!(&tmp, b"ok");
        fd_close(0, got_r1).unwrap();
        fd_close(0, w1).unwrap();

        // Remaining bytes of request 1 arrive without rights.
        put_iovec(
            page,
            0,
            page + (PAYLOAD + 512) as u64,
            (req1.len() - 4) as u64,
        );
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_page(server, page, MSG_DONTWAIT),
            (req1.len() - 4) as i64
        );
        assert_eq!(bytes(page, PAYLOAD + 512, req1.len() - 4), &req1[4..]);
        assert_eq!(get_u32(page, MSGHDR + 40), 0);
        assert_eq!(get_u32(page, MSGHDR + 48), 0);

        // Response 1 with rights, partial recvmsg of 3 bytes on the client.
        let (r2, w2) = crate::fd::fd_pipe(0, false, false).unwrap();
        put(page, PAYLOAD, resp1);
        put_iovec(page, 0, page + PAYLOAD as u64, resp1.len() as u64);
        put_rights_cmsg(page, MSG_CONTROL, &[r2 as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(server, page, 0), resp1.len() as i64);
        fd_close(0, r2).unwrap();
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 3);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(client, page, MSG_DONTWAIT), 3);
        assert_eq!(bytes(page, PAYLOAD + 512, 3), &resp1[..3]);
        let got_r2 = get_i32(page, MSG_CONTROL + 16) as u64;
        assert_eq!(fd_write(0, w2, b"hi").unwrap(), 2);
        let mut tmp = [0u8; 2];
        assert_eq!(fd_read(0, got_r2, &mut tmp).unwrap(), 2);
        assert_eq!(&tmp, b"hi");
        fd_close(0, got_r2).unwrap();
        fd_close(0, w2).unwrap();
        put_iovec(
            page,
            0,
            page + (PAYLOAD + 512) as u64,
            (resp1.len() - 3) as u64,
        );
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_page(client, page, MSG_DONTWAIT),
            (resp1.len() - 3) as i64
        );
        assert_eq!(bytes(page, PAYLOAD + 512, resp1.len() - 3), &resp1[3..]);
        assert_eq!(get_u32(page, MSGHDR + 40), 0);

        // Request 2 on the same connection, without rights.
        put(page, PAYLOAD, req2);
        put_iovec(page, 0, page + PAYLOAD as u64, req2.len() as u64);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(client, page, 0), req2.len() as i64);
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, req2.len() as u64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(server, page, MSG_DONTWAIT), req2.len() as i64);
        assert_eq!(bytes(page, PAYLOAD + 512, req2.len()), req2);
        assert_eq!(get_u32(page, MSGHDR + 40), 0);

        // Response 2 with rights, full recvmsg, MSG_CMSG_CLOEXEC.
        let (r3, w3) = crate::fd::fd_pipe(0, false, false).unwrap();
        put(page, PAYLOAD, resp2);
        put_iovec(page, 0, page + PAYLOAD as u64, resp2.len() as u64);
        put_rights_cmsg(page, MSG_CONTROL, &[r3 as i32]);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            24,
        );
        assert_eq!(sendmsg_page(server, page, 0), resp2.len() as i64);
        fd_close(0, r3).unwrap();
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, resp2.len() as u64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(
            recvmsg_page(client, page, MSG_DONTWAIT | 0x4000_0000),
            resp2.len() as i64
        );
        assert_eq!(bytes(page, PAYLOAD + 512, resp2.len()), resp2);
        assert_eq!(get_u32(page, MSGHDR + 40), 24);
        let got_r3 = get_i32(page, MSG_CONTROL + 16) as u64;
        assert!(fd_get_cloexec(0, got_r3).unwrap());
        assert_eq!(fd_write(0, w3, b"z").unwrap(), 1);
        let mut tmp = [0u8; 1];
        assert_eq!(fd_read(0, got_r3, &mut tmp).unwrap(), 1);
        assert_eq!(&tmp, b"z");
        fd_close(0, got_r3).unwrap();
        fd_close(0, w3).unwrap();

        fd_close(0, client).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }
    #[test]
    fn unix_stream_two_cycles_complete_blocking_poll_and_epoll() {
        use crate::process::test_support;
        use crate::vfs::fd_copy;
        use kernel_core::arch::x86_64::exceptions::InterruptFrame;
        use kernel_core::task::TaskState;

        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = test_support::TABLE_TEST_LOCK.lock();
        let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
        test_support::clear();
        let page = setup();
        fd_close_all(1);
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Running);
        test_support::set_current(0);

        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let client = get_i32(page, 3000) as u64;
        let server = get_i32(page, 3004) as u64;
        fd_copy(0, 1).unwrap();

        let epfd = dispatch(nr::EPOLL_CREATE1, 0x80000, 0, 0, 0, 0, 0);
        assert!(epfd >= 0);
        let epfd = epfd as u64;
        const EP_EVENTS: usize = 3200;
        const EP_OUT: usize = 3220;
        put(page, EP_EVENTS, &[0u8; 12]);
        put(page, EP_EVENTS, &(POLLIN as u32).to_le_bytes());
        put(page, EP_EVENTS + 4, &0x55u64.to_le_bytes());
        assert_eq!(
            dispatch(
                nr::EPOLL_CTL,
                epfd,
                1,
                client,
                page + EP_EVENTS as u64,
                0,
                0
            ),
            0
        );

        const PFD: usize = 3100;
        for round in 0..2 {
            // Worker slot 1 blocks in poll(server, POLLIN).
            test_support::set_current(1);
            put(page, PFD, &(server as i32).to_ne_bytes());
            put(page, PFD + 4, &POLLIN.to_ne_bytes());
            put(page, PFD + 6, &0i16.to_ne_bytes());
            assert_eq!(dispatch(nr::POLL, page + PFD as u64, 1, 1000, 0, 0, 0), 0);
            assert_eq!(test_support::state(1), Some(TaskState::Blocked));

            // Client slot 0 writes request and wakes slot 1.
            test_support::set_current(0);
            put(page, PAYLOAD, b"req\0");
            assert_eq!(
                dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 4, 0, 0, 0),
                4
            );
            assert_eq!(test_support::state(1), Some(TaskState::Runnable));
            let mut frame = InterruptFrame::zeroed();
            assert!(test_support::complete(1, &mut frame));
            assert_eq!(frame.rax as i64, 1, "poll completion round {round}");
            let revents =
                i16::from_le_bytes([bytes(page, PFD + 6, 1)[0], bytes(page, PFD + 7, 1)[0]]);
            assert_ne!(revents & POLLIN, 0);

            let mut buf = [0u8; 16];
            assert_eq!(fd_read(1, server, &mut buf).unwrap(), 4);
            assert_eq!(&buf[..4], b"req\0");

            // Client blocks in epoll_wait for the reply, server writes it.
            test_support::set_current(0);
            put(page, EP_OUT, &[0u8; 12]);
            assert_eq!(
                dispatch(
                    nr::EPOLL_WAIT,
                    epfd,
                    page + EP_OUT as u64,
                    1,
                    u64::MAX,
                    0,
                    0
                ),
                0
            );
            assert_eq!(test_support::state(0), Some(TaskState::Blocked));
            assert_eq!(fd_write(1, server, b"rep\0").unwrap(), 4);
            assert_eq!(test_support::state(0), Some(TaskState::Runnable));
            let mut frame = InterruptFrame::zeroed();
            assert!(test_support::complete(0, &mut frame));
            assert_eq!(frame.rax as i64, 1, "epoll completion round {round}");
            assert_ne!(get_u32(page, EP_OUT) & POLLIN as u32, 0);
            assert_eq!(get_u64(page, EP_OUT + 4), 0x55);
            let mut reply = [0u8; 16];
            assert_eq!(fd_read(0, client, &mut reply).unwrap(), 4);
            assert_eq!(&reply[..4], b"rep\0");
        }
        fd_close_all(0);
        fd_close_all(1);
        test_support::clear();
        cleanup();
    }
    #[test]
    fn unix_listener_blocked_accept_completes_two_connections_across_slots() {
        use crate::process::test_support;
        use kernel_core::arch::x86_64::exceptions::InterruptFrame;
        use kernel_core::task::TaskState;

        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = test_support::TABLE_TEST_LOCK.lock();
        let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
        test_support::clear();
        let page = setup();
        fd_close_all(1);
        fd_init(1).unwrap();
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Running);
        test_support::set_current(0);

        let path = b"/run/x-kernel-blocked-accept.sock";
        let (addr, len) = unix_address(page, SOCKADDR, path, false);
        let listener = new_socket(SOCK_STREAM);
        assert_eq!(dispatch(nr::BIND, listener, addr, len as u64, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::LISTEN, listener, 8, 0, 0, 0, 0), 0);

        for round in 0..2 {
            // Worker slot 1 blocks in accept(listener) before the client connects.
            test_support::set_current(1);
            assert_eq!(sys_accept(listener, 0, 0, 0), 0);
            assert_eq!(test_support::state(1), Some(TaskState::Blocked));

            test_support::set_current(0);
            let client = new_socket(SOCK_STREAM);
            assert_eq!(dispatch(nr::CONNECT, client, addr, len as u64, 0, 0, 0), 0);
            assert_eq!(
                test_support::state(1),
                Some(TaskState::Runnable),
                "accept wake round {round}"
            );
            let mut frame = InterruptFrame::zeroed();
            assert!(test_support::complete(1, &mut frame));
            let accepted = frame.rax as i64;
            assert!(accepted >= 0, "accept completion round {round}: {accepted}");
            let accepted = accepted as u64;

            put(page, PAYLOAD, b"req\0");
            assert_eq!(
                dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 4, 0, 0, 0),
                4
            );
            let mut buf = [0u8; 16];
            assert_eq!(crate::fd::fd_read(1, accepted, &mut buf).unwrap(), 4);
            assert_eq!(&buf[..4], b"req\0");
            assert_eq!(crate::fd::fd_write(1, accepted, b"rep\0").unwrap(), 4);
            assert_eq!(
                dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 0, 0, 0, 0),
                0
            );
            put(page, PAYLOAD + 128, b"x");
            let read = dispatch(
                nr::RECVFROM,
                client,
                page + (PAYLOAD + 160) as u64,
                16,
                MSG_DONTWAIT,
                0,
                0,
            );
            assert_eq!(read, 4, "client recv round {round}");
            assert_eq!(bytes(page, PAYLOAD + 160, 4), b"rep\0");

            fd_close(0, client).unwrap();
            // Client close makes the accepted stream readable with EOF.
            assert_eq!(fd_poll(1, accepted, POLLIN) & POLLIN, POLLIN);
            assert_eq!(crate::fd::fd_read(1, accepted, &mut buf).unwrap(), 0);
            fd_close(1, accepted).unwrap();
        }
        fd_close(0, listener).unwrap();
        fd_close_all(0);
        fd_close_all(1);
        test_support::clear();
        fd_init(0).unwrap();
    }
    #[test]
    fn unix_stream_drain_wakes_blocked_pollout_waiter() {
        use crate::process::test_support;
        use kernel_core::task::TaskState;

        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = test_support::TABLE_TEST_LOCK.lock();
        let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
        test_support::clear();
        let page = setup();
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Running);
        test_support::set_current(0);
        let sv = page + 3000;
        assert_eq!(
            dispatch(nr::SOCKETPAIR, 1, 1 | SOCK_NONBLOCK, 0, sv, 0, 0),
            0
        );
        let client = get_i32(page, 3000) as u64;
        let server = get_i32(page, 3004) as u64;

        // Fill the stream capacity (64 KiB) from client to server.
        let chunk = [0x5au8; 16 * 1024];
        for _ in 0..4 {
            assert_eq!(fd_write(0, client, &chunk).unwrap(), chunk.len());
        }
        let mut extra = [0u8; 1];
        put(page, PAYLOAD, &extra);
        assert_eq!(
            dispatch(nr::SENDTO, client, page + PAYLOAD as u64, 1, 0, 0, 0),
            Errno::EAGAIN.as_i64()
        );

        // Writer blocks in poll(POLLOUT) because the stream is full.
        const PFD: usize = 3100;
        test_support::set_current(1);
        put(page, PFD, &(client as i32).to_ne_bytes());
        put(page, PFD + 4, &crate::fd::POLLOUT.to_ne_bytes());
        put(page, PFD + 6, &0i16.to_ne_bytes());
        assert_eq!(dispatch(nr::POLL, page + PFD as u64, 1, 1000, 0, 0, 0), 0);
        assert_eq!(test_support::state(1), Some(TaskState::Blocked));

        // A reader draining bytes frees stream space and must wake the waiter.
        assert_eq!(fd_read(0, server, &mut extra).unwrap(), 1);
        assert_eq!(
            test_support::state(1),
            Some(TaskState::Runnable),
            "stream drain must wake poll(POLLOUT) waiters"
        );

        crate::process::clear_pending(1);
        test_support::install(1, 2, TaskState::Running);
        fd_close_all(0);
        test_support::clear();
        cleanup();
    }
    #[test]
    fn unix_stream_two_cycles_passcred_and_explicit_scm_credentials() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let page = setup();
        let sv = page + 3000;
        assert_eq!(dispatch(nr::SOCKETPAIR, 1, 1, 0, sv, 0, 0), 0);
        let client = get_i32(page, 3000) as u64;
        let server = get_i32(page, 3004) as u64;
        assert_eq!(setsockopt_i32(page, client, SO_PASSCRED, 1), 0);
        assert_eq!(setsockopt_i32(page, server, SO_PASSCRED, 1), 0);

        fn put_cred_cmsg(page: u64, offset: usize, pid: i32, uid: u32, gid: u32) {
            put(page, offset, &[0u8; 32]);
            put(page, offset, &28usize.to_ne_bytes());
            put(page, offset + 8, &1i32.to_ne_bytes());
            put(page, offset + 12, &2i32.to_ne_bytes());
            put(page, offset + 16, &pid.to_ne_bytes());
            put(page, offset + 20, &uid.to_ne_bytes());
            put(page, offset + 24, &gid.to_ne_bytes());
        }
        fn assert_cred_cmsg(page: u64, pid: i32, uid: u32, gid: u32) {
            assert_eq!(get_u32(page, MSGHDR + 40), 32);
            assert_eq!(get_u32(page, MSGHDR + 48), 0);
            assert_eq!(get_u64(page, MSG_CONTROL), 28);
            assert_eq!(get_i32(page, MSG_CONTROL + 8), 1);
            assert_eq!(get_i32(page, MSG_CONTROL + 12), 2);
            assert_eq!(get_i32(page, MSG_CONTROL + 16), pid);
            assert_eq!(get_u32(page, MSG_CONTROL + 20), uid);
            assert_eq!(get_u32(page, MSG_CONTROL + 24), gid);
        }

        // Round 1: both directions carry explicit SCM_CREDENTIALS.
        put(page, PAYLOAD, b"req1\0");
        put_iovec(page, 0, page + PAYLOAD as u64, 5);
        put_cred_cmsg(page, MSG_CONTROL, 1234, 1000, 1001);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            32,
        );
        assert_eq!(sendmsg_page(client, page, 0), 5);
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(server, page, MSG_DONTWAIT), 5);
        assert_eq!(bytes(page, PAYLOAD + 512, 5), b"req1\0");
        assert_cred_cmsg(page, 1234, 1000, 1001);

        put(page, PAYLOAD, b"resp1\0");
        put_iovec(page, 0, page + PAYLOAD as u64, 6);
        put_cred_cmsg(page, MSG_CONTROL, 4321, 0, 5);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            32,
        );
        assert_eq!(sendmsg_page(server, page, 0), 6);
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(client, page, MSG_DONTWAIT), 6);
        assert_eq!(bytes(page, PAYLOAD + 512, 6), b"resp1\0");
        assert_cred_cmsg(page, 4321, 0, 5);

        // Round 2: plain sendmsg still stamps automatic sender credentials
        // when SO_PASSCRED is enabled.
        let automatic = crate::net::current_ucred();
        put(page, PAYLOAD, b"req2\0");
        put_iovec(page, 0, page + PAYLOAD as u64, 5);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(client, page, 0), 5);
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(server, page, MSG_DONTWAIT), 5);
        assert_eq!(bytes(page, PAYLOAD + 512, 5), b"req2\0");
        assert_cred_cmsg(page, automatic.pid, automatic.uid, automatic.gid);

        put(page, PAYLOAD, b"resp2\0");
        put_iovec(page, 0, page + PAYLOAD as u64, 6);
        put_msghdr(page, 0, 0, page + MSG_IOV as u64, 1, 0, 0);
        assert_eq!(sendmsg_page(server, page, 0), 6);
        put_iovec(page, 0, page + (PAYLOAD + 512) as u64, 64);
        put_msghdr(
            page,
            0,
            0,
            page + MSG_IOV as u64,
            1,
            page + MSG_CONTROL as u64,
            64,
        );
        assert_eq!(recvmsg_page(client, page, MSG_DONTWAIT), 6);
        assert_eq!(bytes(page, PAYLOAD + 512, 6), b"resp2\0");
        assert_cred_cmsg(page, automatic.pid, automatic.uid, automatic.gid);

        fd_close(0, client).unwrap();
        fd_close(0, server).unwrap();
        cleanup();
    }
}
