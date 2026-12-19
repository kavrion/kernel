//! Red IPv4 global del kernel y sockets UDP/TCP.
//!
//! [`init`] selects the first available NIC in a fixed order (legacy
//! virtio-net, then e1000e), runs a bounded synchronous DHCP probe before
//! exposing the network to userland, and publishes a single [`NetStack`]
//! guarded by [`SpinLock`]. The stack is generic over [`NetDevice`]; [`Nic`] is
//! the enum wrapper that dispatches to [`VirtioNet`] or
//! [`crate::e1000e::E1000eNet`] without duplicating ARP/IPv4/UDP/TCP. When
//! a lease arrives the interface uses the IP, mask, gateway and DNS from the
//! ACK; when the probe fails the static QEMU user-mode configuration
//! (`10.0.2.15/24`, gateway `10.0.2.2` and DNS `10.0.2.3`) is kept as the
//! fallback. The stack has no scheduler dependency: the caller drains it with
//! [`poll`]; blocking socket reads register [`crate::process::Pending::NetRead`]
//! and draining with activity wakes the waiters with
//! [`crate::process::wake_net_waiters`].
//!
//! [`UdpSocket`], [`TcpSocket`] y [`UnixSocket`] añaden el contrato de
//! descriptor Linux que la pila no modela: puerto local efímero, peer
//! conectado, filtrado de origen, liberación del puerto en `Drop` y, en TCP,
//! el bucle acotado de `connect` hasta el handshake. [`NetSocket`] unifica los
//! tres tipos detrás de [`crate::fd::FdObject::Socket`]; `AF_UNIX` cubre
//! `socketpair(2)`, pathname/abstract, `listen`/`accept`, datagramas,
//! credenciales y `SCM_RIGHTS` (los duplicados ocultos viven en el módulo
//! [`rights`]). Los
//! bloqueos de lectura/aceptación usan `Pending::NetRead`/`NetAccept` y los
//! `write`/`connect`/`shutdown` locales despiertan a los waiters. Los errores de una pila ausente se traducen
//! a `ENETDOWN`; un puerto no enlazado en `send` es `EADDRNOTAVAIL`/`ENOTCONN`.
//! `AF_NETLINK` acepta `NETLINK_ROUTE` y `NETLINK_KOBJECT_UEVENT` para que
//! systemd/udev abran sus sockets: `bind` guarda pid/grupos y los envíos al
//! kernel se descartan; `SOL_NETLINK` permite unir/dejar grupos y listar la
//! máscara. Un socket uevent unido al grupo kernel recibe una cola acotada de
//! eventos: [`uevent::push_snapshot`] reproduce el inventario de dispositivos
//! al enlazar, `broadcast_uevent` de `kernel-net` entrega a todos los
//! suscriptores y el hook de sysfs instalado en [`uevent::init`] reenvía los
//! cambios sintéticos de `/sys/.../uevent`. Con la cola vacía la recepción
//! devuelve `EAGAIN`; el descriptor es legible en `poll` mientras queden
//! datagramas.
//!
//! Current limits: `recv`/`recvfrom` sleep until a datagram or segment
//! arrives (or a signal cancels them with `EINTR`), except with `MSG_DONTWAIT`,
//! which returns `EAGAIN`; `send`/`write` never sleep in this phase (TCP
//! accepts at most one MSS and UDP retries ARP a bounded number of times), so
//! `MSG_DONTWAIT`/`MSG_NOSIGNAL` are accepted and ignored on send. `MSG_PEEK`
//! is only honored by the netlink `MSG_PEEK|MSG_TRUNC` size probe; other
//! receives remain destructive. `recvmsg`/`sendmsg` exist for every socket
//! family and attach `SCM_CREDENTIALS`, `SCM_RIGHTS` (`AF_UNIX`) and receive
//! timestamp cmsgs (`SO_TIMESTAMP*`, `SO_TIMESTAMPNS*`, `SO_TIMESTAMPING*`
//! OLD/NEW) when enabled. Cross-slot `SCM_RIGHTS` delivery installs the same
//! shared `FdObject` reference in the receiver table through
//! `fd::fd_dup_from`, so sockets, pipes and files keep the shared open-file
//! description semantics (socket options, accept/listen, cursor and flags).
//! TCP implements
//! passive `listen`/`accept` (with `accept4`/`SOCK_CLOEXEC` and
//! `SOCK_NONBLOCK` stored on the accepted descriptor), but still has no
//! retransmission, timers or dynamic window, and the stack only understands
//! one interface, configured from the boot DHCP lease or the static fallback
//! above. DHCP renewal after boot is not implemented. TCP `connect` exhausts a
//! bounded number of drains and returns `EAGAIN` so the socket can retry.
//! [`SockOptions`] stores the `setsockopt`/`getsockopt` values including the
//! timestamp flags, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_PEERCRED`,
//! `SO_RCVBUF`/`SO_SNDBUF` (doubled and clamped like Linux, with the
//! `*BUFFORCE` variants gated by `CAP_NET_ADMIN`) and timeout hints;
//! `SO_ATTACH_FILTER` is accepted structurally as a no-op.

use alloc::string::String;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::console::Console;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

// Re-exporta la API de `kernel-net` bajo `kernel::net` para conservar el
// acceso histórico a sus tipos (el módulo `net` local ocupa el nombre que
// antes tenía el alias del crate).
pub use kernel_net::*;
// `TCP_MAX_BACKLOG` lives in `kernel_net::stack`, not at the crate root.
pub use kernel_net::stack::TCP_MAX_BACKLOG;

/// Remove a pathname from the `AF_UNIX` registry after a VFS `unlink`.
///
/// Callers pass either the raw userspace path or the canonical global VFS
/// path; remove every spelling that can match the canonical logical registry
/// key so a symlinked parent (`/var/run -> ../run`) or a chroot prefix does
/// not leave a stale entry behind.
pub(crate) fn forget_unix_path(path: &str) {
    kernel_net::unix::remove_registered_path(path);
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    if let Ok(global) = crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, false)
        && let Ok(logical) = crate::vfs::root_relative_global(root.as_str(), &global)
        && logical != path
    {
        kernel_net::unix::remove_registered_path(&logical);
    }
    if let Ok(logical) = crate::vfs::root_relative_global(root.as_str(), path)
        && logical != path
    {
        kernel_net::unix::remove_registered_path(&logical);
    }
}

use crate::e1000e::E1000eNet;
use crate::virtio_net::VirtioNet;

mod boot_dhcp;
pub(crate) mod cmsg;
mod icmp_socket;
mod net_socket;
mod netlink_socket;
#[doc(hidden)]
pub mod rights;
mod route;
mod sockopt;
mod tcp_socket;
mod uevent;
mod unix_socket;
pub use icmp_socket::IcmpSocket;
#[cfg(test)]
pub(crate) use icmp_socket::RANGE_TEST_LOCK;
pub(crate) use icmp_socket::{
    ping_dgram_allowed, ping_group_range, raw_icmp_allowed, set_ping_group_range,
};
pub use net_socket::{AcceptedSocket, NetSocket};
pub use netlink_socket::NetlinkSocket;
pub use sockopt::{
    DEFAULT_SOCKET_BUF, IP_TOS, IPPROTO_IP, SO_ACCEPTCONN, SO_ATTACH_FILTER, SO_DETACH_FILTER,
    SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PASSCRED, SO_PASSPIDFD, SO_PASSRIGHTS, SO_PEERCRED,
    SO_PEERGROUPS, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVTIMEO, SO_REUSEADDR, SO_SNDBUF,
    SO_SNDBUFFORCE, SO_SNDTIMEO, SO_TIMESTAMP, SO_TIMESTAMP_NEW, SO_TIMESTAMP_OLD, SO_TIMESTAMPING,
    SO_TIMESTAMPING_NEW, SO_TIMESTAMPING_OLD, SO_TIMESTAMPNS, SO_TIMESTAMPNS_NEW,
    SO_TIMESTAMPNS_OLD, SO_TYPE, SOCKOPT_INT_LEN, SOCKOPT_TIMESTAMPING_LEN, SOCKOPT_TIMEVAL_LEN,
    SOF_TIMESTAMPING_RX_SOFTWARE, SOF_TIMESTAMPING_SOFTWARE, SOL_SOCKET, SockOptValue, SockOptions,
    TCP_NODELAY, TimestampState,
};
pub use tcp_socket::TcpSocket;
pub use unix_socket::UnixSocket;

/// Dirección IPv4 asignada a la interfaz de red activa.
pub const NET_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// Longitud de prefijo de la interfaz.
pub const NET_PREFIX_LEN: u8 = 24;
/// Puerta de enlace de QEMU user-mode.
pub const NET_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Servidor DNS de QEMU user-mode.
pub const NET_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Configuración estática de la interfaz, usada como fallback del arranque.
const NET_CONFIG: NetConfig = NetConfig {
    ip: NET_IP,
    prefix_len: NET_PREFIX_LEN,
    gateway: NET_GATEWAY,
    dns: Some(NET_DNS),
};

/// Unconfigured stack used by the temporary probe that emits DHCP DISCOVER.
const UNCONFIGURED: NetConfig = NetConfig {
    ip: Ipv4Addr::ANY,
    prefix_len: 0,
    gateway: Ipv4Addr::ANY,
    dns: None,
};

/// Número máximo de drenajes del dispositivo antes de rendirse con `EAGAIN`
/// cuando el ARP del siguiente salto aún no está resuelto.
const ARP_POLL_LIMIT: u32 = 10_000;

/// NIC concreta publicada por [`init`].
///
/// El wrapper implementa [`NetDevice`] para que [`NetStack`] sea el mismo para
/// virtio-net y e1000e; no contiene lógica de protocolos.
enum Nic {
    Virtio(Arc<VirtioNet>),
    E1000e(Arc<E1000eNet>),
}

impl NetDevice for Nic {
    fn name(&self) -> &str {
        match self {
            Self::Virtio(device) => device.name(),
            Self::E1000e(device) => device.name(),
        }
    }

    fn mac(&self) -> MacAddr {
        match self {
            Self::Virtio(device) => device.mac(),
            Self::E1000e(device) => device.mac(),
        }
    }

    fn mtu(&self) -> usize {
        match self {
            Self::Virtio(device) => device.mtu(),
            Self::E1000e(device) => device.mtu(),
        }
    }

    fn flags(&self) -> NetdevFlags {
        match self {
            Self::Virtio(device) => device.flags(),
            Self::E1000e(device) => device.flags(),
        }
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        match self {
            Self::Virtio(device) => device.send(frame),
            Self::E1000e(device) => device.send(frame),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        match self {
            Self::Virtio(device) => device.recv(buf),
            Self::E1000e(device) => device.recv(buf),
        }
    }
}

/// Pila IPv4/UDP única del kernel, creada por [`init`].
static STACK: SpinLock<Option<NetStack<Nic>>> = SpinLock::new(None);

/// Driver de la NIC activa, para el log `kernel: net device=...`.
static DEVICE_KIND: SpinLock<Option<&'static str>> = SpinLock::new(None);

/// Effective boot configuration: DHCP lease or static fallback.
static BOOT: SpinLock<Option<boot_dhcp::BootNetwork>> = SpinLock::new(None);

/// Credentials of the running process for `SCM_CREDENTIALS` on local sockets.
///
/// Host tests and early boot without a process table fall back to the same
/// root `pid_t` convention used by the getuid/getgid syscalls.
pub(crate) fn current_ucred() -> Ucred {
    Ucred {
        pid: crate::process::current_tgid() as i32,
        uid: crate::process::current_uid().unwrap_or(0),
        gid: crate::process::current_gid().unwrap_or(0),
    }
}

/// Supplementary groups of the running slot (empty before process init).
pub(crate) fn current_groups() -> alloc::vec::Vec<u32> {
    crate::process::current_credentials_or_root()
        .groups()
        .to_vec()
}

/// Initialize the global stack exactly once.
///
/// Probing order is fixed: legacy virtio-net first and e1000e as the fallback
/// when virtio is absent. Before publishing the stack it runs a bounded
/// synchronous DHCP probe over a temporary stack without an IP; a lease is
/// applied, and otherwise the static QEMU user-mode configuration is kept. The
/// line `kernel: dhcp lease ...` or `kernel: dhcp fallback static` is written
/// to the boot log. Returns `Ok(())` whether or not a device exists; the caller
/// distinguishes both cases with [`is_up`]. A present but invalid device
/// propagates the error from [`crate::virtio_net::init`] or
/// [`crate::e1000e::init`] and leaves the stack unpublished.
pub fn init() -> KernelResult<()> {
    uevent::init();
    route::install_provider();
    let mut slot = STACK.lock();
    if slot.is_some() {
        return Ok(());
    }
    let device = match crate::virtio_net::init()? {
        Some(device) => {
            *DEVICE_KIND.lock() = Some("virtio");
            Nic::Virtio(device)
        }
        None => match crate::e1000e::init()? {
            Some(device) => {
                *DEVICE_KIND.lock() = Some("e1000e");
                Nic::E1000e(device)
            }
            None => return Ok(()),
        },
    };
    // The probe uses a disposable stack without an IP (source 0.0.0.0) and
    // port 68; it is dropped afterwards and the final stack is built with the
    // chosen configuration, before userland can open sockets.
    let device = Arc::new(device);
    let mac = device.mac();
    let mut probe_stack = NetStack::new(Arc::clone(&device), UNCONFIGURED);
    let lease = boot_dhcp::probe(&mut probe_stack, mac);
    drop(probe_stack);
    let boot = boot_dhcp::BootNetwork::decide(lease, NET_CONFIG);
    crate::console::EARLY_CONSOLE.write_str(&boot.log_line());
    *BOOT.lock() = Some(boot);
    *slot = Some(NetStack::new(device, boot.config));
    drop(slot);
    route::broadcast_inventory();
    preload_arp(boot.config);
    Ok(())
}

/// Driver de la interfaz activa (`virtio` o `e1000e`), si hay pila.
pub fn device_kind() -> Option<&'static str> {
    *DEVICE_KIND.lock()
}

/// Nombre de la interfaz activa (`eth0`), si [`init`] publicó una pila.
///
/// Copia el nombre del [`NetDevice`] para no exponer el `Arc` interno; el
/// snapshot de uevents lo usa como `INTERFACE`.
pub fn interface_name() -> Option<String> {
    STACK
        .lock()
        .as_ref()
        .map(|stack| String::from(stack.device().name()))
}

/// Prime the ARP cache for the gateway and the DNS server.
///
/// The first UDP DNS query used to hit an unresolved ARP entry; the bounded
/// send retry returned `EAGAIN` before QEMU delivered the reply and glibc
/// treated the query as failed. Resolving both peers during boot costs about
/// two timer ticks and lets userland resolve names without retrying ARP.
fn preload_arp(config: NetConfig) {
    let mut targets = [config.gateway; 2];
    let mut count = 1;
    if let Some(dns) = config.dns
        && dns != config.gateway
    {
        targets[1] = dns;
        count = 2;
    }
    let mut resolved = 0u64;
    for ip in &targets[..count] {
        for _ in 0..20 {
            match with_stack(|stack| stack.arp_resolve(*ip)) {
                Ok(_) => {
                    resolved += 1;
                    break;
                }
                Err(KernelError::WouldBlock) => {}
                Err(_) => break,
            }
            poll();
            kernel_core::arch::wait_ticks(1);
        }
    }
    crate::console::EARLY_CONSOLE.write_str("kernel: arp preload ");
    crate::console::write_u64(resolved);
    crate::console::EARLY_CONSOLE.write_str("/");
    crate::console::write_u64(count as u64);
    crate::console::EARLY_CONSOLE.write_str("\n");
}

/// Indica si [`init`] publicó una pila con dispositivo.
pub fn is_up() -> bool {
    STACK.lock().is_some()
}

/// Active interface configuration; the static one before [`init`].
fn active_config() -> NetConfig {
    BOOT.lock().as_ref().map_or(NET_CONFIG, |boot| boot.config)
}

/// Active local IP, after applying the DHCP lease when there was one.
pub fn local_ip() -> Ipv4Addr {
    active_config().ip
}

/// Active DNS server, exposed so boot can write `/etc/resolv.conf`.
///
/// The stack keeps a single DNS because [`DhcpLease`] only stores the first
/// one; additional servers from the ACK are ignored for now.
pub fn dns() -> Option<Ipv4Addr> {
    BOOT.lock().as_ref().and_then(|boot| boot.config.dns)
}

/// Contents of `/etc/resolv.conf` for the active DNS, when there is one.
pub fn resolv_conf() -> Option<String> {
    BOOT.lock()
        .as_ref()
        .and_then(boot_dhcp::BootNetwork::resolv_conf)
}

/// Drena una vez el dispositivo y procesa las tramas recibidas.
///
/// No bloquea: [`crate::virtio_net::VirtioNet::recv`] solo consulta el anillo
/// `used` y [`crate::e1000e::E1000eNet::recv`] recicla TX y consulta el anillo
/// RX. Devuelve `true` si al menos una trama fue procesada; en ese caso,
/// después de soltar el lock de la pila, despierta a los waiters de red.
/// Sin pila es un no-op que devuelve `false`.
pub fn poll() -> bool {
    let active = {
        let mut slot = STACK.lock();
        slot.as_mut().is_some_and(|stack| stack.poll())
    };
    if active {
        crate::process::wake_net_waiters();
    }
    active
}

/// Ejecuta `f` con la pila global bloqueada.
fn with_stack<R>(f: impl FnOnce(&mut NetStack<Nic>) -> KernelResult<R>) -> KernelResult<R> {
    let mut slot = STACK.lock();
    let stack = slot.as_mut().ok_or(KernelError::Abi(Errno::ENETDOWN))?;
    f(stack)
}

/// Reserva un puerto UDP efímero.
pub fn udp_alloc() -> KernelResult<u16> {
    with_stack(NetStack::udp_alloc)
}

/// Enlaza un puerto UDP concreto.
pub fn udp_bind(port: u16) -> KernelResult<()> {
    with_stack(|stack| stack.udp_bind(port))
}

/// Libera un puerto UDP; sin pila no hay nada que liberar.
pub fn udp_unbind(port: u16) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.udp_unbind(port);
    }
}

/// Envía un datagrama UDP desde `src_port`.
pub fn udp_send(src_port: u16, dst: Ipv4Addr, dst_port: u16, data: &[u8]) -> KernelResult<()> {
    with_stack(|stack| stack.udp_send(src_port, dst, dst_port, data))
}

/// Extrae un datagrama del puerto `port`, truncado a `buf`.
pub fn udp_recv(port: u16, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
    with_stack(|stack| stack.udp_recv(port, buf))
}

/// Indica si el puerto tiene datagramas encolados.
pub fn udp_readable(port: u16) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.udp_readable(port))
}

/// Indica si el siguiente salto de `dst` tiene un ARP pendiente.
fn arp_pending(hop: Ipv4Addr) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.arp_pending(hop))
}

/// Next hop the stack will use for `dst`.
///
/// Mirrors the `NetStack` decision (broadcast, own IP, on-link destination or
/// gateway) with the active configuration so callers know which ARP to await
/// without exposing internal state.
fn next_hop(dst: Ipv4Addr) -> Ipv4Addr {
    let config = active_config();
    if dst.is_broadcast() || dst == config.ip || is_subnet_broadcast(dst, &config) {
        return dst;
    }
    if is_on_link(dst, &config) {
        dst
    } else {
        config.gateway
    }
}

fn is_on_link(dst: Ipv4Addr, config: &NetConfig) -> bool {
    let prefix = u32::from(config.prefix_len.min(32));
    if prefix == 0 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    (dst.to_u32() & mask) == (config.ip.to_u32() & mask)
}

fn is_subnet_broadcast(dst: Ipv4Addr, config: &NetConfig) -> bool {
    let prefix = u32::from(config.prefix_len.min(32));
    if prefix >= 31 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    dst == Ipv4Addr::from_u32(config.ip.to_u32() | !mask)
}

/// Envía tolerando un ARP todavía sin resolver.
///
/// El primer [`udp_send`] emite la petición ARP y devuelve `WouldBlock`. En vez
/// de reenviar la petición en cada intento, se drena el dispositivo como mucho
/// [`ARP_POLL_LIMIT`] veces esperando a que el ARP deje de estar pendiente y se
/// reintenta el envío una sola vez. Sin dormir y sin bloquear.
fn send_with_arp_retry_generic<T>(
    dst: Ipv4Addr,
    mut attempt: impl FnMut() -> KernelResult<T>,
) -> KernelResult<T> {
    match attempt() {
        Err(KernelError::WouldBlock) => {}
        result => return result,
    }
    let hop = next_hop(dst);
    let mut polls = 0;
    while polls < ARP_POLL_LIMIT {
        poll();
        polls += 1;
        if !arp_pending(hop) {
            return match attempt() {
                Err(KernelError::WouldBlock) => Err(KernelError::Abi(Errno::EAGAIN)),
                result => result,
            };
        }
    }
    Err(KernelError::Abi(Errno::EAGAIN))
}

fn send_with_arp_retry(
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> KernelResult<()> {
    send_with_arp_retry_generic(dst, || udp_send(src_port, dst, dst_port, data))
}

/// Send an ICMP message retrying a pending ARP resolution once.
fn send_icmp_with_arp_retry(handle: u32, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
    send_with_arp_retry_generic(dst, || icmp_send(handle, dst, data))
}

/// Open an ICMP socket on the global stack.
fn icmp_open(kind: kernel_net::IcmpKind) -> KernelResult<u32> {
    with_stack(|stack| stack.icmp_open(kind))
}

/// Close an ICMP socket on the global stack.
fn icmp_close(handle: u32) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.icmp_close(handle);
    }
}

/// Bind an ICMP socket on the global stack.
fn icmp_bind(handle: u32, ip: Ipv4Addr, id: u16) -> KernelResult<u16> {
    with_stack(|stack| stack.icmp_bind(handle, ip, id))
}

/// Send through an ICMP socket on the global stack.
fn icmp_send(handle: u32, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
    with_stack(|stack| stack.icmp_send(handle, dst, data))
}

/// Receive from an ICMP socket on the global stack.
fn icmp_recv(handle: u32, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, usize, usize)>> {
    with_stack(|stack| stack.icmp_recv(handle, buf))
}

/// Whether an ICMP socket has queued messages.
fn icmp_readable(handle: u32) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.icmp_readable(handle))
}

/// Estado mutable de un [`UdpSocket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UdpState {
    port: Option<u16>,
    peer: Option<(Ipv4Addr, u16)>,
    nonblock: bool,
}

/// Socket UDP del ABI Linux sobre la pila global.
///
/// El número de puerto y el peer viven en un [`SpinLock`] propio; las
/// operaciones de red se delegan en la pila global después de soltar o de
/// mantener ese lock según el orden `socket -> STACK` (nunca al revés). Es
/// seguro compartirlo entre descriptores duplicados y procesos por `fork`.
pub struct UdpSocket {
    state: SpinLock<UdpState>,
    options: SpinLock<SockOptions>,
}

impl UdpSocket {
    /// Crea un socket sin puerto ni peer.
    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(UdpState {
                port: None,
                peer: None,
                nonblock: false,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Bind the socket to `ip:port`.
    ///
    /// Only `0.0.0.0` or the active interface IP (DHCP lease or static
    /// fallback) is accepted; port 0 reserves an ephemeral port. An already
    /// bound socket returns `EINVAL`.
    pub fn bind(&self, ip: Ipv4Addr, port: u16) -> KernelResult<()> {
        if !ip.is_unspecified() && ip != local_ip() {
            return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
        }
        let mut state = self.state.lock();
        if state.port.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        let port = if port == 0 {
            udp_alloc()?
        } else {
            udp_bind(port)?;
            port
        };
        state.port = Some(port);
        Ok(())
    }

    /// Stored `O_NONBLOCK`/`SOCK_NONBLOCK` state shared by descriptor aliases.
    pub fn nonblock(&self) -> bool {
        self.state.lock().nonblock
    }

    /// Update the `O_NONBLOCK` status flag of this open socket description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().nonblock = nonblock;
    }

    /// Fija el destino por defecto y enlaza un puerto efímero si hace falta.
    pub fn connect(&self, dst: (Ipv4Addr, u16)) -> KernelResult<()> {
        self.ensure_bound()?;
        self.state.lock().peer = Some(dst);
        Ok(())
    }

    /// Envía un datagrama a `dst`, enlazando un puerto efímero si hace falta.
    ///
    /// Un ARP sin resolver se tolera drenando la pila un número acotado de
    /// veces; si no se resuelve, devuelve `EAGAIN`.
    pub fn send_to(&self, dst: (Ipv4Addr, u16), data: &[u8]) -> KernelResult<()> {
        let local = self.ensure_bound()?;
        send_with_arp_retry(local, dst.0, dst.1, data)
    }

    /// Envía al peer fijado por [`connect`](Self::connect).
    ///
    /// Sin peer devuelve `EADDRNOTAVAIL`; sin pila, `ENETDOWN`.
    pub fn send(&self, data: &[u8]) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let peer = self
            .state
            .lock()
            .peer
            .ok_or(KernelError::Abi(Errno::EADDRNOTAVAIL))?;
        self.send_to(peer, data)
    }

    /// Recibe un datagrama, filtrando por el peer si está conectado.
    ///
    /// Sin datos devuelve `Ok(None)`; la capa de descriptores lo convierte en
    /// un [`crate::process::Pending::NetRead`] bloqueante. Cuando la llamada
    /// viene del completion (con `PROCESSES` tomado) no drena la NIC: la trama
    /// que despertó al proceso ya está en la cola. Sin pila devuelve
    /// `ENETDOWN`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let Some(port) = self.state.lock().port else {
            return Ok(None);
        };
        let peer = self.state.lock().peer;
        if !crate::process::completion_active() {
            poll();
        }
        loop {
            let Some((src, src_port, len)) = udp_recv(port, buf)? else {
                return Ok(None);
            };
            if peer.is_none_or(|(ip, port)| ip == src && port == src_port) {
                return Ok(Some((src, src_port, len)));
            }
            // Datagrama de otro origen: se descarta y se sigue con la cola.
        }
    }

    /// Recibe un datagrama sin filtrar por peer y devuelve su origen.
    ///
    /// Como [`recv`](Self::recv), no drena la NIC cuando corre desde el
    /// completion de un [`crate::process::Pending::NetRead`].
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let Some(port) = self.state.lock().port else {
            return Ok(None);
        };
        if !crate::process::completion_active() {
            poll();
        }
        udp_recv(port, buf)
    }

    /// Dirección local enlazada, o `None` si el socket no tiene puerto.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().port.map(|port| (local_ip(), port))
    }

    /// Peer fijado por [`connect`](Self::connect).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().peer
    }

    /// Readiness de lectura (`POLLIN`).
    ///
    /// Drena la pila antes de consultar la cola para que un `poll` del usuario
    /// vea los datagramas ya recibidos por el dispositivo. Durante el
    /// completion de `poll`/`epoll` (con `PROCESSES` tomado) solo consulta la
    /// cola, porque drenar desde ahí podría intentar despertar waiters.
    pub fn readable(&self) -> bool {
        if !is_up() {
            return false;
        }
        let Some(port) = self.state.lock().port else {
            return false;
        };
        if !crate::process::completion_active() {
            poll();
        }
        udp_readable(port)
    }

    /// Readiness de escritura (`POLLOUT`).
    ///
    /// Un socket UDP siempre puede escribir mientras la pila exista; el
    /// enlace efímero se hace en el primer envío.
    pub fn writable(&self) -> bool {
        is_up()
    }

    /// Store one `setsockopt` value on this UDP socket.
    ///
    /// The value is only recorded; queue sizes and timeouts are hints in this
    /// phase. Unsupported level/option pairs keep the `ENOPROTOOPT` of
    /// [`SockOptions::set`], and `TCP_NODELAY` is rejected because the socket
    /// is not a stream.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, false)
    }

    /// Answer one stored `getsockopt` value on this UDP socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, false)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
    }

    /// Enlaza un puerto efímero si el socket todavía no tiene uno.
    fn ensure_bound(&self) -> KernelResult<u16> {
        let mut state = self.state.lock();
        if let Some(port) = state.port {
            return Ok(port);
        }
        let port = udp_alloc()?;
        state.port = Some(port);
        Ok(port)
    }
}

impl Default for UdpSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let port = self.state.lock().port.take();
        if let Some(port) = port {
            udp_unbind(port);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_without_a_stack_reports_no_activity() {
        assert!(!poll());
    }

    #[test]
    fn next_hop_uses_the_gateway_only_off_link() {
        assert_eq!(next_hop(NET_IP), NET_IP);
        assert_eq!(
            next_hop(Ipv4Addr::new(10, 0, 2, 2)),
            Ipv4Addr::new(10, 0, 2, 2)
        );
        assert_eq!(
            next_hop(Ipv4Addr::new(10, 0, 2, 255)),
            Ipv4Addr::new(10, 0, 2, 255)
        );
        assert_eq!(next_hop(Ipv4Addr::new(10, 0, 3, 1)), NET_GATEWAY);
        assert_eq!(next_hop(Ipv4Addr::BROADCAST), Ipv4Addr::BROADCAST);
    }

    #[test]
    fn socket_without_stack_addresses_and_readiness() {
        let socket = UdpSocket::new();
        assert_eq!(socket.local_addr(), None);
        assert_eq!(socket.peer_addr(), None);
        assert!(!socket.readable());
        assert!(!socket.writable());
        assert_eq!(
            socket.send(b"x").unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            socket.recv(&mut [0u8; 1]).unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
            KernelError::Abi(Errno::EADDRNOTAVAIL)
        );
        assert_eq!(
            socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
    }

    #[test]
    fn tcp_socket_without_stack_reports_enetdown_and_no_peer() {
        let socket = TcpSocket::new();
        assert_eq!(socket.local_addr(), None);
        assert_eq!(socket.peer_addr(), None);
        assert!(!socket.readable());
        assert!(!socket.writable());
        assert_eq!(
            socket
                .connect((Ipv4Addr::new(10, 0, 2, 2), 45_679))
                .unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            socket.send(b"ping").unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            socket.read(&mut [0u8; 1]).unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(socket.shutdown(0), Ok(()));
        assert_eq!(
            socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
            KernelError::Abi(Errno::EADDRNOTAVAIL)
        );
        assert_eq!(
            socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
            KernelError::Abi(Errno::ENETDOWN)
        );
    }
}
