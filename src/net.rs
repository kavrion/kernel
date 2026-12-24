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
//! credenciales y `SCM_RIGHTS` (las referencias compartidas viven en el módulo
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
//! Current limits: `recv`/`recvfrom`/`recvmsg` sleep through
//! `Pending::NetRead` until data/EOF (or a signal cancels with `EINTR`);
//! `MSG_DONTWAIT`/`SOCK_NONBLOCK` return `EAGAIN`, `MSG_PEEK` is honored on
//! TCP and non-zero `SO_RCVTIMEO` bounds a local poll loop. `send`/`write`
//! accept TCP bytes into the stack send queue (128 KiB default or `SO_SNDBUF`)
//! and report partial writes/backpressure; `SO_SNDTIMEO` bounds connect and
//! full-buffer waits. `recvmsg`/`sendmsg` exist for every socket family and
//! attach `SCM_CREDENTIALS`, `SCM_RIGHTS` (`AF_UNIX`) and receive timestamp
//! cmsgs (`SO_TIMESTAMP*`, `SO_TIMESTAMPNS*`, `SO_TIMESTAMPING*` OLD/NEW) when
//! enabled. Cross-slot `SCM_RIGHTS` delivery installs the same shared
//! `FdObject` reference in the receiver table through `fd::fd_dup_from`, so
//! sockets, pipes and files keep the shared open-file description semantics.
//! TCP implements reliable active/passive connections (retransmission/RTO,
//! out-of-order reassembly, dynamic receive window, peer window, keepalive,
//! `TIME_WAIT`, `SO_ERROR`/ICMP error delivery) and `listen`/`accept` with
//! `accept4` flags. The stack understands one interface configured from the
//! boot DHCP lease, the static fallback or netlink mutations; DHCP
//! renewal/rebinding updates IP/mask/gateway/DNS in memory (the
//! `resolv.conf` file is still written at boot by `init`). [`SockOptions`]
//! stores and applies `SO_KEEPALIVE`/`TCP_KEEP*`, `SO_RCVBUF`/`SO_SNDBUF`
//! (doubled and clamped like Linux), `*BUFFORCE` with `CAP_NET_ADMIN`,
//! `SO_BINDTODEVICE` (validated against `lo`/the active NIC with `CAP_NET_RAW`),
//! `SO_PRIORITY`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, `IP_TOS`, `IP_RECVTTL`/
//! `IP_RETOPTS`/`IP_PKTINFO`, timestamps, `SO_PASSRIGHTS`, `SO_PASSPIDFD`,
//! `SO_PEERCRED` and `TCP_NODELAY`; `SO_ATTACH_FILTER` is accepted
//! structurally as a no-op. `SO_RCVTIMEO` on a sleeping receive uses a bounded
//! polling loop in this phase (no scheduler deadline in `Pending::NetRead`).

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
/// Update a bound pathname socket's registry key after `rename(2)`.
pub(crate) fn rename_unix_path(old_path: &str, new_path: &str) {
    kernel_net::unix::rename_registered_path(old_path, new_path);
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    let resolved = (
        crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), old_path, false),
        crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), new_path, false),
    );
    if let (Ok(old_global), Ok(new_global)) = resolved
        && let (Ok(old_logical), Ok(new_logical)) = (
            crate::vfs::root_relative_global(root.as_str(), &old_global),
            crate::vfs::root_relative_global(root.as_str(), &new_global),
        )
        && (old_logical != old_path || new_logical != new_path)
    {
        kernel_net::unix::rename_registered_path(&old_logical, &new_logical);
    }
    if let (Ok(old_logical), Ok(new_logical)) = (
        crate::vfs::root_relative_global(root.as_str(), old_path),
        crate::vfs::root_relative_global(root.as_str(), new_path),
    ) && (old_logical != old_path || new_logical != new_path)
    {
        kernel_net::unix::rename_registered_path(&old_logical, &new_logical);
    }
}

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
mod dhcp_runtime;
mod icmp_socket;
mod net_socket;
mod netlink_socket;
#[doc(hidden)]
pub mod rights;
mod route;
mod sockopt;
mod tcp_socket;
mod udp_socket;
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
    DEFAULT_SOCKET_BUF, IFNAMSIZ, IP_PKTINFO, IP_RECVERR, IP_RECVTTL, IP_RETOPTS, IP_TOS,
    IPPROTO_IP, IPPROTO_TCP, SO_ACCEPTCONN, SO_ATTACH_FILTER, SO_BINDTODEVICE, SO_DETACH_FILTER,
    SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PASSCRED, SO_PASSPIDFD, SO_PASSRIGHTS, SO_PEERCRED,
    SO_PEERGROUPS, SO_PRIORITY, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVTIMEO, SO_REUSEADDR,
    SO_SNDBUF, SO_SNDBUFFORCE, SO_SNDTIMEO, SO_TIMESTAMP, SO_TIMESTAMP_NEW, SO_TIMESTAMP_OLD,
    SO_TIMESTAMPING, SO_TIMESTAMPING_NEW, SO_TIMESTAMPING_OLD, SO_TIMESTAMPNS, SO_TIMESTAMPNS_NEW,
    SO_TIMESTAMPNS_OLD, SO_TYPE, SOCKOPT_INT_LEN, SOCKOPT_TIMESTAMPING_LEN, SOCKOPT_TIMEVAL_LEN,
    SOF_TIMESTAMPING_RX_SOFTWARE, SOF_TIMESTAMPING_SOFTWARE, SOL_SOCKET, SockOptValue, SockOptions,
    TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_NODELAY, TimestampState,
};
pub use tcp_socket::TcpSocket;
pub use udp_socket::UdpSocket;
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
    let probe = boot_dhcp::probe(&mut probe_stack, mac);
    drop(probe_stack);
    let lease = probe.as_ref().map(|(_, lease)| *lease);
    let boot = boot_dhcp::BootNetwork::decide(lease, NET_CONFIG);
    crate::console::EARLY_CONSOLE.write_str(&boot.log_line());
    *BOOT.lock() = Some(boot);
    let mut stack = NetStack::new(device, boot.config);
    if let Some((client, lease)) = probe
        && stack.udp_bind(kernel_net::dhcp::DHCP_CLIENT_PORT).is_ok()
    {
        let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
        dhcp_runtime::install(client, lease, boot.config, mac, now_ms);
    }
    *slot = Some(stack);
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
pub(crate) fn active_config() -> NetConfig {
    BOOT.lock().as_ref().map_or(NET_CONFIG, |boot| boot.config)
}

/// Apply a configuration change to both the stack and the boot snapshot.
///
/// Used by DHCP renewal and netlink address/route mutations; a changed
/// subnet or gateway invalidates the stack ARP cache.
pub(crate) fn set_active_config(config: NetConfig) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.set_config(config);
    }
    let mut boot = BOOT.lock();
    match boot.as_mut() {
        Some(entry) => entry.config = config,
        None => {
            *boot = Some(boot_dhcp::BootNetwork {
                config,
                source: boot_dhcp::BootSource::StaticFallback,
            });
        }
    }
}

/// Whether `name` is a live interface name (`lo` or the active NIC).
pub(crate) fn interface_exists(name: &str) -> bool {
    if name == "lo" {
        return true;
    }
    interface_name().as_deref() == Some(name)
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
/// RX. También ejecuta los temporizadores TCP y el cliente DHCP de
/// renovación/rebinding. Devuelve `true` si hubo actividad; en ese caso,
/// después de soltar el lock de la pila, despierta a los waiters de red.
/// Sin pila es un no-op que devuelve `false`.
pub fn poll() -> bool {
    let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
    let mut config_update = None;
    let active = {
        let mut slot = STACK.lock();
        slot.as_mut().is_some_and(|stack| {
            let mut activity = stack.poll();
            activity |= dhcp_runtime::service(stack, now_ms, &mut config_update);
            activity
        })
    };
    if let Some(config) = config_update {
        if let Some(boot) = BOOT.lock().as_mut() {
            boot.config = config;
        }
        route::broadcast_inventory();
    }
    if active {
        crate::process::wake_net_waiters();
    }
    active
}

/// Read-only snapshot of the active network state for future `/proc/net`.
#[derive(Clone, Debug)]
pub struct NetworkSnapshot {
    pub config: NetConfig,
    pub interface: Option<String>,
    pub mac: Option<MacAddr>,
    pub mtu: usize,
    pub up: bool,
    pub stats: kernel_net::stack::NetStats,
    pub arp: alloc::vec::Vec<kernel_net::arp::ArpEntry>,
    pub udp_ports: alloc::vec::Vec<u16>,
    pub tcp: alloc::vec::Vec<kernel_net::stack::TcpConnectionInfo>,
}

/// Collect the current network state without mutating the stack.
pub fn snapshot() -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot {
        config: NET_CONFIG,
        interface: None,
        mac: None,
        mtu: 0,
        up: false,
        stats: kernel_net::stack::NetStats::default(),
        arp: alloc::vec::Vec::new(),
        udp_ports: alloc::vec::Vec::new(),
        tcp: alloc::vec::Vec::new(),
    };
    {
        let slot = STACK.lock();
        if let Some(stack) = slot.as_ref() {
            let device = stack.device();
            snapshot.config = active_config();
            snapshot.interface = Some(String::from(device.name()));
            snapshot.mac = Some(device.mac());
            snapshot.mtu = device.mtu();
            snapshot.up = stack.link_up();
            snapshot.stats = stack.stats();
            snapshot.arp = stack.arp_cache().entries().to_vec();
            snapshot.udp_ports = stack.udp_ports();
            snapshot.tcp = stack.tcp_connections();
        } else {
            snapshot.config = active_config();
        }
    }
    snapshot
}

/// Ejecuta `f` con la pila global bloqueada.
fn with_stack<R>(f: impl FnOnce(&mut NetStack<Nic>) -> KernelResult<R>) -> KernelResult<R> {
    let mut slot = STACK.lock();
    let stack = slot.as_mut().ok_or(KernelError::Abi(Errno::ENETDOWN))?;
    f(stack)
}

/// Toma y limpia el error asíncrono de la conexión TCP (`SO_ERROR`/I/O).
fn tcp_take_error(port: u16) -> Option<Errno> {
    STACK
        .lock()
        .as_mut()
        .and_then(|stack| stack.tcp_take_error(port))
}

/// Consulta el error asíncrono de la conexión TCP sin consumirlo.
fn tcp_error(port: u16) -> Option<Errno> {
    STACK
        .lock()
        .as_ref()
        .and_then(|stack| stack.tcp_error(port))
}

/// Configura keepalive en la conexión TCP.
fn tcp_set_keepalive(port: u16, idle_ms: u64, interval_ms: u64, count: u32) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_keepalive(port, idle_ms, interval_ms, count);
    }
}

/// Desactiva keepalive en la conexión TCP.
fn tcp_clear_keepalive(port: u16) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_clear_keepalive(port);
    }
}

/// Aplica el límite de buffer de envío TCP.
fn tcp_set_send_buffer(port: u16, bytes: usize) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_send_buffer(port, bytes);
    }
}

/// Aplica el límite de buffer de recepción TCP.
fn tcp_set_recv_buffer(port: u16, bytes: usize) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_recv_buffer(port, bytes);
    }
}

/// Aplica el TOS IPv4 a los segmentos TCP de `port`.
fn tcp_set_tos(port: u16, tos: u8) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_tos(port, tos);
    }
}

/// Aplica el TOS IPv4 a los datagramas UDP de `port`.
fn udp_set_tos(port: u16, tos: u8) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.udp_set_tos(port, tos);
    }
}

/// Toma y limpia el error asíncrono del socket UDP (`SO_ERROR`/recv).
fn udp_take_error(port: u16) -> Option<Errno> {
    STACK
        .lock()
        .as_mut()
        .and_then(|stack| stack.udp_take_error(port))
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

/// Interface binding rule shared by UDP/TCP sockets.
fn bind_device_allows(options: &SockOptions, dst: Ipv4Addr) -> bool {
    let name = options.bind_device();
    if name.is_empty() {
        return true;
    }
    if name == "lo" {
        return dst.is_loopback() || dst == local_ip();
    }
    interface_name().as_deref() == Some(name) && !dst.is_loopback()
}

/// Convert a `SO_RCVTIMEO` millisecond value into an absolute deadline.
fn recv_deadline(timeout_ms: u64) -> Option<u64> {
    if timeout_ms == 0 {
        return None;
    }
    Some(kernel_core::arch::monotonic_nanos().saturating_add(timeout_ms.saturating_mul(1_000_000)))
}

#[cfg(test)]
mod tests;
