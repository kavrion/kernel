//! Red IPv4 global del kernel y sockets UDP/TCP.
//!
//! [`init`] toma el [`VirtioNet`] ya probado por [`crate::virtio_net`], fija la
//! configuración estática de QEMU user-mode (`10.0.2.15/24`, puerta de enlace
//! `10.0.2.2` y DNS `10.0.2.3`) y publica un único [`NetStack`] protegido por
//! [`SpinLock`]. La pila no tiene dependencias del scheduler: el llamador la
//! drena con [`poll`]; las lecturas de socket bloquean registrando
//! [`crate::process::Pending::NetRead`] y el drenaje con actividad despierta a
//! los waiters con [`crate::process::wake_net_waiters`].
//!
//! [`UdpSocket`] y [`TcpSocket`] añaden el contrato de descriptor Linux que la
//! pila no modela: puerto local efímero, peer conectado, filtrado de origen,
//! liberación del puerto en `Drop` y, en TCP, el bucle acotado de `connect`
//! hasta el handshake. [`NetSocket`] unifica ambos tipos detrás de
//! [`crate::fd::FdObject::Socket`]. Los errores de una pila ausente se traducen
//! a `ENETDOWN`; un puerto no enlazado en `send` es `EADDRNOTAVAIL`/`ENOTCONN`.
//!
//! Limitaciones actuales: `recv`/`recvfrom` duermen hasta que llega un
//! datagrama o segmento (o una señal los cancela con `EINTR`); `send`/`write`
//! no duermen en esta fase (TCP acepta como mucho un MSS y UDP reintenta el
//! ARP de forma acotada). No hay `O_NONBLOCK`, `MSG_DONTWAIT` ni `recvmsg`, TCP
//! no implementa `listen`/`accept`, retransmisión, temporizadores ni ventana
//! dinámica, y la pila solo entiende una interfaz con la configuración fija de
//! arriba. El `connect` TCP agota un número acotado de drenajes y devuelve
//! `EAGAIN` para que el socket reintente.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

// Re-exporta la API de `kernel-net` bajo `kernel::net` para conservar el
// acceso histórico a sus tipos (el módulo `net` local ocupa el nombre que
// antes tenía el alias del crate).
pub use kernel_net::*;

use crate::virtio_net::VirtioNet;

mod tcp_socket;
pub use tcp_socket::{NetSocket, TcpSocket};

/// Dirección IPv4 asignada a la interfaz virtio-net.
pub const NET_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// Longitud de prefijo de la interfaz.
pub const NET_PREFIX_LEN: u8 = 24;
/// Puerta de enlace de QEMU user-mode.
pub const NET_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Servidor DNS de QEMU user-mode.
pub const NET_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Configuración estática de la interfaz.
const NET_CONFIG: NetConfig = NetConfig {
    ip: NET_IP,
    prefix_len: NET_PREFIX_LEN,
    gateway: NET_GATEWAY,
    dns: Some(NET_DNS),
};

/// Número máximo de drenajes del dispositivo antes de rendirse con `EAGAIN`
/// cuando el ARP del siguiente salto aún no está resuelto.
const ARP_POLL_LIMIT: u32 = 10_000;

/// Pila IPv4/UDP única del kernel, creada por [`init`].
static STACK: SpinLock<Option<NetStack<VirtioNet>>> = SpinLock::new(None);

/// Inicializa la pila global una sola vez.
///
/// Devuelve `Ok(())` tanto si hay dispositivo como si no lo hay; el llamador
/// distingue ambos casos con [`is_up`]. Un dispositivo presente pero inválido
/// propaga el error de [`crate::virtio_net::init`] y deja la pila sin publicar.
pub fn init() -> KernelResult<()> {
    let mut slot = STACK.lock();
    if slot.is_some() {
        return Ok(());
    }
    let Some(device) = crate::virtio_net::init()? else {
        return Ok(());
    };
    *slot = Some(NetStack::new(device, NET_CONFIG));
    Ok(())
}

/// Indica si [`init`] publicó una pila con dispositivo.
pub fn is_up() -> bool {
    STACK.lock().is_some()
}

/// Drena una vez el dispositivo y procesa las tramas recibidas.
///
/// No bloquea: [`crate::virtio_net::VirtioNet::recv`] solo consulta el anillo
/// `used`. Devuelve `true` si al menos una trama fue procesada; en ese caso,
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
fn with_stack<R>(f: impl FnOnce(&mut NetStack<VirtioNet>) -> KernelResult<R>) -> KernelResult<R> {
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

/// Siguiente salto que usará la pila para `dst`.
///
/// Repite la decisión de `NetStack` (broadcast, propia IP, enlace directo o
/// puerta de enlace) para saber qué ARP esperar sin exponer el estado interno.
fn next_hop(dst: Ipv4Addr) -> Ipv4Addr {
    if dst.is_broadcast() || dst == NET_IP || is_subnet_broadcast(dst) {
        return dst;
    }
    if is_on_link(dst) { dst } else { NET_GATEWAY }
}

fn is_on_link(dst: Ipv4Addr) -> bool {
    let mask = u32::MAX << (32 - u32::from(NET_PREFIX_LEN));
    (dst.to_u32() & mask) == (NET_IP.to_u32() & mask)
}

fn is_subnet_broadcast(dst: Ipv4Addr) -> bool {
    let mask = u32::MAX << (32 - u32::from(NET_PREFIX_LEN));
    dst == Ipv4Addr::from_u32(NET_IP.to_u32() | !mask)
}

/// Envía tolerando un ARP todavía sin resolver.
///
/// El primer [`udp_send`] emite la petición ARP y devuelve `WouldBlock`. En vez
/// de reenviar la petición en cada intento, se drena el dispositivo como mucho
/// [`ARP_POLL_LIMIT`] veces esperando a que el ARP deje de estar pendiente y se
/// reintenta el envío una sola vez. Sin dormir y sin bloquear.
fn send_with_arp_retry(
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> KernelResult<()> {
    match udp_send(src_port, dst, dst_port, data) {
        Err(KernelError::WouldBlock) => {}
        result => return result,
    }
    let hop = next_hop(dst);
    let mut polls = 0;
    while polls < ARP_POLL_LIMIT {
        poll();
        polls += 1;
        if !arp_pending(hop) {
            return match udp_send(src_port, dst, dst_port, data) {
                Err(KernelError::WouldBlock) => Err(KernelError::Abi(Errno::EAGAIN)),
                result => result,
            };
        }
    }
    Err(KernelError::Abi(Errno::EAGAIN))
}

/// Estado mutable de un [`UdpSocket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UdpState {
    port: Option<u16>,
    peer: Option<(Ipv4Addr, u16)>,
}

/// Socket UDP del ABI Linux sobre la pila global.
///
/// El número de puerto y el peer viven en un [`SpinLock`] propio; las
/// operaciones de red se delegan en la pila global después de soltar o de
/// mantener ese lock según el orden `socket -> STACK` (nunca al revés). Es
/// seguro compartirlo entre descriptores duplicados y procesos por `fork`.
pub struct UdpSocket {
    state: SpinLock<UdpState>,
}

impl UdpSocket {
    /// Crea un socket sin puerto ni peer.
    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(UdpState {
                port: None,
                peer: None,
            }),
        }
    }

    /// Enlaza el socket a `ip:port`.
    ///
    /// Solo se acepta `0.0.0.0` o la IP de la interfaz; un puerto 0 reserva uno
    /// efímero. Un socket ya enlazado devuelve `EINVAL`.
    pub fn bind(&self, ip: Ipv4Addr, port: u16) -> KernelResult<()> {
        if !ip.is_unspecified() && ip != NET_IP {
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
        self.state.lock().port.map(|port| (NET_IP, port))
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
