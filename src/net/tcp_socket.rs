//! Sockets TCP cliente y unión UDP/TCP del descriptor de red.
//!
//! Este submódulo de [`crate::net`] implementa el contrato de descriptor Linux
//! que la pila no modela: puerto local efímero o enlazado, peer conectado,
//! bucle acotado de `connect` hasta el handshake, lectura bloqueante vía
//! [`crate::process::Pending::NetRead`] y liberación del puerto en `Drop`.
//! [`NetSocket`] unifica los sockets UDP y TCP para
//! [`crate::fd::FdObject::Socket`].
//!
//! `send`/`write` no duermen: TCP acepta como mucho un MSS por llamada y UDP
//! reintenta un ARP pendiente de forma acotada. `connect` devuelve `EAGAIN` si
//! agota el número acotado de drenajes para que el llamador reintente.
//! `listen`/`accept`, retransmisión, temporizadores y ventana dinámica no
//! existen todavía.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{
    ARP_POLL_LIMIT, Ipv4Addr, NET_IP, NetStack, STACK, TcpState, UdpSocket, arp_pending, is_up,
    next_hop, poll, with_stack,
};

/// Drenajes máximos esperando el SYN|ACK de un `connect` TCP.
const TCP_CONNECT_POLL_LIMIT: u32 = 20_000;

/// Reserva un puerto TCP efímero en la pila global.
pub fn tcp_alloc() -> KernelResult<u16> {
    with_stack(NetStack::tcp_alloc)
}

/// Enlaza un puerto TCP concreto.
pub fn tcp_bind(port: u16) -> KernelResult<()> {
    with_stack(|stack| stack.tcp_bind(port))
}

/// Libera un puerto TCP; sin pila no hay nada que liberar.
pub fn tcp_unbind(port: u16) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_unbind(port);
    }
}

/// Abre una conexión TCP activa y devuelve el puerto local.
pub fn tcp_connect(dst_ip: Ipv4Addr, dst_port: u16) -> KernelResult<u16> {
    with_stack(|stack| stack.tcp_connect(dst_ip, dst_port))
}

/// Abre una conexión TCP activa desde un puerto ya enlazado.
pub fn tcp_connect_bound(port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> KernelResult<()> {
    with_stack(|stack| stack.tcp_connect_bound(port, dst_ip, dst_port))
}

/// Estado de la conexión TCP asociada a `port`.
pub fn tcp_state(port: u16) -> Option<TcpState> {
    STACK
        .lock()
        .as_ref()
        .and_then(|stack| stack.tcp_state(port))
}

/// Envía hasta un MSS de datos TCP; devuelve los bytes aceptados.
pub fn tcp_send(port: u16, data: &[u8]) -> KernelResult<usize> {
    with_stack(|stack| stack.tcp_send(port, data))
}

/// Extrae datos TCP encolados, truncados a `buf`.
pub fn tcp_recv(port: u16, buf: &mut [u8]) -> KernelResult<Option<usize>> {
    with_stack(|stack| stack.tcp_recv(port, buf))
}

/// Indica si la conexión ya vio FIN o RST.
pub fn tcp_eof(port: u16) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.tcp_eof(port))
}

/// Indica si hay datos o EOF pendientes de leer.
pub fn tcp_readable(port: u16) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.tcp_readable(port))
}

/// Indica si la conexión está establecida y admite escritura.
pub fn tcp_writable(port: u16) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.tcp_writable(port))
}

/// Cierre best-effort (FIN|ACK) de la conexión asociada a `port`.
pub fn tcp_close(port: u16) -> KernelResult<()> {
    with_stack(|stack| stack.tcp_close(port))
}

/// Drena el dispositivo hasta que el ARP de `hop` deja de estar pendiente.
fn wait_for_arp(hop: Ipv4Addr) -> bool {
    let mut polls = 0;
    while polls < ARP_POLL_LIMIT {
        poll();
        polls += 1;
        if !arp_pending(hop) {
            return true;
        }
    }
    false
}

/// Primer SYN tolerando un ARP todavía sin resolver.
fn tcp_open_with_arp_retry(dst: (Ipv4Addr, u16)) -> KernelResult<u16> {
    match tcp_connect(dst.0, dst.1) {
        Err(KernelError::WouldBlock) => {}
        result => return result,
    }
    if !wait_for_arp(next_hop(dst.0)) {
        return Err(KernelError::Abi(Errno::EAGAIN));
    }
    match tcp_connect(dst.0, dst.1) {
        Err(KernelError::WouldBlock) => Err(KernelError::Abi(Errno::EAGAIN)),
        result => result,
    }
}

/// `tcp_connect_bound` con la misma tolerancia de ARP del primer SYN.
fn tcp_open_bound_with_arp_retry(port: u16, dst: (Ipv4Addr, u16)) -> KernelResult<()> {
    match tcp_connect_bound(port, dst.0, dst.1) {
        Err(KernelError::WouldBlock) => {}
        result => return result,
    }
    if !wait_for_arp(next_hop(dst.0)) {
        return Err(KernelError::Abi(Errno::EAGAIN));
    }
    match tcp_connect_bound(port, dst.0, dst.1) {
        Err(KernelError::WouldBlock) => Err(KernelError::Abi(Errno::EAGAIN)),
        result => result,
    }
}

/// Estado mutable de un [`TcpSocket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpStateCell {
    port: Option<u16>,
    peer: Option<(Ipv4Addr, u16)>,
}

/// Socket TCP cliente del ABI Linux sobre la pila global.
///
/// `connect` hace el open activo con [`net::tcp_connect`], tolera un ARP
/// pendiente y drena la pila hasta [`TcpState::Established`] con un límite
/// acotado. Si el handshake no termina devuelve `EAGAIN` y libera el puerto
/// para que el llamador pueda reintentar. `read` devuelve `WouldBlock` sin
/// datos (el descriptor lo convierte en un `Pending::NetRead` bloqueante),
/// 0 tras FIN/RST y `write` acepta como mucho un MSS sin dormir.
///
/// El puerto se reserva en la pila al enlazar o conectar y se libera en
/// `Drop`, de modo que los duplicados de descriptor comparten el mismo socket
/// y el mismo peer.
pub struct TcpSocket {
    state: SpinLock<TcpStateCell>,
}

impl TcpSocket {
    /// Crea un socket TCP sin puerto ni peer.
    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(TcpStateCell {
                port: None,
                peer: None,
            }),
        }
    }

    /// Enlaza el socket a `ip:port` antes de conectar.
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
            tcp_alloc()?
        } else {
            tcp_bind(port)?;
            port
        };
        state.port = Some(port);
        Ok(())
    }

    /// Abre una conexión activa al peer `dst`.
    ///
    /// Es un `connect` síncrono acotado: drena la pila hasta el handshake o
    /// devuelve `EAGAIN`/`ECONNREFUSED`. Un socket ya conectado devuelve
    /// `EISCONN`.
    pub fn connect(&self, dst: (Ipv4Addr, u16)) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let (bound, connected) = {
            let state = self.state.lock();
            (state.port, state.peer.is_some())
        };
        if connected {
            return Err(KernelError::Abi(Errno::EISCONN));
        }
        let port = match bound {
            Some(port) => match tcp_open_bound_with_arp_retry(port, dst) {
                Ok(()) => port,
                Err(error) => {
                    self.release(port);
                    return Err(error);
                }
            },
            None => tcp_open_with_arp_retry(dst)?,
        };

        for _ in 0..TCP_CONNECT_POLL_LIMIT {
            match tcp_state(port) {
                Some(TcpState::Established) => {
                    let mut state = self.state.lock();
                    state.port = Some(port);
                    state.peer = Some(dst);
                    return Ok(());
                }
                Some(TcpState::Closed) => {
                    self.release(port);
                    return Err(KernelError::Abi(Errno::ECONNREFUSED));
                }
                _ => {}
            }
            poll();
        }
        self.release(port);
        Err(KernelError::Abi(Errno::EAGAIN))
    }

    /// Envía datos por una conexión establecida.
    ///
    /// Devuelve los bytes aceptados (como mucho un MSS) o `EAGAIN` si el ARP
    /// del peer volvió a fallar.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        poll();
        match tcp_send(port, data) {
            Err(KernelError::WouldBlock) => Err(KernelError::Abi(Errno::EAGAIN)),
            result => result,
        }
    }

    /// Lee datos de la cola RX; `WouldBlock` si aún no hay nada y el peer
    /// sigue abierto, 0 tras FIN/RST.
    ///
    /// Fuera del completion drena la NIC antes de consultar la cola. El
    /// completion de un [`crate::process::Pending::NetRead`] corre con
    /// `PROCESSES` tomado y solo lee lo ya encolado por el drenaje que despertó
    /// al proceso.
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        if !crate::process::completion_active() {
            poll();
        }
        match tcp_recv(port, buf)? {
            Some(len) => Ok(len),
            None if tcp_eof(port) => Ok(0),
            None => Err(KernelError::WouldBlock),
        }
    }

    /// Readiness de lectura (`POLLIN`), incluido el EOF tras FIN/RST.
    ///
    /// Como [`read`](Self::read), no drena la NIC cuando `PROCESSES` está
    /// tomado por el completion de `poll`/`epoll`.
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
        tcp_readable(port)
    }

    /// Readiness de escritura (`POLLOUT`), solo con la conexión establecida.
    pub fn writable(&self) -> bool {
        if !is_up() {
            return false;
        }
        let Some(port) = self.state.lock().port else {
            return false;
        };
        tcp_writable(port)
    }

    /// Dirección local enlazada, o `None` si el socket no tiene puerto.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().port.map(|port| (NET_IP, port))
    }

    /// Peer fijado por [`connect`](Self::connect).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().peer
    }

    /// Cierre best-effort: envía FIN|ACK si el estado lo permite.
    pub fn close(&self) -> KernelResult<()> {
        let Some(port) = self.state.lock().port else {
            return Ok(());
        };
        tcp_close(port)
    }

    /// `shutdown(2)`: `SHUT_WR`/`SHUT_RDWR` cierran; `SHUT_RD` no hace nada.
    pub fn shutdown(&self, how: u64) -> KernelResult<()> {
        if how > 2 {
            return Err(KernelError::InvalidArgument);
        }
        if how != 0 {
            self.close()?;
        }
        Ok(())
    }

    fn connected_port(&self) -> KernelResult<u16> {
        let state = self.state.lock();
        if state.peer.is_none() {
            return Err(KernelError::Abi(Errno::ENOTCONN));
        }
        state.port.ok_or(KernelError::Abi(Errno::ENOTCONN))
    }

    fn release(&self, port: u16) {
        tcp_unbind(port);
        let mut state = self.state.lock();
        if state.port == Some(port) {
            state.port = None;
        }
        state.peer = None;
    }
}

impl Default for TcpSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        let port = self.state.lock().port.take();
        if let Some(port) = port {
            tcp_unbind(port);
        }
    }
}

/// Socket de red de un descriptor: datagramas UDP o stream TCP.
pub enum NetSocket {
    /// Socket de datagramas.
    Udp(UdpSocket),
    /// Socket de stream en modo cliente.
    Tcp(TcpSocket),
}

impl NetSocket {
    /// Lectura de stream/datagrama con la semántica de [`crate::fd::fd_read`].
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Udp(socket) => match socket.recv(buf)? {
                Some((_, _, len)) => Ok(len),
                None => Err(KernelError::WouldBlock),
            },
            Self::Tcp(socket) => socket.read(buf),
        }
    }

    /// Datagrama UDP con origen; `EOPNOTSUPP` en TCP.
    ///
    /// Complementa [`read`](Self::read) para `recvfrom`: el completion de
    /// [`crate::process::Pending::NetRead`] usa este método para escribir el
    /// `sockaddr_in` del emisor.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        match self {
            Self::Udp(socket) => socket.recv_from(buf),
            Self::Tcp(_) => Err(KernelError::Abi(Errno::EOPNOTSUPP)),
        }
    }

    /// Escritura de stream/datagrama con la semántica de [`crate::fd::fd_write`].
    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        match self {
            Self::Udp(socket) => {
                socket.send(data)?;
                Ok(data.len())
            }
            Self::Tcp(socket) => socket.send(data),
        }
    }

    /// Readiness de lectura.
    pub fn readable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.readable(),
            Self::Tcp(socket) => socket.readable(),
        }
    }

    /// Readiness de escritura.
    pub fn writable(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.writable(),
            Self::Tcp(socket) => socket.writable(),
        }
    }

    /// Dirección local enlazada.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Tcp(socket) => socket.local_addr(),
        }
    }

    /// Peer conectado.
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        match self {
            Self::Udp(socket) => socket.peer_addr(),
            Self::Tcp(socket) => socket.peer_addr(),
        }
    }
}

impl core::fmt::Debug for NetSocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Udp(_) => f.write_str("NetSocket::Udp"),
            Self::Tcp(_) => f.write_str("NetSocket::Tcp"),
        }
    }
}
