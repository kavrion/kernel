//! Client/server TCP sockets and the UDP/TCP descriptor union.
//!
//! This [`crate::net`] submodule implements the Linux descriptor contract the
//! stack does not model: ephemeral or bound local ports, connected peers, the
//! bounded `connect` handshake loop, passive `listen`/`accept` over the
//! `kernel-net` handles, blocking reads through
//! [`crate::process::Pending::NetRead`]/`NetAccept`, and port release in
//! `Drop`. [`NetSocket`] unifies UDP and TCP sockets for
//! [`crate::fd::FdObject::Socket`].
//!
//! `send`/`write` never sleep: TCP accepts at most one MSS per call and UDP
//! retries a pending ARP a bounded number of times. `connect` returns `EAGAIN`
//! when its bounded drain limit expires so the caller can retry.
//! Retransmission, timers and a dynamic window do not exist yet.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{
    ARP_POLL_LIMIT, Ipv4Addr, NetStack, STACK, SockOptValue, SockOptions, TCP_MAX_BACKLOG,
    TcpAccepted, TcpState, TimestampState, arp_pending, is_up, local_ip, next_hop, poll,
    with_stack,
};

/// Drenajes máximos esperando el SYN|ACK de un `connect` TCP.
///
/// El límite es alto porque el handshake con un peer externo a través de
/// slirp puede tardar cientos de milisegundos; es un busy-poll acotado, no un
/// timeout real. Los peers locales completan en pocos drenajes.
const TCP_CONNECT_POLL_LIMIT: u32 = 1_000_000;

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

/// Reserve `port` as a passive listener with a bounded backlog.
///
/// The backlog is clamped to [`TCP_MAX_BACKLOG`]; the stack requires a free
/// port.
pub fn tcp_listen(port: u16, backlog: usize) -> KernelResult<()> {
    let backlog = backlog.clamp(1, TCP_MAX_BACKLOG);
    with_stack(|stack| stack.tcp_listen_with_backlog(port, backlog))
}

/// Pop one fully established connection from the `port` accept queue.
pub fn tcp_accept(port: u16) -> KernelResult<Option<TcpAccepted>> {
    with_stack(|stack| stack.tcp_accept(port))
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

/// Copia datos TCP encolados sin consumirlos (`MSG_PEEK`).
pub fn tcp_peek(port: u16, buf: &mut [u8]) -> KernelResult<Option<usize>> {
    with_stack(|stack| stack.tcp_peek(port, buf))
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

/// Mutable state of one [`TcpSocket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpStateCell {
    /// Stack handle: local port, accepted handle or listening port.
    port: Option<u16>,
    peer: Option<(Ipv4Addr, u16)>,
    /// Listener wire port; for an accepted connection it differs from the
    /// ephemeral handle stored in `port`.
    local_port: Option<u16>,
    /// The socket sits in the `kernel-net` passive table.
    listening: bool,
    /// `accept4`'s `SOCK_NONBLOCK`: stored on the accepted descriptor.
    nonblock: bool,
}

/// Client/server TCP socket of the Linux ABI over the global stack.
///
/// `connect` performs the active open with [`net::tcp_connect`], tolerates a
/// pending ARP and drains the stack until [`TcpState::Established`] with a
/// bounded limit. If the handshake does not finish it returns `EAGAIN` and
/// releases the port so the caller can retry. `listen` reserves the passive
/// listener and `accept` pops an accepted handle; `read` returns `WouldBlock`
/// without data (the descriptor turns it into a blocking `Pending::NetRead`),
/// 0 after FIN/RST, and `write` accepts at most one MSS without sleeping.
///
/// The port/handle is reserved in the stack on bind, connect, listen or
/// accept and released in `Drop`, so descriptor duplicates share the same
/// socket and peer.
pub struct TcpSocket {
    state: SpinLock<TcpStateCell>,
    options: SpinLock<SockOptions>,
}

impl TcpSocket {
    /// Crea un socket TCP sin puerto ni peer.
    pub const fn new() -> Self {
        Self {
            state: SpinLock::new(TcpStateCell {
                port: None,
                peer: None,
                local_port: None,
                listening: false,
                nonblock: false,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Wrap a handle returned by `tcp_accept`.
    ///
    /// `local_port` is the listening port carried in the TCP header and
    /// `nonblock` is the `SOCK_NONBLOCK` flag requested through `accept4`.
    pub fn from_accepted(accepted: TcpAccepted, local_port: u16, nonblock: bool) -> Self {
        Self {
            state: SpinLock::new(TcpStateCell {
                port: Some(accepted.handle),
                peer: Some((accepted.remote_ip, accepted.remote_port)),
                local_port: Some(local_port),
                listening: false,
                nonblock,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Bind the socket to `ip:port` before connecting.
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

    /// Put the socket in passive mode with a bounded backlog.
    ///
    /// An unbound socket reserves an ephemeral port. The stack keeps the
    /// `bind` reservation in the connection table, so it is released before
    /// creating the listener; if registration fails the port is restored.
    /// Repeating `listen` on the same socket is a no-op.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let mut state = self.state.lock();
        if state.listening {
            return Ok(());
        }
        if state.peer.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        let was_bound = state.port.is_some();
        let port = match state.port {
            Some(port) => {
                match tcp_state(port) {
                    Some(TcpState::Closed) => {}
                    Some(_) => return Err(KernelError::Abi(Errno::EISCONN)),
                    None => return Err(KernelError::Abi(Errno::ENETDOWN)),
                }
                tcp_unbind(port);
                port
            }
            None => {
                let port = tcp_alloc()?;
                tcp_unbind(port);
                port
            }
        };
        match tcp_listen(port, backlog) {
            Ok(()) => {
                state.port = Some(port);
                state.local_port = Some(port);
                state.listening = true;
                Ok(())
            }
            Err(error) => {
                if was_bound {
                    let _ = tcp_bind(port);
                }
                Err(error)
            }
        }
    }

    /// Pop an established connection from the listener.
    ///
    /// `Ok(None)` means the accept queue is empty; the syscall turns it into a
    /// blocking `Pending::NetAccept`. The new [`TcpSocket`] uses the accepted
    /// handle for `tcp_send`/`tcp_recv` but keeps the listening port for
    /// `getsockname`. Outside completion it drains the NIC to see frames that
    /// already arrived.
    pub fn accept(&self, nonblock: bool) -> KernelResult<Option<Self>> {
        let (port, local_port) = {
            let state = self.state.lock();
            if !state.listening {
                return Err(KernelError::InvalidArgument);
            }
            let Some(port) = state.port else {
                return Err(KernelError::InvalidArgument);
            };
            (port, state.local_port.unwrap_or(port))
        };
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        if !crate::process::completion_active() {
            poll();
        }
        match tcp_accept(port)? {
            Some(accepted) => Ok(Some(Self::from_accepted(accepted, local_port, nonblock))),
            None => Ok(None),
        }
    }

    /// Envía datos por una conexión establecida.
    ///
    /// Devuelve los bytes aceptados (como mucho un MSS). Un ARP caducado se
    /// resuelve de forma acotada antes de reintentar, igual que en UDP; si el
    /// peer no responde devuelve `EAGAIN`.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        let peer = self.peer_addr().ok_or(KernelError::Abi(Errno::ENOTCONN))?.0;
        super::send_with_arp_retry_generic(peer, || {
            poll();
            match tcp_send(port, data) {
                Err(KernelError::WouldBlock) => Err(KernelError::WouldBlock),
                result => result,
            }
        })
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

    /// Copia datos de la cola RX sin consumirlos (`MSG_PEEK`).
    ///
    /// No modifica la cola ni marca actualización de ventana. Con EOF y cola
    /// vacía devuelve 0; si no hay datos ni EOF devuelve `WouldBlock`.
    pub fn peek(&self, buf: &mut [u8]) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        if !crate::process::completion_active() {
            poll();
        }
        match tcp_peek(port, buf)? {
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

    /// Bound local address, or `None` when the socket has no port.
    ///
    /// For an accepted connection this reports the listening port, not the
    /// internal handle used by the stack.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        let state = self.state.lock();
        state
            .local_port
            .or(state.port)
            .map(|port| (local_ip(), port))
    }

    /// Peer fijado por [`connect`](Self::connect).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().peer
    }

    /// Whether `listen` put the socket in passive mode.
    pub fn is_listening(&self) -> bool {
        self.state.lock().listening
    }

    /// Stored `O_NONBLOCK`/`SOCK_NONBLOCK` state shared by descriptor aliases.
    pub fn nonblock(&self) -> bool {
        self.state.lock().nonblock
    }

    /// Update the `O_NONBLOCK` status flag of this open socket description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().nonblock = nonblock;
    }

    /// Store one `setsockopt` value on this TCP socket.
    ///
    /// The value is only recorded; queue sizes and timeouts are hints in this
    /// phase. Unsupported level/option pairs keep the `ENOPROTOOPT` of
    /// [`SockOptions::set`]; `TCP_NODELAY` is accepted because this is a
    /// stream socket.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, true)
    }

    /// Answer one stored `getsockopt` value on this TCP socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, true)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
    }

    /// Best-effort close: send FIN|ACK when the state allows it.
    ///
    /// A listener sends no FIN; its `Drop` removes the listener and children.
    pub fn close(&self) -> KernelResult<()> {
        let (port, listening) = {
            let state = self.state.lock();
            (state.port, state.listening)
        };
        let Some(port) = port else {
            return Ok(());
        };
        if listening {
            return Ok(());
        }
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
        state.local_port = None;
        state.listening = false;
        state.nonblock = false;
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
