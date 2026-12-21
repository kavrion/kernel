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
//! The stack itself owns retransmission, RTT/RTO timers, out-of-order
//! reassembly, peer-window tracking, congestion control, keepalive and
//! `TIME_WAIT`; this layer applies socket options (`SO_KEEPALIVE`/`TCP_KEEP*`,
//! `SO_SNDBUF`/`SO_RCVBUF`, `IP_TOS`, `SO_BINDTODEVICE`, timeout hints) and
//! maps asynchronous errors to `SO_ERROR`/I/O results.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{
    ARP_POLL_LIMIT, Ipv4Addr, NetStack, STACK, SockOptValue, SockOptions, TCP_MAX_BACKLOG,
    TcpAccepted, TcpState, TimestampState, arp_pending, bind_device_allows, is_up, local_ip,
    next_hop, poll, recv_deadline, tcp_clear_keepalive, tcp_error, tcp_set_keepalive,
    tcp_set_recv_buffer, tcp_set_send_buffer, tcp_set_tos, tcp_take_error, with_stack,
};

/// Default connect wait budget when `SO_SNDTIMEO` is zero.
const TCP_CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Busy-poll iteration guard for the connect handshake loop.
const TCP_CONNECT_POLL_LIMIT: u32 = 2_000_000;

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

/// Envía datos TCP; devuelve los bytes aceptados en la cola de envío.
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

/// Generación monótona de actividad RX para `EPOLLET`.
pub fn tcp_activity(port: u16) -> Option<u64> {
    STACK
        .lock()
        .as_ref()
        .and_then(|stack| stack.tcp_poll_activity(port))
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
    /// Explicit local bind address, when not wildcard.
    bound_ip: Option<Ipv4Addr>,
    /// Listener wire port; for an accepted connection it differs from the
    /// ephemeral handle stored in `port`.
    local_port: Option<u16>,
    /// The socket sits in the `kernel-net` passive table.
    listening: bool,
    /// `accept4`'s `SOCK_NONBLOCK`: stored on the accepted descriptor.
    nonblock: bool,
}

/// Client/server TCP socket of the Linux ABI over the global stack.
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
                bound_ip: None,
                local_port: None,
                listening: false,
                nonblock: false,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Wrap a handle returned by `tcp_accept`.
    pub fn from_accepted(accepted: TcpAccepted, local_port: u16, nonblock: bool) -> Self {
        Self {
            state: SpinLock::new(TcpStateCell {
                port: Some(accepted.handle),
                peer: Some((accepted.remote_ip, accepted.remote_port)),
                bound_ip: None,
                local_port: Some(local_port),
                listening: false,
                nonblock,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Bind the socket to `ip:port` before connecting.
    ///
    /// Accepts `0.0.0.0`, the active interface IP and loopback addresses.
    pub fn bind(&self, ip: Ipv4Addr, port: u16) -> KernelResult<()> {
        if !ip.is_unspecified() && ip != local_ip() && !ip.is_loopback() {
            return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
        }
        let bind_device = {
            let options = self.options.lock();
            alloc::string::String::from(options.bind_device())
        };
        if !bind_device.is_empty() {
            if bind_device == "lo" && !ip.is_unspecified() && !ip.is_loopback() {
                return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
            }
            if bind_device != "lo" && ip.is_loopback() {
                return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
            }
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
        if !ip.is_unspecified() {
            state.bound_ip = Some(ip);
        }
        drop(state);
        self.sync_options(port);
        Ok(())
    }

    /// Abre una conexión activa al peer `dst`.
    ///
    /// El handshake lo conduce la pila con retransmisión del SYN y RTO real;
    /// este bucle acotado drena la pila hasta `Established`, `Closed` o el
    /// timeout de `SO_SNDTIMEO` (5 s por defecto) y devuelve el error real
    /// (`ECONNREFUSED`, `ETIMEDOUT`, `EHOSTUNREACH`, ...).
    pub fn connect(&self, dst: (Ipv4Addr, u16)) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let options = *self.options.lock();
        if !bind_device_allows(&options, dst.0) {
            return Err(KernelError::Abi(Errno::ENODEV));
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

        let timeout_ms = if options.send_timeout_ms() == 0 {
            TCP_CONNECT_TIMEOUT_MS
        } else {
            options.send_timeout_ms()
        };
        let deadline = kernel_core::arch::monotonic_nanos()
            .saturating_add(timeout_ms.saturating_mul(1_000_000));
        let mut polls = 0u32;
        loop {
            match tcp_state(port) {
                Some(TcpState::Established) => {
                    let mut state = self.state.lock();
                    state.port = Some(port);
                    state.peer = Some(dst);
                    drop(state);
                    self.sync_options(port);
                    return Ok(());
                }
                Some(TcpState::Closed) => {
                    let error = tcp_take_error(port).unwrap_or(Errno::ECONNREFUSED);
                    self.release(port);
                    return Err(KernelError::Abi(error));
                }
                _ => {}
            }
            if polls >= TCP_CONNECT_POLL_LIMIT || kernel_core::arch::monotonic_nanos() >= deadline {
                break;
            }
            polls = polls.saturating_add(1);
            poll();
            core::hint::spin_loop();
        }
        self.release(port);
        Err(KernelError::Abi(Errno::EAGAIN))
    }

    /// Put the socket in passive mode with a bounded backlog.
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
    /// Acepta hasta el hueco de la cola de envío (128 KiB por defecto o
    /// `SO_SNDBUF`) y devuelve los bytes aceptados. Un ARP pendiente se espera
    /// de forma acotada; si la cola está llena y hay `SO_SNDTIMEO`, espera
    /// hasta ese plazo antes de devolver `EAGAIN`.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        if let Some(errno) = tcp_error(port) {
            let _ = tcp_take_error(port);
            return Err(KernelError::Abi(errno));
        }
        let peer = self.peer_addr().ok_or(KernelError::Abi(Errno::ENOTCONN))?.0;
        let options = *self.options.lock();
        if !bind_device_allows(&options, peer) {
            return Err(KernelError::Abi(Errno::ENODEV));
        }
        let deadline = recv_deadline(options.send_timeout_ms());
        let hop = next_hop(peer);
        loop {
            match tcp_send(port, data) {
                Ok(accepted) => return Ok(accepted),
                Err(KernelError::WouldBlock) => {
                    if arp_pending(hop) {
                        if !wait_for_arp(hop) {
                            return Err(KernelError::Abi(Errno::EAGAIN));
                        }
                        continue;
                    }
                    if self.nonblock() {
                        return Err(KernelError::Abi(Errno::EAGAIN));
                    }
                    let Some(deadline) = deadline else {
                        return Err(KernelError::WouldBlock);
                    };
                    if crate::process::completion_active()
                        || kernel_core::arch::monotonic_nanos() >= deadline
                    {
                        return Err(KernelError::Abi(Errno::EAGAIN));
                    }
                    poll();
                    core::hint::spin_loop();
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Lee datos de la cola RX; `WouldBlock` si aún no hay nada y el peer
    /// sigue abierto, 0 tras FIN, error real si la conexión fue reseteada.
    pub fn read(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.read_inner(buf, false)
    }

    /// Read honoring `MSG_DONTWAIT` (never waits for `SO_RCVTIMEO`).
    pub fn read_nonblock(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.read_inner(buf, true)
    }

    fn read_inner(&self, buf: &mut [u8], nonblock: bool) -> KernelResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        let deadline = if nonblock {
            None
        } else {
            recv_deadline(self.options.lock().recv_timeout_ms())
        };
        if !crate::process::completion_active() {
            poll();
        }
        loop {
            match tcp_recv(port, buf)? {
                Some(len) => return Ok(len),
                None if tcp_eof(port) => {
                    if let Some(errno) = tcp_take_error(port) {
                        return Err(KernelError::Abi(errno));
                    }
                    return Ok(0);
                }
                None => {
                    if let Some(errno) = tcp_error(port) {
                        let _ = tcp_take_error(port);
                        return Err(KernelError::Abi(errno));
                    }
                    if nonblock || self.nonblock() {
                        return Err(KernelError::WouldBlock);
                    }
                    let Some(deadline) = deadline else {
                        return Err(KernelError::WouldBlock);
                    };
                    if crate::process::completion_active()
                        || kernel_core::arch::monotonic_nanos() >= deadline
                    {
                        return Err(KernelError::WouldBlock);
                    }
                    poll();
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Copia datos de la cola RX sin consumirlos (`MSG_PEEK`).
    pub fn peek(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.peek_inner(buf, false)
    }

    /// Peek honoring `MSG_DONTWAIT` (never waits for `SO_RCVTIMEO`).
    pub fn peek_nonblock(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.peek_inner(buf, true)
    }

    fn peek_inner(&self, buf: &mut [u8], nonblock: bool) -> KernelResult<usize> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let port = self.connected_port()?;
        let deadline = if nonblock {
            None
        } else {
            recv_deadline(self.options.lock().recv_timeout_ms())
        };
        if !crate::process::completion_active() {
            poll();
        }
        loop {
            match tcp_peek(port, buf)? {
                Some(len) => return Ok(len),
                None if tcp_eof(port) => return Ok(0),
                None => {
                    if nonblock || self.nonblock() {
                        return Err(KernelError::WouldBlock);
                    }
                    let Some(deadline) = deadline else {
                        return Err(KernelError::WouldBlock);
                    };
                    if crate::process::completion_active()
                        || kernel_core::arch::monotonic_nanos() >= deadline
                    {
                        return Err(KernelError::WouldBlock);
                    }
                    poll();
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Generación de actividad RX de la conexión para `EPOLLET`.
    pub fn edge_activity(&self) -> Option<u64> {
        let port = self.state.lock().port?;
        tcp_activity(port)
    }

    /// Readiness de lectura (`POLLIN`), incluido el EOF tras FIN/RST.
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

    /// Readiness de escritura (`POLLOUT`), con hueco en la cola de envío.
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
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        let state = self.state.lock();
        state
            .local_port
            .or(state.port)
            .map(|port| (state.bound_ip.unwrap_or(local_ip()), port))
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

    /// Store one `setsockopt` value and push applicable options to the stack.
    pub fn set_option(&self, level: u64, optname: u64, value: SockOptValue) -> Result<(), Errno> {
        self.options.lock().set(level, optname, value, true)?;
        if let Some(port) = self.state.lock().port {
            self.sync_options(port);
        }
        Ok(())
    }

    /// Answer one stored `getsockopt` value on this TCP socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, true)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
    }

    /// Take and clear the asynchronous socket error for `SO_ERROR`.
    pub fn take_error(&self) -> Option<Errno> {
        let port = self.state.lock().port?;
        tcp_take_error(port)
    }

    /// Best-effort close: send FIN|ACK when the state allows it.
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

    /// Apply the stored socket options to the stack connection `port`.
    fn sync_options(&self, port: u16) {
        let options = *self.options.lock();
        if options.keepalive() {
            tcp_set_keepalive(
                port,
                options.keepalive_idle_ms(),
                options.keepalive_interval_ms(),
                options.keepalive_count(),
            );
        } else {
            tcp_clear_keepalive(port);
        }
        tcp_set_send_buffer(port, options.send_buf());
        tcp_set_recv_buffer(port, options.recv_buf());
        tcp_set_tos(port, options.tos());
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
        state.bound_ip = None;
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
