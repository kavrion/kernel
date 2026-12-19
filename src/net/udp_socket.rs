//! Descriptor-facing UDP socket over the global IPv4 stack.

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{
    Ipv4Addr, SockOptValue, SockOptions, TimestampState, bind_device_allows, is_up, local_ip, poll,
    recv_deadline, send_with_arp_retry, udp_alloc, udp_bind, udp_readable, udp_recv, udp_set_tos,
    udp_take_error, udp_unbind,
};

/// Estado mutable de un [`UdpSocket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UdpState {
    port: Option<u16>,
    bound_ip: Option<Ipv4Addr>,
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
                bound_ip: None,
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
            udp_alloc()?
        } else {
            udp_bind(port)?;
            port
        };
        state.port = Some(port);
        if !ip.is_unspecified() {
            state.bound_ip = Some(ip);
        }
        drop(state);
        let tos = self.options.lock().tos();
        udp_set_tos(port, tos);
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
        let options = *self.options.lock();
        if !bind_device_allows(&options, dst.0) {
            return Err(KernelError::Abi(Errno::ENODEV));
        }
        udp_set_tos(local, options.tos());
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
        self.recv_inner(buf, false)
    }

    /// Receive honoring `MSG_DONTWAIT` (never waits for `SO_RCVTIMEO`).
    pub fn recv_nonblock(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        self.recv_inner(buf, true)
    }

    fn recv_inner(
        &self,
        buf: &mut [u8],
        nonblock: bool,
    ) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let Some(port) = self.state.lock().port else {
            return Ok(None);
        };
        let peer = self.state.lock().peer;
        if let Some(errno) = udp_take_error(port) {
            return Err(KernelError::Abi(errno));
        }
        let deadline = if nonblock {
            None
        } else {
            recv_deadline(self.options.lock().recv_timeout_ms())
        };
        if !crate::process::completion_active() {
            poll();
        }
        loop {
            match udp_recv(port, buf)? {
                Some((src, src_port, len)) => {
                    if peer.is_none_or(|(ip, port)| ip == src && port == src_port) {
                        return Ok(Some((src, src_port, len)));
                    }
                }
                None => {
                    if nonblock {
                        return Ok(None);
                    }
                    let Some(deadline) = deadline else {
                        return Ok(None);
                    };
                    if crate::process::completion_active()
                        || kernel_core::arch::monotonic_nanos() >= deadline
                    {
                        return Ok(None);
                    }
                    poll();
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Recibe un datagrama sin filtrar por peer y devuelve su origen.
    ///
    /// Como [`recv`](Self::recv), no drena la NIC cuando corre desde el
    /// completion de un [`crate::process::Pending::NetRead`].
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        self.recv_from_inner(buf, false)
    }

    /// Receive without peer filtering honoring `MSG_DONTWAIT`.
    pub fn recv_from_nonblock(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        self.recv_from_inner(buf, true)
    }

    fn recv_from_inner(
        &self,
        buf: &mut [u8],
        nonblock: bool,
    ) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        if !is_up() {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let Some(port) = self.state.lock().port else {
            return Ok(None);
        };
        if let Some(errno) = udp_take_error(port) {
            return Err(KernelError::Abi(errno));
        }
        let deadline = if nonblock {
            None
        } else {
            recv_deadline(self.options.lock().recv_timeout_ms())
        };
        if !crate::process::completion_active() {
            poll();
        }
        loop {
            if let Some(value) = udp_recv(port, buf)? {
                return Ok(Some(value));
            }
            if nonblock {
                return Ok(None);
            }
            let Some(deadline) = deadline else {
                return Ok(None);
            };
            if crate::process::completion_active()
                || kernel_core::arch::monotonic_nanos() >= deadline
            {
                return Ok(None);
            }
            poll();
            core::hint::spin_loop();
        }
    }

    /// Dirección local enlazada, o `None` si el socket no tiene puerto.
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        let state = self.state.lock();
        state
            .port
            .map(|port| (state.bound_ip.unwrap_or(local_ip()), port))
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
        self.options.lock().set(level, optname, value, false)?;
        let port = self.state.lock().port;
        if let Some(port) = port {
            let tos = self.options.lock().tos();
            udp_set_tos(port, tos);
        }
        Ok(())
    }

    /// Answer one stored `getsockopt` value on this UDP socket.
    pub fn get_option(&self, level: u64, optname: u64) -> Result<SockOptValue, Errno> {
        self.options.lock().get(level, optname, false)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
    }

    /// Take and clear the asynchronous socket error (`SO_ERROR`).
    pub fn take_error(&self) -> Option<Errno> {
        let port = self.state.lock().port?;
        udp_take_error(port)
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
