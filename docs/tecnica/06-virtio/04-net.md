# virtio-net legacy (`virtio_net.rs`)

Índice: [06 — virtio y red](../06-virtio.md).

## Alcance

Driver mínimo para el dispositivo legacy virtio-net 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1000`), el que expone QEMU con
`-device virtio-net-pci,disable-modern=on` y `-netdev user`. Se inicializa en
`kernel_main` después de `virtio_rng::init()` y antes de `net::init`/procesos.
Expone la interfaz `eth0` como `kernel_net::NetDevice`; no hay IRQ, offloads ni
pila dentro del driver.

## Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32, funciones 0..8 si el
   bit 7 de `header_type` está activo). Un `0x1AF4:0x1000` es el objetivo;
   `0x1AF4:0x1041` (moderno) registra
   `kernel: virtio-net modern not supported` y devuelve `NotSupported`. Sin
   coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige I/O (`bit0=1`), toma `base = bar & !3` y comprueba
   que la ventana de 0x1C bytes cabe en los 16 bits de puertos.
3. Activa I/O space y bus master en `command` (`0x04`).
4. Reserva antes de tocar el dispositivo dos `DmaBuffer` contiguos de 4 páginas
   (16 KiB): uno para RX y otro para TX. Un fallo devuelve `NoMemory` y el
   dispositivo queda reseteado.
5. Secuencia legacy: status `0`, `ACKNOWLEDGE|DRIVER`, lectura de features y
   negociación de `VIRTIO_NET_F_MAC` (`1 << 5`) si el dispositivo la ofrece.
6. Lee el `Queue Size` de las colas 0 (RX) y 1 (TX). Debe ser potencia de dos
   entre 8 y 256; QEMU legacy anuncia 256. Publica el PFN de cada buffer y lee
   la MAC de los dos primeros dwords del device config (`MAC_OFFSET = 0`, seis
   bytes bajos en little-endian). Escribe `DRIVER_OK` y publica el primer
   descriptor RX antes de volver.
7. `init()` guarda el dispositivo en `SpinLock<Option<Arc<VirtioNet>>>` y es
   idempotente: las llamadas posteriores devuelven el mismo `Arc` sin
   reescanear PCI ni rearmar las colas.

## Layout de las colas

Cada cola tiene su propio `DmaBuffer` de 4 páginas. El tamaño se toma del
dispositivo y el layout no se negocia:

| Tamaño | Descriptores | Available | Used | Datos | Fin |
|---:|---:|---:|---:|---:|---:|
| 8 | 0 | 128 | 4096 | 4176 | 6224 |
| 128 | 0 | 2048 | 4096 | 5136 | 7184 |
| 256 | 0 | 4096 | 8192 | 10256 | 12304 |

La tabla de descriptores empieza en el PFN, available se alinea a 2, used a
4096 (`PAGE_SIZE`) y el buffer de datos a 16. El buffer de datos es de 2048
bytes y debe caber en la ventana de 16 KiB; `RingLayout::for_size` rechaza
tamaños no potencia de dos, fuera de `8..=256` o que no quepan.

## Cabecera virtio-net

La cabecera legacy sin buffers fusionables mide 10 bytes y se escribe a cero
(sin offloads, GSO ni checksum):

```text
flags u8   gso_type u8   hdr_len u16   gso_size u16   csum_start u16   csum_offset u16
```

`NetHeader::ZERO` produce `[0u8; 10]`; el test fija offsets y tamaño. El
dispositivo entrega en RX una trama completa precedida por esa cabecera; el
driver copia solo la trama.

## TX y RX

- **TX**: `Queue::submit_tx` valida `1..=MTU+14` (hasta 1514 bytes), escribe la
  cabecera y la trama en el buffer, publica el descriptor 0 (sin `WRITE` ni
  `NEXT`) y notifica la cola 1. `DeviceState::send` hace fence, notifica y hace
  polling de `used.idx` con un límite de 10M iteraciones; exige `id == 0`. Un
  timeout marca el dispositivo `FAILED` y devuelve `Timeout`.
- **RX**: `Queue::take_rx` compara `used.idx` con `last_used`; una diferencia
  distinta de 1 es `Corrupted`. `DeviceState::recv` valida que la longitud del
  used esté entre 10 y 2048, copia la trama desde `data + 10` y rearma el
  descriptor RX **antes** de devolver, incluso si el buffer del llamador era
  corto o el completion malformado. Después hace fence y notifica la cola 0.
- Ambas direcciones leen el ISR (read-to-clear) aunque no haya IRQ. El
  `SpinLock` del `DeviceState` serializa el driver: solo hay una operación en
  vuelo.

## API e integración

- `pub fn init() -> KernelResult<Option<Arc<VirtioNet>>>`: idempotente;
  `Ok(None)` sin dispositivo legacy y error para moderno/BAR/cola inválidos.
- `VirtioNet` implementa `NetDevice`: `name() = "eth0"`, MAC de configuración,
  `mtu() = 1500`, flags `UP | BROADCAST | RUNNING`, `send` y `recv`
  sincrónicos.
- `format_mac(mac, &mut [u8; 17])` es `pub(crate)` y lo usa el wiring para
  imprimir `kernel: virtio-net mac=aa:bb:cc:dd:ee:ff`.

Logs del arranque:

- `kernel: virtio-net mac=<mac>` si `init()` devuelve un dispositivo;
- `kernel: virtio-net none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-net error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.).

Ningún fallo bloquea el boot.

`net::init()` prueba virtio-net y, si devuelve `Ok(None)`, el fallback e1000e
(`repos/services/src/e1000e.rs`); envuelve el `Arc` en el enum `Nic` y construye una
única `NetStack<Nic>` con la configuración DHCP o el fallback estático
`10.0.2.15/24`, gateway `10.0.2.2` y DNS `10.0.2.3`. Los logs son
`kernel: e1000e mac=... link=...`/`none`/`error` cuando aplica,
`kernel: net device=virtio|e1000e`, `kernel: net ok`, `kernel: net none` o
`kernel: net error`. Sobre esa pila, `repos/services/src/net.rs` (con `net/udp_socket.rs`) implementa
`UdpSocket`/`IcmpSocket`/`TcpSocket`/`NetSocket`/`UnixSocket`, las syscalls
41-55, los flags de `socket` (`SOCK_CLOEXEC`/`SOCK_NONBLOCK`) e
`IPPROTO_TCP`/`IPPROTO_UDP`/`IPPROTO_ICMP`; los sockets ICMP incluyen ping
`SOCK_DGRAM` (id/checksum del kernel), `SOCK_RAW` con `CAP_NET_RAW` y entrega
local de loopback/IP propia; `setsockopt`/`getsockopt` cubren timestamps
OLD/NEW, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_PEERCRED`, `SO_PEERGROUPS`,
`SO_KEEPALIVE`/`TCP_KEEP*`, `SO_RCVBUF`/`SO_SNDBUF`, `SO_BINDTODEVICE`,
`SO_PRIORITY`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, `IP_TOS`/`IP_RECVTTL`/`IP_RETOPTS`/
`IP_PKTINFO`, `SO_ERROR`, `TCP_NODELAY`, `*BUFFORCE`,
`SO_ATTACH_FILTER`/`SO_DETACH_FILTER` y `SOL_NETLINK`; `sendmsg`/`recvmsg`
están cableados para todas las familias, con `sendmsg` AF_UNIX a
`sockaddr_un`/peer y `SCM_RIGHTS` en ambos sentidos; `sendto`/`recvfrom` sobre
TCP con dirección nula usan el stream conectado y `MSG_PEEK`/`MSG_DONTWAIT`
funcionan en TCP. La pila TCP es fiable (retransmisión SYN/datos/FIN, RTO/RTT,
reensamblado fuera de orden, ventana del peer y `window scale` del peer,
congestión mínima, keepalive, `TIME_WAIT`, errores ICMP a sockets y cola de
envío de 128 KiB/`SO_SNDBUF`); `net/dhcp_runtime.rs` renueva/rebindea el lease
y aplica IP/máscara/gateway/DNS a `NetConfig`; el modelo neutral de inventario
y rutas vive en `kernel_net::network`/`netlink::route` (sin wire rtnetlink ni
`network/convert.rs`), `abi-linux/src/dispatch/net/netlink/route/linux.rs`
traduce el protocolo Linux y `services/net/route.rs` aplica semánticamente las
mutaciones (`link/addr/route/neigh`) a la pila viva y a la caché ARP. El bloqueo es `Pending::NetRead`/`NetAccept` (ver
`04-ipc-terminal-proc.md` y `05-vfs-y-descriptores.md`). El smoke
`net-smoke.py` valida UDP echo, `tcp-smoke.py` el cliente TCP,
`e1000e-smoke.py` el fallback sin virtio-net y `xpm-net-smoke.py` la
sincronización/búsqueda HTTP de `xpm` con QEMU user-mode networking.

## Limitaciones

- Solo transporte PCI legacy 0.9; no se soporta `0x1041`/virtio 1.0, MMIO ni
  MSI-X.
- Sin IRQ: TX hace polling síncrono con un límite de 10M iteraciones y RX
  consulta el used ring.
- Una operación en vuelo por dirección y una sola cola RX/TX; sin buffers RX
  fusionables, GSO, checksum offload ni control de link.
- MTU fija de 1500 y una sola interfaz; la configuración IP puede cambiar por
  DHCP/rtnetlink, pero no hay rutas múltiples ni IPv6. El RX usa un único
  buffer virtio: las ráfagas que QEMU no puede entregar se recuperan por
  retransmisión TCP.
- Los dos `DmaBuffer` de 4 páginas no se liberan: no hay API de liberación de
  frames para DMA.

## Guía de uso

La guía de la pila y los smokes están en
[08 — drivers y red](../../08-drivers-y-red.md#red-virtio-net-e1000e-pila-ipv4-y-sockets);
el bloqueo y el wake de `Pending::NetRead`, en
[04 — IPC, terminal y /proc](../04-ipc-terminal-proc.md#red-y-multiplexación);
los sockets como descriptores, en
[05 — VFS y descriptores](../05-vfs-y-descriptores/04-descriptores-sockets-fifos.md#sockets-de-red-como-descriptores).
