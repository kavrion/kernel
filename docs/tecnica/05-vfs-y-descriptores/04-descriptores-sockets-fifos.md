# Descriptores, sockets y FIFOs

[← Índice](../05-vfs-y-descriptores.md) · [Anterior: eventfd, timerfd y orden de locks](03-eventfd-timerfd-locks.md) · [Siguiente: Límites, deuda y F6 →](05-limites-deuda-f6.md)

## Tabla de descriptores por proceso

| Rango | Uso |
|---|---|
| 0..=2 | consola inicial (0 lectura, 1/2 escritura); cerrables y duplicables |
| 3..=4095 | ficheros, pipes, sockets, pidfds y duplicados; se asigna el menor fd libre, incluidos 0..=2 |
| >= 4096 | inválido (`-EBADF`) |

La tabla creció de 512 a `FD_MAX = 4096` entradas porque servicios de systemd
y cargas con muchos sockets/eventfds agotan límites menores. Las tablas son
dinámicas: `FD_TABLES` guarda en BSS un array de `MAX_PROCESSES` (2048)
punteros opcionales y `table_mut` asigna en el heap la tabla de
`FD_MAX * 16` = 64 KiB la primera vez que el slot instala o clona
descriptores; los slots sin usar no cuestan tabla. Cada
`FdSlot`
ocupa 16 bytes: `Arc`, flags CLOEXEC y un token `u32` de vida del slot
(`next_slot_token`); `fd_slot_token` lo consulta y `fd_copy` copia el token de
cada slot heredado para que los intereses de `epoll` sigan siendo válidos.
Cerrar y reabrir un número asigna otro token, así que `epoll_ctl` y
`epoll_collect` purgan intereses obsoletos en lugar de devolver `EEXIST` o
notificar eventos de un fd reciclado.

Los hilos no tienen tabla propia: `active_slot`/`current_resource_slot`
resuelven el slot del líder, así que `poll`, `epoll_create1`, `eventfd` y los
wrappers sin slot usan la misma tabla que el resto del grupo. `fd_init(slot)`
instala 0..=2; `fd_copy(parent, child)` clona Arcs y CLOEXEC en un hijo vacío;
`fd_close_all(slot)` limpia slots al salir; `fd_close_cloexec` se ejecuta tras un
`execve` correcto. `open` usa el menor hueco libre y devuelve `-EMFILE` si no
queda ninguno. `dup`, `dup2` y `dup3` comparten el objeto (y por tanto la ruta,
el owner de `flock`, el contador de eventfd, el offset o el extremo de pipe);
`dup2` cierra el destino y es la base de las redirecciones de ash (`>`, `>>`,
`2>`, `> /dev/null`). `fd_dup_from(source_slot, source_fd, destination_slot,
cloexec)` realiza la misma clonación del `Arc<SpinLock<FdObject>>` entre dos
slots bajo un único `FD_TABLES`, sin tomar el lock por objeto y guardando
`CLOEXEC` solo en el slot destino; la usa la entrega `SCM_RIGHTS` cross-slot.
`pipe`/`pipe2` instalan ambos extremos en los dos huecos
más bajos; `fork` comparte los objetos abiertos, no la tabla. Al cerrar
o reemplazar un descriptor, el `FdSlot` removido se dropea **después** de
soltar `FD_TABLES`, porque el `Drop` del último `Arc` de un pipe puede
despertar waiters y tomar `PROCESSES`, y el `Drop` del último `FileObject`
libera su owner de `flock` cuando se destruye el objeto del descriptor.

`pidfd_open` (434) instala un descriptor de proceso en el menor fd libre. El
objeto no es legible ni escribible, comparte identidad con `dup`/`fork` y su
`ino` codifica el PID con un marcador privado; el resto de operaciones usan las
rutas genéricas de `FdObject::CharDevice`. `O_CLOEXEC` es el único flag
aceptado; un PID no positivo o un flag desconocido da `EINVAL`, un PID sin
proceso (incluidos zombies) da `ESRCH` y una tabla llena `EMFILE`. `poll`
informa `POLLIN` cuando el proceso es zombie o ya no existe y cero mientras
vive; la sonda usa `PROCESSES::try_lock` porque puede ejecutarse desde la
finalización de un `Pending`. `pidfd_send_signal` (424) exige `info`/`flags`
nulos, rechaza con `EBADF` los descriptores que no son pidfd y delega en
`send_signal`, conservando `EINVAL`/`ESRCH`. `waitid(P_PIDFD)` resuelve el fd a
su PID antes de tomar `PROCESSES` y reutiliza el escaneo de `P_PID`. La muerte
del proceso no emite un wake propio hacia `poll`/`epoll`: una espera bloqueada
solo reevalúa la readiness cuando otro evento o su deadline la despierta.

La semántica de bloqueo, wake y completado de los pipes está en
`04-ipc-terminal-proc.md`; aquí solo se describe su representación como
descriptor.

## Sockets de red como descriptores

`fd_socket_alloc`, `fd_tcp_socket_alloc`, `fd_icmp_socket_alloc` y
`fd_unix_socket_alloc` instalan un `FdObject::Socket(Arc<NetSocket>)` en el
menor fd libre del líder del grupo; `NetSocket` envuelve UDP, ICMP ping/raw,
TCP, UNIX o netlink. Un descriptor recibido por
`SCM_RIGHTS` comparte exactamente el mismo `FdObject` que el emisor (también
cross-slot), de modo que `SO_DOMAIN`/`SO_TYPE`/`SO_PROTOCOL`/`SO_ACCEPTCONN`/
`SO_PEERCRED`, `accept`/`accept4`, `listen`, `getsockname`/`getpeername`,
`shutdown`, `read`/`write` y `poll` operan sobre el socket real. `socket`
(41) crea `AF_INET` + `SOCK_DGRAM` (UDP o `IPPROTO_ICMP` ping), `SOCK_RAW`
(`IPPROTO_ICMP`, con `CAP_NET_RAW`) o `SOCK_STREAM` (TCP), `AF_UNIX` +
`SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET` (local) y `AF_NETLINK` con
`SOCK_RAW`/`SOCK_DGRAM`. Acepta `SOCK_CLOEXEC` y `SOCK_NONBLOCK` en `type`;
el no-bloqueo se guarda en los sockets UNIX/netlink (UDP/TCP conservan su
política de espera). `fd_socket(slot, fd)` clona el `Arc` y devuelve `-EBADF`
para un fd cerrado o `-ENOTSOCK` si el objeto no es un socket.

`UdpSocket` y `TcpSocket` guardan `{ port: Option<u16>, peer:
Option<(Ipv4Addr, u16)> }` bajo su propio `SpinLock`. El puerto se reserva con
`bind` (0 elige uno efímero) o de forma automática en el primer `send`/`connect`;
`Drop` lo libera con `udp_unbind`/`tcp_unbind`. `dup`/`dup2`/`dup3`/`fork`
comparten el mismo `Arc`, así que comparten puerto, peer y cola; cerrar el
último duplicado libera el puerto. Un `bind` doble devuelve `-EINVAL`, un
puerto ocupado `-EADDRINUSE` y una IP distinta de `0.0.0.0`/`10.0.2.15`
`-EADDRNOTAVAIL`.

Operaciones sobre el descriptor:

| Operación | Comportamiento |
|---|---|
| `read`/`write` | `fd_read`/`fd_write` delegan en `NetSocket::read`/`write`; `read` sin datos duerme con `Pending::NetRead`, TCP devuelve 0 tras FIN/RST y `write` TCP acepta un MSS; UDP `write` usa el peer conectado |
| `recvfrom`/`sendto` | UDP: el primero devuelve el origen y el segundo exige `sockaddr`; TCP: dirección nula usa el stream conectado y `sendto` no nula da `-EISCONN`; AF_UNIX soporta pathname/abstract/`socketpair` y `SOCK_SEQPACKET` (conexión con límites de mensaje, `sendto` con dirección en seqpacket da `-EISCONN`), netlink usa `sockaddr_nl`; `flags` acepta `MSG_DONTWAIT`/`MSG_NOSIGNAL`/`MSG_CMSG_CLOEXEC`; en netlink `MSG_PEEK`/`MSG_PEEK|MSG_TRUNC` no consumen y devuelven `datagram_len` |
| `recvmsg`/`sendmsg` | iovecs y control en todas las familias; `sendmsg` AF_UNIX datagram/stream/seqpacket con `sockaddr_un` o peer y `SCM_RIGHTS` (seqpacket adjunta metadatos a cada mensaje); `recvmsg` entrega `SCM_CREDENTIALS` (netlink/AF_UNIX con `SO_PASSCRED`; en streams son las credenciales del primer byte), `SCM_RIGHTS` (instala el mismo `FdObject` compartido, también cross-slot, `MSG_CMSG_CLOEXEC`, cierra no entregados y marca `MSG_CTRUNC`), cmsgs de timestamp OLD/NEW y `NETLINK_PKTINFO` en netlink; `MSG_PEEK`/`MSG_TRUNC` netlink no consumen y reportan `datagram_len`; `MSG_TRUNC`/`MSG_CTRUNC` (seqpacket consume el mensaje y marca `MSG_TRUNC` si no cabe) |
| `setsockopt`/`getsockopt` | `SOL_SOCKET` (timestamps OLD/NEW, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` estructurales, `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes y mínimos Linux, `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` con `CAP_NET_ADMIN`, `SO_PEERCRED` y `SO_PEERGROUPS` en `AF_UNIX`, con `ERANGE`/`EFAULT`/`ENOTCONN` como Linux), `IPPROTO_IP`/`TCP_NODELAY` y `SOL_NETLINK` ADD/DROP/LIST más booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`; `SO_TYPE` devuelve `SOCK_SEQPACKET` en UNIX seqpacket, `SO_ACCEPTCONN` refleja `listen`; tamaños/punteros inválidos `-EINVAL`/`-EFAULT`, opción desconocida `-ENOPROTOOPT` |
| `lseek` | `-ESPIPE` (no hay cursor) |
| `ioctl` | `-ENOTTY` (no es tty) |
| `getdents` | `-ENOTDIR` |
| `fstat` | `S_IFSOCK \| 0o600`, tamaño 0, metadata sintética |
| `poll`/`epoll` | `NetSocket::readable`/`writable`: UDP e ICMP con datagramas/mensajes/pila, TCP con datos/EOF y `Established`, UNIX con cola/EOF/listener pendiente (stream y seqpacket) y netlink con cola |
| `fcntl`/`flock` | `F_GETFD`/`F_SETFD`, `F_DUPFD*` y `F_GETFL`/`F_SETFL` funcionan; `O_NONBLOCK` se guarda en el socket compartido (UDP/TCP/UNIX/ICMP/netlink); `flock` devuelve `-EINVAL` porque no es `File` |

`setsockopt` (54) y `getsockopt` (55) resuelven el socket y la opción antes de
tocar memoria de usuario para las opciones conocidas; `getsockopt` exige un
`socklen_t` legible con capacidad suficiente, escribe el tamaño exacto (4 u 8
bytes según la opción) y fija `optlen`; nivel/opción desconocidos devuelven
`-ENOPROTOOPT` y un fd no socket `-ENOTSOCK`. La semántica de bloqueo y wake de
`NetRead` está en `04-ipc-terminal-proc.md`; la pila y el driver, en
[`06-virtio/04-net.md`](../06-virtio/04-net.md) y en la documentación de `kernel-net`.

## FIFOs con nombre

Una FIFO es un inodo de tmpfs (`S_IFIFO`) sin buffer propio. Todas las
aperturas del mismo inodo comparten un único `Pipe` de 4 KiB, gestionado por
`fd/fifo.rs`:

```text
FIFOS: SpinLock<BTreeMap<CacheId, Entry>>
Entry { pipe: Weak<Pipe>, read: Weak<PipeReadEnd>, write: Weak<PipeWriteEnd> }
```

El registro solo guarda referencias débiles, así que nunca mantiene vivo un
`Pipe`. `fd_open` detecta `FileType::Fifo` después de `vfs::open_file` y llama a
`fifo::open`; no envuelve la FIFO en `InodeFile`. La clave es el `cache_id` del
inodo, que tmpfs expone por inodo. Reglas:

| Caso | Comportamiento |
|---|---|
| `O_RDONLY`/`O_WRONLY` | se traduce a `FdObject::PipeRead`/`PipeWrite`; el modo de acceso `O_ACCMODE == 3` devuelve `-EINVAL` |
| `O_RDWR` | instala un `FdObject::PipeDual(Arc<PipeDualEnd>)` que cuenta a la vez como lector y escritor del mismo `Pipe`; la apertura nunca bloquea, admite `O_NONBLOCK` y mantiene vivos ambos extremos mientras el descriptor siga abierto (sin EOF ni `EPIPE` prematuros al cerrar otros pares) |
| Primer `open` | crea un `Pipe::create` y registra la entrada; el extremo no solicitado se libera fuera del lock del registro, de modo que un lector sin escritores ve EOF y un escritor sin lectores recibe `-EPIPE`; en `O_RDWR` se adjunta el extremo dual y se liberan los dos originales, dejando un lector y un escritor vivos |
| `open` posterior | reutiliza el `Pipe` vivo y adjunta un extremo con `Pipe::attach_read_fifo`/`attach_write_fifo`/`attach_dual_fifo`; los contadores de readers/writers suben y el flag `O_NONBLOCK` es independiente por apertura |
| `O_NONBLOCK` | se guarda en cada extremo (en el dual se actualiza en ambos con `F_SETFL`); `read`/`write` sobre un FIFO usan `Pending::PipeRead`/`PipeWrite` como los pipes anónimos y devuelven `-EAGAIN` si el extremo es no bloqueante |
| Cierre | el `Drop` del último extremo libera el `Pipe`; la siguiente apertura crea uno nuevo y el registro descarta las entradas muertas con `retain`; cerrar un dual decrementa ambos contadores y despierta a los waiters correspondientes |
| EOF/`EPIPE` | sin escritores, `read` devuelve 0; sin lectores, `write` devuelve `-EPIPE` y encola `SIGPIPE`; el dual cuenta como escritor y lector, así que nunca ve EOF ni `EPIPE` por sus propios extremos |
| `fstat` | al ser `PipeRead`/`PipeWrite`/`PipeDual`, reporta `S_IFIFO \| 0o600` sintético con tamaño 0; el inodo conserva su modo real para `stat` |
| `poll`/`epoll` | reutilizan `fd_poll` sobre el `Pipe`: datos, espacio libre, EOF y peer cerrado; el dual informa `POLLIN`/`POLLOUT` según el buffer compartido |

`open` no bloquea esperando al otro extremo: la primera apertura instala el
extremo y sigue. `lseek` devuelve `-ESPIPE` y `getdents` `-ENOTDIR`, igual que
en un pipe anónimo. Los extremos de FIFO con nombre guardan la clave `flock`
del inodo (`cache_id`), así que `flock` funciona sobre ellos; un pipe anónimo
sigue devolviendo `-EINVAL`.

## fstat y getdents

`stat_fd(fd)` no toma el lock del VFS: resuelve el fd en la tabla del proceso
actual. Consola/PTY devuelven un caracter ficticio `S_IFCHR | 0o620` con ino
`fd + 1` (o el número de par) y metadata por defecto; pipe/epoll y una FIFO
abierta devuelven FIFO `S_IFIFO | 0o600`; un socket devuelve
`S_IFSOCK | 0o600`; un fichero usa
`metadata_for(&**file.inode())`, con uid/gid/nlink/timestamps reales en tmpfs y
overlay; un fd cerrado o fuera de rango devuelve `-EBADF`. La resolución de
rutas, `Metadata` y `statx` se detallan en `01-arranque-y-abi.md`.

`GETDENTS64` usa el offset del `File` como índice del listado: cada llamada
empaqueta los registros que caben, actualiza el offset con `seek` y devuelve
los bytes escritos, o 0 cuando ya no quedan entradas. Si el buffer no admite ni
el primer registro devuelve `-EINVAL`. `GETDENTS` (78) usa el mismo cursor y
las mismas reglas con la cabecera clásica de 18 bytes. El empaquetado wire Linux
está en `repos/abi-linux/src/dispatch/fs/io.rs` (no queda `fd/dirent.rs` en
services); el camino de syscall lee el snapshot compartido de `Inode::readdir_cached()`
(ext4 mantiene el `Arc<Vec<DirEntry>>` en su `DirCache` y lo invalida en cada
mutación; tmpfs usa generación + snapshot; el default envuelve `readdir`) y
empaqueta directamente desde el índice actual sin reconstruir ni clonar el
directorio. Para `/usr/lib` (3598 entradas) el `getdents` cacheado baja de
~386 ms a 0-1 ms en la VM. El registro de `getdents64` es el de Linux x86_64:

| Offset | Campo | Tipo |
|---|---|---|
| 0 | `d_ino` | `u64` |
| 8 | `d_off` | `i64` (índice de la siguiente entrada) |
| 16 | `d_reclen` | `u16` (múltiplo de 8) |
| 18 | `d_type` | `u8` |
| 19 | `d_name` | C-string con NUL, rellenado con ceros |

`d_type`: directorio 4, fichero 8, symlink 10, carácter 2, bloque 6, FIFO 1,
socket 12, desconocido 0. El registro clásico omite `d_type`: `d_ino @0`,
`d_off @8`, `d_reclen @16` y nombre NUL desde 18, rellenado a 8.
