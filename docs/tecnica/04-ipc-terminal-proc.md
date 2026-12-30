# 04 — IPC, terminal y /proc

Multiplexación de descriptores, wake de red, futex privado, pipes bloqueantes,
PTY con job control, `/dev/tty` y `/proc` dinámico.

> **Ubicación tras el split (2026-12-28):** `fd/`, `process/pending/`, `pty`,
> `console`/`console_io`, `net/`, `proc_backend` y los helpers
> `poll_support`/`select`/`sysvipc` viven en `repos/services/src/`
> (`kernel-services`, reexportado por `kernel`); su ABI Linux
> (`poll`/`epoll`/`select`, `ioctl` de terminal, `read`/`write` de fds) vive en
> `repos/abi-linux/src/dispatch/` y se enlaza con `--features abi-linux`.
> Las vistas Linux de `/proc`, `/sys`, cgroup2, devfs, devpts y `/dev/kmsg`
> viven en `abi-linux/src/linux_views/` y se instalan con
> `linux_views::install()`; `kernel-fs` conserva contenedores/hooks neutrales
> con fallbacks vacíos (`sysfs/fallback.rs`) y `services/src/vfs/state/test_support.rs`
> aporta el catálogo de nodos Linux solo en tests. El keymap ASCII/terminal
> está en `services/src/console/keymap.rs`; `Inode::is_terminal()` clasifica
> consola y los layouts Linux `pollfd`/`epoll_event`/`fd_set` están en
> `abi-linux/src/dispatch/{poll,select}.rs`.

## poll, ppoll y epoll

`poll` (7), `ppoll` (271) y la familia `epoll` básica comparten `fd_poll`. El
array de `poll` es una secuencia de `struct pollfd` x86_64 de 8 bytes (`fd:
i32`, `events: i16`, `revents: i16`); `nfds > 1024` devuelve `-EINVAL` y un
array fuera de la ventana `-EFAULT`.

Readiness por objeto:

| Objeto | `revents` |
|---|---|
| consola | `POLLIN` si el fd tiene `read`, `POLLOUT` si tiene `write` |
| fichero/directorio/dispositivo de carácter | los bits `POLLIN`/`POLLOUT` solicitados: nunca bloquean |
| pipe de lectura | `POLLIN` si hay datos o EOF (sin writers) y `POLLHUP` si no quedan writers |
| pipe de escritura | `POLLOUT` si hay espacio y readers, `POLLERR`/`POLLHUP` si no quedan readers |
| eventfd | `POLLIN` si el contador no es cero; `POLLOUT` si no ha llegado a `u64::MAX - 1` |
| pidfd | `POLLIN` si el proceso es zombie o ya no existe; cero mientras vive |
| socket UDP | `POLLIN` si hay datagramas en la cola; `POLLOUT` si la pila existe |
| socket TCP | `POLLIN` con datos o EOF (FIN/RST); `POLLOUT` solo en `Established` |
| fd cerrado | `POLLNVAL` |
| fd negativo | se ignora (`revents = 0`) |
| epoll anidado | no reporta readiness propia |

Un `read` de eventfd con contador cero usa `Pending::EventfdRead` (o `-EAGAIN`
con `EFD_NONBLOCK`); un `write` despierta a los lectores bloqueados y a los
waiters de `poll`/`epoll`. `POLLERR`/`POLLHUP` se reportan aunque no se pidieran.
`fd_poll_state` devuelve además un `counter` opcional (bytes de pipe o contador
de eventfd) que `epoll` usa para detectar actividad nueva sin una época global;
el resto de descriptores usa `None` y se apoya en transiciones de readiness.
Un `poll`/`ppoll` sin descriptores listos valida el deadline y bloquea el proceso
con
`Pending::Poll`; `ppoll` reemplaza temporalmente la máscara de señales si el puntero no es nulo y la restaura al volver o tras la entrega del handler (`Pending::Poll` completado con `restore_wait_sigmask_locked`). `epoll_create(size)`
(213) exige `size > 0` y delega en `epoll_create1(0)`, que crea un
`FdObject::Epoll` con una lista de intereses `(fd, events, data, token)`; el
token es el de vida del slot (`fd_slot_token`), de modo que un fd cerrado y
reutilizado no hereda el interés viejo: `epoll_ctl` purga la entrada obsoleta
antes de `ADD`/`DEL`/`MOD` y `epoll_collect` la descarta al encontrar otro
token. `dup` y `fork` comparten el `Arc<EpollState>` y `fd_copy` copia el token
de cada slot heredado; `epoll_ctl` aplica `ADD`/`DEL`/`MOD` con los errores
`EBADF`/`EEXIST`/`ENOENT`/`EINVAL`. `epoll_ctl` acepta además los ficheros
procfs pollables que usa systemd: `/proc/self/mountinfo` (aristas por cambio de
montaje) y `/proc/sys/kernel/hostname` (journald lo registra con `EPOLLPRI`;
de momento no emite eventos espurios). `epoll_event` está packed de 12 bytes; un
eventfd se registra como cualquier pipe/PTY y sus writes despiertan a los
waiters. `EPOLLET` y `EPOLLONESHOT` viven en cada interés: `EPOLLET` entrega un borde por
transición/contador nuevo y se rearma al desaparecer la readiness o con
`EPOLL_CTL_MOD`; `EPOLLONESHOT` desarma tras una entrega y solo se rearma con
`EPOLL_CTL_MOD`. El estado es por registro (sin época global) y una actividad
en otro fd no rearma un interés ya listo. `epoll_wait`/`epoll_pwait` recogen
hasta `maxevents` (1..=1024), descartan los fds cerrados o con token obsoleto y
escriben los eventos; si no hay eventos duermen con `Pending::Epoll`. `epoll_pwait2` (441) usa la misma recogida y
bloqueo, pero el timeout es un `timespec` de usuario: NULL espera para siempre,
`tv_nsec` fuera de `0..1e9` o `tv_sec` negativo da `EINVAL` y un intervalo cero
solo sondea. La máscara de señales sigue ignorándose.

Los deadlines de `poll`/`ppoll`/`epoll` se expresan en ticks absolutos del
LAPIC: `timeout` positivo se redondea hacia arriba a ticks
(`TIMER_TICKS_PER_SEC = 100`), `0` solo sondea y un valor negativo espera
indefinidamente. Los `timerfd` calculan sus expiraciones con el reloj monótono
calibrado y `next_tick_deadline` redondea el restante a ticks nominales para
compartir el mismo despertar. `process::pending::next_io_deadline`
permite al hook de salida mantener la CPU en `hlt` con interrupciones hasta el
primer vencimiento cuando no hay otra tarea `Runnable`, y
`wake_expired_io` despierta a los waiters al llegar el tick. En la finalización,
la readiness tiene prioridad sobre el deadline vencido: si llegaron datos
mientras se planificaba, se devuelven; si no, el deadline vencido devuelve 0 y
un wake espurio vuelve a `Blocked`. Cualquier señal entregable, incluidas las
que llegan mientras el proceso duerme en `poll`/`epoll`, cancela con `-EINTR`
antes de ejecutar el handler.

El completion de `poll`/`epoll` y los deadlines en `process/pending/complete.rs`
y `process/pending/deadline.rs` usan `resource_slot_for` para resolver el slot
de descriptores del líder del grupo; un hilo no consulta su propia tabla vacía
ni produce falsos `POLLNVAL`, lo que eliminó el crash GLib/NetworkManager
(`iks->is_bored`).

El monitor de montajes de libmount 2.42 abre `/proc/self/mountinfo` y lo
registra en `epoll_ctl` con `EPOLLIN|EPOLLET`: ese fichero concreto se acepta
y reporta una sola readiness por cambio de `vfs::mount_generation()`; el resto
de ficheros regulares, directorios y `O_PATH` siguen devolviendo `-EPERM`.

`format_mountinfo` publica como primer campo el `MountPoint::id()` del
montaje, el mismo valor que `statx(STATX_MNT_ID)`/`statx(STATX_MNT_ID_UNIQUE)`
y `fdinfo`. El segundo campo apunta al montaje visible que lo cubre (el propio
montaje para la raíz visible) y las entradas se emiten en el mismo orden y con
la misma visibilidad que `mount_table()`/`mount_table_try()`, sin montajes
ocultos por el `chroot` ni targets internos. Así `dev_is_devtmpfs()` de systemd
compara el ID de `statx("/dev")` con el primer campo de `/proc/self/mountinfo`
y ambos coinciden, también tras remontar `/mnt`.

## Red y multiplexación

Los sockets viven en `repos/services/src/net.rs`, `repos/services/src/net/tcp_socket.rs` y
`repos/services/src/net/icmp_socket.rs` (ICMP ping/raw); la pila (`kernel_net::NetStack`)
no conoce procesos. El puente es
`Pending::NetRead`:

- `read` sobre `FdObject::Socket` llama a `NetSocket::read`. UDP/ICMP intentan
  extraer un datagrama (filtrando por peer o id si el socket está conectado);
  TCP devuelve bytes, 0 tras FIN/RST o `WouldBlock` si aún no hay datos. Sin datos, el
  syscall guarda `Pending::NetRead { socket, ptr, len, from }`, marca el proceso
  `Blocked` y devuelve 0. El `Arc<NetSocket>` mantiene vivo el socket aunque se
  cierre el descriptor o se haga `fork` durante la espera.
- `recvfrom` valida antes de dormir el buffer y, en UDP, el `sockaddr_in` de
  salida; el completion escribe los datos, el origen y `addrlen = 16`. Un
  `sockaddr` nulo solo descarta el origen. Sobre TCP, `recvfrom` ignora
  `sockaddr`/`addrlen` y lee el stream conectado, igual que `read`.
- El completion de `NetRead` corre con `PROCESSES` tomado y el CR3 del destino
  activo. Reintenta la lectura sin drenar la NIC (`completion_active` evita un
  `net::poll` anidado); si sigue vacío, vuelve a `Blocked`, y una señal
  entregable cancela con `-EINTR`.
- `send`/`sendto`/`write` no duermen salvo `SO_SNDTIMEO`/backpressure: UDP e
  ICMP reintentan un ARP pendiente con un número acotado de drenajes y
  devuelven `-EAGAIN` si no se resuelve; TCP acepta bytes en la cola de envío
  de la pila (128 KiB o `SO_SNDBUF`) y devuelve la escritura parcial/`-EAGAIN`
  si está llena. ICMP ping (`SOCK_DGRAM`) reescribe el id y el checksum en el
  kernel; `SOCK_RAW` exige `CAP_NET_RAW` y entrega/recibe la cabecera IPv4
  completa. `sendto` sobre TCP escribe en el stream conectado si `sockaddr` es
  nulo y devuelve `-EISCONN` si no. `MSG_DONTWAIT`/`MSG_NOSIGNAL` se aceptan
  en envío; en recepción `MSG_DONTWAIT` devuelve `-EAGAIN` y `MSG_PEEK` copia
  TCP sin consumir. `SO_RCVTIMEO`/`SO_SNDTIMEO` se almacenan y acotan las
  esperas (la recepción bloqueante con timeout usa un bucle acotado de poll).
- `setsockopt` (54) y `getsockopt` (55) cubren `SOL_SOCKET` (`SO_ERROR` que
  devuelve y limpia el error asíncrono de TCP/UDP, `SO_TYPE`, `SO_DOMAIN`,
  `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_PASSCRED`, `SO_PEERCRED`,
  `SO_PEERGROUPS` en `AF_UNIX`, `SO_PASSRIGHTS`, `SO_KEEPALIVE`,
  `SO_RCVBUF`/`SO_SNDBUF` con `*BUFFORCE`, `SO_RCVTIMEO`/`SO_SNDTIMEO`,
  `SO_BINDTODEVICE` con `CAP_NET_RAW` y validación `lo`/NIC activa,
  `SO_PRIORITY` (0..=6 sin `CAP_NET_ADMIN`), timestamps OLD/NEW y
  `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`), `IPPROTO_IP` (`IP_TOS` aplicado,
  `IP_RECVTTL`/`IP_RETOPTS`/`IP_PKTINFO` almacenados), `IPPROTO_TCP`
  (`TCP_NODELAY`, `TCP_KEEPIDLE`/`KEEPINTVL`/`KEEPCNT` aplicados a la pila) y
  `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/
  `NETLINK_LIST_MEMBERSHIPS` y booleanas `PKTINFO`/`BROADCAST_ERROR`/
  `NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`). Validan
  tamaños y punteros (`-EINVAL`/`-EFAULT`),
  devuelven `-ENOPROTOOPT` para nivel/opción desconocidos y `-ENOTSOCK` para
  descriptores que no son socket; los filtros BPF se aceptan como no-op
  estructural. `SO_PRIORITY` se guarda sin qdisc; el timestamping de hardware
  y la entrega de datos de `IP_RECVTTL`/`IP_RETOPTS`/`IP_PKTINFO` quedan
  pendientes.

`kernel::net::poll` drena la NIC una vez (consulta el used ring RX, procesa las
tramas, ejecuta temporizadores TCP/ARP y el cliente DHCP de renovación) y
devuelve `true` si hubo actividad; en ese caso, tras soltar el lock de la
pila, llama a `wake_net_waiters`, que marca `Runnable` los
`Pending::NetRead`/`NetAccept`, `Poll` y `Epoll` afectados. También
`net/dhcp_runtime.rs` aplica leases nuevos a `NetConfig` y refresca el
inventario rtnetlink; `net/route.rs` implementa mutaciones reales de
enlace/address/route/neighbor. Se invoca desde:

- `on_timer`, antes de tomar `PROCESSES`, para que un paquete que llega durante
  la preempción pueda despertar a un lector;
- `on_syscall_exit`, antes de la selección de tarea;
- el idle del scheduler cuando no hay tareas `Runnable` pero sí waiters de red:
  drena cada tick (las IRQ de timer en ring 0 no ejecutan el hook de proceso)
  hasta que llega tráfico o vence un deadline de `poll`/`epoll`.

`fd_poll` consulta `NetSocket::readable`/`writable` para `poll`/`ppoll` y
`epoll_wait`: UDP e ICMP informan de datagramas/mensajes y de pila disponible;
TCP de datos/EOF y de `Established`. La consulta de readiness drena la NIC fuera del completion,
de modo que un `poll` del usuario ve los paquetes ya recibidos. Un
`Pending::NetRead` no tiene deadline propio: espera hasta datos, EOF o señal.
`epoll_pwait`/`epoll_pwait2` siguen ignorando la máscara de señales; `ppoll` la aplica temporalmente.

Limitaciones: la configuración de arranque es `10.0.2.15/24`, gw `10.0.2.2`, DNS
`10.0.2.3` (DHCP o fallback), mutable por DHCP runtime/rtnetlink; el fichero
`/etc/resolv.conf` no se reescribe en renovaciones; `O_NONBLOCK`/`SOCK_NONBLOCK` (y `fcntl(F_SETFL)`) y `MSG_DONTWAIT`
se modelan en sockets IPv4 UDP/TCP, UNIX, ICMP, netlink y `accept4`. `SO_PEERGROUPS` devuelve los grupos
suplementarios del peer `AF_UNIX`; `/proc/sys/net/ipv4/ping_group_range` (0644)
lee y escribe `"<low> <high>"` en `0..=0x7fffffff` (por defecto `0 2147483647`,
rango de Arch/systemd) y su escritura actualiza el rango efectivo para
`SOCK_DGRAM` ICMP sin `CAP_NET_RAW`; `low > high` deshabilita esos sockets. `sendmsg`/`recvmsg` cubren todas las familias:
en `AF_UNIX` `sendmsg` acepta `sockaddr_un` pathname/abstract o el peer
conectado, encola streams y adjunta `SCM_RIGHTS` y credenciales al primer byte, mientras `recvmsg` instala los
fds recibidos como referencias al mismo `FdObject` compartido del emisor
(también cross-slot: sockets, pipes y ficheros conservan opciones, `accept`/
`listen`, cursor y flags) con `MSG_CMSG_CLOEXEC`, `MSG_CTRUNC` y cierre de los no
entregados, junto a `SCM_CREDENTIALS` y cmsgs de timestamp
(`SO_TIMESTAMP*`, `SO_TIMESTAMPNS*`, `SO_TIMESTAMPING*` OLD/NEW); `socketpair`
crea pares `AF_UNIX`. Las opciones incluyen `SO_RCVBUF`/`SO_SNDBUF` duplicados
con topes, `*BUFFORCE` con `CAP_NET_ADMIN`, `SO_PASSPIDFD`, `SO_PEERCRED` en
`AF_UNIX` y `SOL_NETLINK` ADD/DROP/LIST. TCP es fiable (retransmisión/RTO, OOO,
ventana del peer y `window scale` del peer, congestión mínima, keepalive,
`TIME_WAIT` e ICMP errors) y anuncia el hueco libre de la cola RX (máximo
65535) con ACK de actualización al drenar. `sendmsg` admite IPv4 TCP (escritura
parcial por iovecs) y UDP. `recv` bloquea salvo `O_NONBLOCK`/`MSG_DONTWAIT`;
`send` aplica backpressure/SO_SNDTIMEO y TCP acepta hasta el hueco de su cola
de envío. Quedan pendientes `SCM_PIDFD`, filtros BPF reales, timestamping de
hardware y un `Pending::NetRead` con deadline para `SO_RCVTIMEO` sin bucle de
polling.

## futex privado y robust list

`syscall/futex.rs` implementa `WAIT`/`WAKE`, bitsets y las operaciones de
prioridad heredada `FUTEX_LOCK_PI`/`FUTEX_LOCK_PI2`/`FUTEX_TRYLOCK_PI`/
`FUTEX_UNLOCK_PI` (suficiente para que glibc cree mutex PI recursivos: la sonda
de `pthread_mutex_init` usa `UNLOCK_PI` sobre palabra 0 y espera `EPERM`, no
`ENOSYS`; `UNLOCK_PI` transfiere la propiedad al primer waiter bloqueado y
`LOCK_PI` duerme con `Pending::Futex` en contienda). El resto del subconjunto
mínimo:

- `FUTEX_WAIT` valida `uaddr` con `read_user::<u32>` (ventana de usuario, sin
  desreferenciar fuera de ella), compara el valor con `val` y solo bloquea si
  coincide. La comparación pura (`futex_wait_on`) es testeable sin memoria de
  usuario real.
- La clave del waiter es `(slot del proceso, uaddr)`. El slot identifica el
  address space; `fork` da al hijo otro slot y copia las páginas, de modo que
  padre e hijo no comparten futex. Los hilos del mismo `tgid` sí comparten
  dominio. No hay futex compartido entre procesos distintos ni `MAP_SHARED`
  escribible.
- `FUTEX_WAKE` no necesita que el llamador comparta ni mapee `uaddr`: recorre
  `Pending::Futex` con la misma clave, despierta como máximo `val` slots
  `Blocked` (`val == 0` no despierta), los marca `Runnable` y devuelve cuántos
  cambió. Un waiter ya `Runnable` por un wake anterior no se cuenta dos veces.
- `FUTEX_WAIT` acepta un timeout relativo y `WAIT_BITSET` exige `val3 != 0`
  (`EINVAL`) y usa un deadline absoluto monótono (o realtime con
  `FUTEX_CLOCK_REALTIME`); ambos guardan el deadline en `Pending::Futex` y
  devuelven `-ETIMEDOUT` si vence antes de un wake. `WAKE_BITSET` usa el mismo
  wake que `WAKE`. `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD`, prioridad heredada y
  flags desconocidos devuelven `-ENOSYS`; `uaddr2` se ignora. No hay hrtimers
  dedicados: el deadline se sondea en el timer/los hooks existentes.
- El wake no completa la syscall: el hook de planificación llama a
  `complete_pending`, que fija `rax = 0` o `-EINTR` y limpia el pending.

`set_robust_list(head, len)` valida `len == 24` (tamaño de
`struct robust_list_head` en x86_64), acepta `head == 0` y, si no es nulo,
comprueba que los 24 bytes caen en la ventana de usuario. Guarda `RobustList {
head, len }` en `Process`. `get_robust_list(pid, head_ptr, len_ptr)` solo
atiende al proceso actual (`pid == 0` o su PID), valida ambos punteros de salida
y escribe `head`/`len`. El fork deja la lista del hijo vacía. La lista **no se
recorre en `exit`**: los robust mutexes no se marcan como `EOWNERDEAD` todavía y
`set_tid_address` sigue siendo un stub que devuelve el PID.

## Pipes bloqueantes

Un `Pipe` se comparte con `Arc` y guarda `SpinLock<PipeState>`:

```text
buffer: VecDeque<u8>   capacidad PIPE_CAPACITY = 4096
readers: usize         extremos de lectura vivos
writers: usize         extremos de escritura vivos
closed: bool           readers == 0 && writers == 0
```

`FdObject` añade `PipeRead(Arc<PipeReadEnd>)`, `PipeWrite(Arc<PipeWriteEnd>)` y
`PipeDual(Arc<PipeDualEnd>)`. Los FIFOs con nombre reutilizan estos mismos
objetos: `fd/fifo.rs` mantiene un registro por `CacheId` y adjunta extremos al
`Pipe` vivo (`Pipe::attach_read_fifo`/`attach_write_fifo`/`attach_dual_fifo`) o
crea uno nuevo; el detalle está en `05-vfs-y-descriptores.md`. El extremo dual
de `O_RDWR` cuenta a la vez como lector y escritor del mismo `Pipe` y expone su
lado de lectura/escritura para que `Pending::PipeRead`/`PipeWrite` funcionen sin
cambios. `readers`/`writers` cuentan objetos de
extremo, no descriptores: `dup`/`dup2`/`dup3`/`fork` clonan el mismo `Arc` y el
`Drop` del último `Arc` decrementa el contador y despierta a los waiters del
otro lado. `O_NONBLOCK` vive en el extremo (equivalente a la open file
description): los duplicados lo comparten y `fcntl(F_SETFL)` lo actualiza.
`fd_stat` reporta `S_IFIFO|0o600`, `lseek` da `-ESPIPE`, `ioctl` `-ENOTTY` (no
es tty), `getdents` `-ENOTDIR` y `fd_access` informa de la dirección.

Flujo de bloqueo, wake y completado:

1. `sys_read` valida `ptr/len` y llama a `fd_read`. En un pipe vacío con
   writers, `PipeReadEnd::read` devuelve `WouldBlock` después de soltar el lock
   de la tabla y el del objeto. Si el extremo es no bloqueante, el syscall
   devuelve `-EAGAIN`; si no, `process::block_on_pipe_read` guarda
   `Pending::PipeRead { end, ptr, len }`, marca el proceso `Blocked` y el
   syscall devuelve 0. El hook de salida guarda el frame y elige otra tarea.
2. `sys_write` es simétrico con `Pending::PipeWrite` cuando el buffer está
   lleno y hay readers. Un write sin readers no bloquea: `fd_write` devuelve
   `-EPIPE` y encola `SIGPIPE` para el proceso actual.
3. Al escribir datos, `PipeWriteEnd::write` libera el lock del pipe y llama a
   `wake_pipe_waiters(pipe, Read)`, que toma `PROCESSES -> PENDING`, recorre la
   tabla por slot y marca `Runnable` los `Pending::PipeRead` cuyo
   `Arc::ptr_eq(end.pipe_arc(), pipe)` coincide. Al leer y liberar espacio (o
   al cerrar un extremo) se despierta el lado simétrico. Los waiters no se
   eliminan: el scheduler reintenta la operación.
4. `complete_pending` corre con `PROCESSES` bloqueada y CR3 del destino activo.
   Para `PipeRead`/`PipeWrite` comprueba primero una señal entregable
   (`pending_deliverable`) y cancela con `frame.rax = -EINTR`; si no, valida el
   buffer de usuario y reintenta la lectura/escritura. Con progreso fija
   `frame.rax` (bytes) y deja el proceso `Running`; EOF fija 0; `EPIPE` fija
   `-EPIPE` y encola `SIGPIPE` con `send_signal_in`; si sigue vacío/lleno,
   vuelve a `Blocked`, restaura el `Pending` y el scheduler elige otra tarea
   (bucle de `on_syscall_exit`/`on_timer`).
5. La variante de completion no llama al wake normal (tomaría `PROCESSES` de
   nuevo y se autobloquearía): usa `wake_pipe_waiters_locked` con la tabla ya
   bloqueada. Tras el progreso despierta al lado contrario para que su propio
   `complete_pending` pueda avanzar.

## PTY, job control y /dev/tty

`pty` implementa pares maestros/esclavos con `/dev/ptmx` y `/dev/pts/N`
(interceptados en `fd_open`). Cada par tiene dos colas de 4 KiB, `termios`,
`winsize`, `pgrp`, `sid`, modo canónico con eco, `ISIG`, EOF, `TOSTOP` y poll
readiness. `TIOCGPTN`/`TIOCSPTLCK` gestionan el maestro; `TIOCSCTTY` asigna el
par como terminal de control de la sesión y `TIOCNOTTY` lo retira. La E/S
bloqueante usa `Pending::PtyRead/PtyWrite`; el wake marca también `Poll`/
`Epoll`, que reevalúan readiness. Un `select`/`pselect6` traduce `fd_set` a
`fd_poll` y espera en bucle acotado (drena NIC/entrada y duerme un tick)
hasta que algún descriptor esté listo o venza el timeout; así lo usan
`wget` y otras herramientas que esperan con `select(2)`. Los layouts de
`termios`/`termios2` y los códigos `ioctl` están en
`01-arranque-y-abi.md`.

Job control del esclavo:

- `/dev/tty` se resuelve en `fd_open` contra `process::current_tty()`, que
  consulta la tabla `CTTY` (`repos/services/src/process/tty.rs`) indexada por el líder de la
  sesión; sin PTY cae al nodo de consola.
- Una lectura de fondo (sesión distinta o pgrp distinto del de primer plano)
  encola `SIGTTIN`; una escritura de fondo solo encola `SIGTTOU` si `TOSTOP`
  está activo. Si la señal está bloqueada o ignorada, la lectura devuelve
  `-EIO` y la escritura continúa.
- `TIOCSPGRP` exige que el pgrp pertenezca a la sesión del par; `TIOCSWINSZ`
  emite `SIGWINCH` al pgrp de primer plano si el tamaño cambió.
- `ISIG` consume `VINTR`/`VQUIT`/`VSUSP` y encola la señal al pgrp del par;
  `Ctrl-Z` detiene el grupo con `SIGTSTP`, y `jobs`/`bg`/`fg` de bash funcionan
  sobre `wait4(WUNTRACED|WCONTINUED)` y `SIGCONT`.
- `setsid` limpia el terminal de control; `TIOCSCTTY` exige ser líder de
  sesión o `arg == 1` con `CAP_SYS_ADMIN` y no robar un par asignado a otra
  sesión salvo `arg == 1`.
- `TIOCGSID` devuelve el `sid` del par (`-ENOTTY` sin sesión); `TCFLSH`
  (0/1/2) vacía la cola de entrada, salida o ambas; `TIOCVHANGUP` se acepta
  como no-op para systemd.

La consola aplica la disciplina canónica (`ICANON`/`ECHO`/`ECHOE`/`ECHOK`/
`ICRNL`, `VMIN=1`, `VTIME=0`) además de `ISIG`: edita la línea en el kernel,
hace eco, completa la lectura al salir de `ICANON` o con `\n`, y sin bytes
listos el lector duerme en `Pending::ConsoleRead` mientras el sondeo UART lo
despierta. Con `ISIG` consume `0x03`/`0x1c`/`0x1a` y envía
`SIGINT`/`SIGQUIT`/`SIGTSTP` al pgrp de consola (fallback al proceso actual);
el byte no se devuelve y `read` falla con `-EINTR`, que el hook de salida usa
para entregar la señal. `Ctrl-C` mata un `cat` por defecto y ash recupera el
prompt con su handler. La consola es un singleton con `termios`, `winsize`,
`pgrp` y `sid` globales: `TIOCSCTTY` actualiza `pgrp`/`sid` con la sesión del
llamador, `TIOCGSID` los consulta, `TCFLSH` valida el selector sin colas
propias y `TIOCVHANGUP` es no-op. `/dev/tty0`, `/dev/tty1` y `/dev/ttyS0` son
alias de consola con los mismos callbacks y estado, para que `getty@tty1`
pueda abrir su nodo.

## /proc dinámico

La vista Linux de `/proc` y sus formatos viven en
`abi-linux/src/linux_views/proc/` (instalada por `linux_views::install()`); el
contenedor neutral `kernel-fs::procfs` y el `ProcBackend` de services solo
aportan metadatos/snapshots y hooks, sin árbol Linux estático en producción.
La vista consulta uptime
(reloj monótono calibrado en nanosegundos con frecuencia 1e9), meminfo, mounts,
procesos, VMA, fds, `fdinfo`, cmdline, `exe` y `fd/N`;
`/proc/self` es un alias de directorio al pid actual. `/proc/<pid>/status` emite `CapInh`, `CapPrm`,
`CapEff`, `CapBnd` y `CapAmb` (16 dígitos hex) desde las credenciales del PID;
sin credenciales usa root para el PID 1 sintético y ceros para el resto, nunca
`u64::MAX`. `/proc/<pid>/exe` (y `fd/N`) devuelve la ruta del
ejecutable recortando el prefijo del root lógico del proceso, de modo que
`readlink`, `realpath` y el seguimiento del symlink por el VFS funcionan dentro
de un chroot (por ejemplo `/mnt/tmp/tool` se publica como `/tmp/tool`). El
backend hereda cmdline/exe del padre en `fork`/`CLONE_THREAD` antes de
`execve`, de modo que un hijo recién bifurcado sigue resolviendo
`/proc/self/exe`, y poda entradas de PIDs muertos en su tabla de 256 comandos. `fdinfo` tiene un directorio dinámico y un fichero
por descriptor con `pos:`, `flags:` (octal con prefijo 0), `mnt_id:`, `ino:` y
`Pid:\t<pid>` para pidfds; el backend rellena `ProcFdInfo` y procfs solo
formatea. Un fd cerrado no aparece y su `lookup` devuelve `-ENOENT`; el acceso
directo con un descriptor inválido sigue siendo `-EBADF` en la capa `fd`.
El árbol raíz incluye `/proc/loadavg` (`0.00 0.00 0.00 running/total last_pid`
calculado del snapshot de procesos: `R`/`D` cuentan como running, el total y el
mayor PID; con tabla vacía `1/1 <self_pid>`) y `/proc/kmsg` (0400 root) con el
texto plano del ring del kernel (`ProcBackend::kmsg`). Las líneas
`kernel: ...` del boot se capturan en `console/klog.rs` (ring neutral) y se
exponen también en `/dev/kmsg` con formato Linux `priority,seq,usec,flags;mensaje`
implementado en `abi-linux/src/linux_views/kmsg.rs`; journald
escucha el nodo con `epoll` y `O_NONBLOCK`, y `dmesg` usa `/dev/kmsg` o
`syslog(2)` (103). `/proc/<pid>/stat` publica `utime`/`stime` en ticks
`USER_HZ=100` desde la contabilidad del scheduler/dispatcher.

Además de `oom_score`/`oom_score_adj`, procfs sirve nodos sintéticos de login:
`/proc/<pid>/loginuid` (lectura `4294967295` si no se ha fijado, escritura
decimal o `-1`, y `truncate(0)`; guarda el último pid escritor),
`/proc/<pid>/uid_map` (contenido exacto del namespace inicial) y
`/proc/<pid>/limits` (tabla de 16 límites coherente con `rlimit_for`). El
resto de nodos sigue rechazando escrituras con `-EROFS`.
`meminfo` usa frames libres y page cache (`PageCachePages`, `PageCachePinned`,
`PageCacheRefs`); algunos contadores (`PageTables`, `Buffers`, `starttime`, RSS)
son aproximados o cero. `/proc/sys/kernel/hostname` y `domainname` leen y
escriben el namespace UTS actual a través de métodos opcionales de
`ProcBackend` (`hostname`/`domainname`/`set_hostname`/`set_domainname`); la
escritura exige `CAP_SYS_ADMIN` y mantiene el fallback estático cuando no hay
backend. `/proc/sys/net/ipv4/ping_group_range` (0644) valida `"<low> <high>"`
en `0..=0x7fffffff` (`low > high` permitido) y delega en
`ProcBackend::set_ping_group_range`. Los enlaces mágicos `/proc/{self,pid}/ns/{mnt,uts}` se resuelven en el
VFS con `readlink` `mnt:[id]`/`uts:[id]`, `stat`/`lstat`,
`access`/`faccessat`/`faccessat2` y `open` como descriptor de namespace para
`setns`; `/proc/<pid>/ns` aparece en `readdir` con las entradas `mnt` y `uts`.

## Consola de framebuffer (F4.0 preview)

`repos/services/src/gfx/fbcon.rs` espeja la salida del `KernelConsole` global en toda la
pantalla del framebuffer GOP. El `KernelConsole` de `repos/services/src/console.rs` conserva
`SerialConsole` como sumidero y escribe primero COM1; después llama a
`fbcon::write`, que usa `try_lock` y descarta los bytes si el framebuffer está
ocupado. Por eso la salida serie mantiene su orden y el `panic_handler` no puede
bloquearse en fbcon.

`fbcon::init(info, format)` solo acepta 32 bpp RGB/BGR, valida
`stride >= width * 4` y la ventana con `FbMem::from_info` (claim único del
framebuffer), rechaza una pantalla sin celdas y calcula
`cols = min(width / 8, MAX_COLS)` y
`rows = min(height / 16, MAX_ROWS)`. Pinta todo el fondo y fija `TIOCGWINSZ`
con esa geometría; el framebuffer se limpia a negro al arrancar y
registra `kernel: fbcon ok width=<w> height=<h> cols=<c> rows=<r>`; los fallos
quedan como `kernel: fbcon off reason=<unsupported-format|invalid-geometry|fbmem-claimed|no-framebuffer>`.
`TextGrid` interpreta `ESC[2J`/`ESC[J`/`ESC[H]`, movimiento de cursor,
borrado, cursor `?25h/?25l`, OSC/DCS y UTF-8 común; un shadow de celdas evita
redibujar lo que no cambió y el cursor se dibuja como subrayado. La consola
ocupa toda la pantalla y no deja bandas de color; `cargo xtask screenshot`
valida una pantalla monocroma con texto.

Límites de la vista previa: sin parpadeo, sin colores por celda/SGR, sin
escalado de fuente, sin scrollback fuera de la pantalla y sin repintado si algo
externo modifica el framebuffer.

## Límites de IPC, red y terminal

- `futex` cubre `WAIT`/`WAKE`, bitsets privados con timeouts (`WAIT` relativo,
  `WAIT_BITSET` absoluto) y PI `LOCK`/`UNLOCK`/`TRYLOCK`; faltan
  `WAIT_REQUEUE_PI`/`CMP_REQUEUE_PI` para condvar PI y sin futex compartido
  entre procesos,
  `REQUEUE`, `WAKE_OP` ni prioridad heredada. La robust list se guarda pero no
  se procesa en `exit`; los hilos del mismo `tgid` comparten dominio, pero dos
  procesos distintos no.
- `poll`/`ppoll`/`epoll` bloquean con deadline, pero el timeout se mide en
  ticks del LAPIC sin calibrar (redondeo hacia arriba y hasta un tick de
  retraso); los `timerfd` usan el reloj monótono calibrado para sus
  expiraciones y convierten el restante a ticks para despertar. No hay `poll`
  con `POLLPRI`; `ppoll` aplica la máscara de señales temporalmente; `epoll_pwait`/`epoll_pwait2` y `pselect6` la ignoran. La
  familia `epoll` soporta `EPOLLET` (estado por registro y contador de
  pipe/eventfd) y `EPOLLONESHOT` (rearme por `EPOLL_CTL_MOD`); faltan
  `EPOLLEXCLUSIVE` y anidamiento; `eventfd`, `timerfd`, sockets, `pidfd` e
  inotify se pueden observar, y existen `epoll_create`/`epoll_create1`,
  `epoll_ctl` y `epoll_wait`/`epoll_pwait`/`epoll_pwait2`.
- La red está limitada a una interfaz (virtio-net legacy o el fallback e1000e)
  con configuración DHCP/estática de QEMU user-mode; los sockets ICMP
  `SOCK_DGRAM` (ping) y `SOCK_RAW` ya funcionan (`ping -c 1 127.0.0.1` y
  `10.0.2.2` con usuario `x` y root), el rango de grupos se configura por
  `/proc/sys/net/ipv4/ping_group_range` (`low > high` deniega sin
  `CAP_NET_RAW`); quedan los errores ICMP completos y el DNS externo no se
  puede verificar en el entorno. `recv`/`read` bloquean con `Pending::NetRead` salvo `O_NONBLOCK`/`MSG_DONTWAIT`
  (también en UDP/TCP); `send`/`write` no duermen y TCP acepta como mucho un
  MSS. Hay `listen`/`accept`/`accept4`, `socketpair`, `sendmsg`/`recvmsg` para
  todas las familias (TCP/UDP `sendmsg` incluido) y `setsockopt`/`getsockopt`
  con timestamps, credenciales y `SOL_NETLINK`; faltan retransmisión/RTO,
  window scaling, reensamblado fuera de orden, IPv6, DHCP/DNS en kernel,
  `SCM_PIDFD`, timestamps de hardware y filtros BPF reales. netlink cubre
  `ROUTE`/`KOBJECT_UEVENT`/`GENERIC` mínimo con rutas, vecinos, multicast,
  ACK/DONE (ACK con el `nlmsg_pid` del emisor), opciones booleanas y
  `NETLINK_PKTINFO`, `ROUTE`/`KOBJECT_UEVENT` con grupos 1/2/3,
  unicast/multicast, `SCM_CREDENTIALS` en `recvmsg`, hook de `/sys/.../uevent` y
  tolerancia al padding de ceros/último frame no alineado de iproute2; el
  provider describe `lo` (ifindex 1) y `eth0` (ifindex 2) con `IFINDEX` en
  sysfs/uevent y Ethernet físico no publica `IFLA_INFO_KIND=ether`. La pila
  descarta fragmentos IPv4 y no calcula checksum UDP de salida.
- Los pipes usan un buffer único de 4 KiB (no `PIPE_BUF` atómico por
  escritor), contadores de extremos, `Pending::PipeRead`/`PipeWrite` y
  escrituras parciales; `readv`/`writev` no duermen sobre pipes, mientras que
  `poll`/`epoll` sí informan de datos y espacio libre. `splice` (275) existe
  para `pipe <-> fichero` y `pipe <-> pipe` (4 KiB, offsets y flags) pero sin
  `Pending` propio: sin progreso devuelve `EAGAIN`; `tee`, `vmsplice` y
  `F_SETPIPE_SZ` siguen fuera. Los FIFOs con nombre reutilizan el mismo `Pipe` por inodo
  y admiten `O_RDWR` mediante `PipeDual` sin bloquear en `open`. La tabla de 4096 descriptores
  (`FD_MAX`, sin fds >= 4096) y los objetos de descriptor se detallan en
  `05-vfs-y-descriptores.md`.
- La consola y cada PTY tienen `winsize`, `termios`/`termios2`, `ISIG` y pgrp
  de primer plano reales, y la sesión tiene terminal de control
  (`repos/services/src/process/tty.rs`). Ash/bash entran en job control sin el aviso
  `can't access tty`. `SIGTSTP` para el grupo y `SIGCONT` lo reanuda, así que
  `jobs`/`bg`/`fg` funcionan sobre `wait4(WUNTRACED|WCONTINUED)`. Las reglas de
  `setpgid` siguen simplificadas: no se comprueba que el hijo haya hecho
  `execve`. `/dev/pts/N` no aparece dinámicamente en readdir y no hay
  `siginfo` para las señales de control; el resto del ciclo (Ctrl-Z, `jobs`,
  `bg`, `fg`, Ctrl-C y `SIGWINCH`) está cubierto por `ptyjob`.

## Superficies de escritorio en /proc y /sys (2026-12-19)

- **/proc/<pid>:** añadidos `comm` (lectura/escritura, 15 B, también por
  tarea), `statm`, `smaps` (resumen derivado de `maps` si el backend no da
  contabilidad), `environ` (bloque vacío hasta que `execve` registre envp),
  `auxv` (AT_PAGESZ/AT_CLKTCK/AT_NULL), `io` (ceros), `sched`, `task/<tid>/`
  con `comm` y el resto de ficheros por hilo, y `mem` (lectura solo del propio
  proceso vía `user_slice`; otro PID devuelve `EACCES`).
- **/proc/<pid>/task:** `kernel::proc_backend` registra la pertenencia de
  hilos en `inherit_command` (un hijo con `ppid` copiado del líder es un
  `CLONE_THREAD`) y expone `thread_ids`/`thread_count`; `/proc/<pid>/stat` y
  `status` publican el número real de hilos y `status` añade señales,
  `Cpus_allowed` y conmutaciones de contexto.
- **/proc global:** `/proc/stat` (cpu/cpu0 con ticks USER_HZ derivados del
  reloj monótono y `cpu_time_ns` de los procesos, `btime`, `processes`,
  `procs_running/blocked`), `/proc/cpuinfo`, `/proc/net/{dev,route,arp,tcp,
  tcp6,udp,udp6,unix,protocols}` (dev/route/arp se construyen desde
  `kernel_net::route_snapshot()`; tcp/udp/unix son cabeceras hasta que
  `kernel-net` publique tablas de sockets).
- **/proc/sys:** árbol ampliado a `kernel`, `kernel/random` (`boot_id`,
  `uuid`, `entropy_avail`), `fs`, `fs/inotify`, `net/ipv4`, `net/core` y `vm`
  con knobs numéricos escribibles (se guarda un override acotado), hostname/
  domainname y `kernel.core_pattern` de cadena.
- **Control de acceso:** `ProcBackend::check_process_access(pid, writable)` se
  aplica antes de leer/escribir nodos por PID; el backend real permite al
  propio proceso, a root/`CAP_SYS_PTRACE` o al mismo UID, y deniega el resto
  con `EACCES`.
- **/sys:** clases nuevas `sound`, `backlight`, `power_supply`, `thermal`,
  `hwmon`, `leds`, `rfkill`; `/sys/firmware/efi`, `/sys/module`,
  `/sys/bus/{pci,usb}/{devices,drivers}` y `/sys/devices/system/cpu/`
  (`possible/present/online/kernel_max`, `cpu0/online`). `/sys/class/drm`
  publica conectores con `status/modes/edid/enabled/dpms`; `/sys/class/input`
  admite hasta 32 nodos y añade `capabilities/ff`. La vista Linux de `/sys`
  (incluido el parser `uevent`) vive en `abi-linux/src/linux_views/sysfs/`;
  `kernel-fs/src/sysfs` solo conserva el contenedor neutral con hooks y
  `sysfs/fallback.rs` es una raíz neutral vacía.
- **O_NONBLOCK al abrir:** `fd_open` conserva el bit `O_NONBLOCK` en el
  `FileObject` también para nodos de consola de devtmpfs; `/dev/tty1` abierto
  con `O_NONBLOCK` responde `EAGAIN` en vez de bloquear (systemd 263 consulta
  el terminal por un descriptor así).
- **Teclado local a consola:** `repos/services/src/input` traduce EV_KEY con
  `terminal_key` de `repos/services/src/console/keymap.rs` (keymap US, CR/DEL,
  Ctrl y secuencias de escape en modo raw; `ICRNL` pasa CR a NL en modo
  canónico) y encola la secuencia completa de forma atómica en `console.rs`
  (`push_keyboard_bytes`/`pop_keyboard_input`) para el lector de `syscall/io.rs`.
