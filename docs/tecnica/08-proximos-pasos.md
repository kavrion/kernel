# 08 — Próximos pasos

Hoja de ruta técnica tras F2.1 y estado de F3. F3.1 (metadatos, enlaces,
`dirfd`, xattrs, `flock`, `mknod`/FIFOs y overlay), F3.2 (virtio-net, pila
IPv4/ARP/ICMP/UDP/TCP cliente y sockets) y F3.3-a/b (nodos de bloque y 9p RO)
están cerrados; el siguiente bloque es ext4 RW, 9p RW, `xpm` y virtio-fs. Los
límites vigentes están en los archivos 01 a 07.

## Syscalls y userland

1. F3.1-a cubre `mkdir`/`mkdirat`/`rmdir`, `symlink`/`link`/`rename`,
   `readlink`, `chmod`/`chown`/`utimensat` y los metadatos de `stat`/`statx`.
   F3.1-b añade `dirfd` real en las variantes `*at`, xattrs `user.*` en tmpfs
   (188-199) y `flock` advisory con bloqueo real. F3.1-c cierra
   `mknod`/`mknodat` (133/259) y los FIFOs con nombre. El overlay añade hard
   links con copy-up, rename de ficheros con whiteouts y xattrs; el rename de
   directorios sigue en `-EXDEV`.
2. F3.2-a/b/c cierran la red: virtio-net legacy, `NetStack` con ARP, IPv4,
   ICMP echo reply, UDP y TCP cliente; la pila global con configuración fija de
   QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`); y los
   sockets 41-53 (`socket`, `bind`, `connect`, `sendto`, `recvfrom`,
   `shutdown`, `getsockname`, `getpeername`) sobre `FdObject::Socket`.
   `recv`/`read` bloquean con `Pending::NetRead`; `send`/`write` no bloquean.
3. F3.3-a cerró los nodos de bloque en `/dev` (registro global, lectura
   alineada, `EROFS`) y el montaje ext4 por fuente (`/dev/vda1` o `vda1`).
   F3.3-b cerró el 9P2000.L de solo lectura con transporte virtio-9p legacy y
   montaje en `/host`. Quedan `fchdir` (81), `statfs` (137), `faccessat2` (439),
   `openat2` (437) y `fchmodat2` (452); los locks POSIX de `fcntl`
   (`F_SETLK`/`F_SETLKW`/`F_GETLK`); `O_RDWR` de FIFO y `mknod` de
   char/block/socket; el rename de directorios en overlay, la unificación de los
   alias lower no copiados y el workdir transaccional. El `dirfd` actual guarda
   la ruta absoluta al abrir; un rename de directorio o un cambio de montaje
   puede dejarla obsoleta, y no hay resolución por dentry.
4. `fcntl` completo (locks, flags) y pipes avanzados (`splice`/`tee`,
   `F_SETPIPE_SZ`); la tabla por proceso, los pipes básicos, los FIFOs con
   nombre, `flock` y los sockets ya están.
5. Resolución de symlinks en el path walk (`MAX_SYMLINKS`), permisos POSIX
   reales, aplicación del `umask`, `siginfo`/`sigaltstack` y señales síncronas
   de hardware. En overlay faltan ACLs/opaque dirs/redirect, rename de
   directorios y workdir transaccional.
6. `copy_from_user`/`copy_to_user` con tratamiento de fallos de página.
7. Inicialización ordenada de servicios (initcalls).

## Red (deuda de F3.2)

- TCP completo: retransmisión con RTO/backoff, temporizadores, ventana
  dinámica y reensamblado de segmentos fuera de orden. Hoy un segmento futuro
  solo provoca un ACK con `rcv_nxt` y no se reensambla.
- Servidor TCP: `listen`/`accept` con backlog y sockets pasivos; hoy `accept` y
  `listen` devuelven `EOPNOTSUPP`.
- `O_NONBLOCK` y `MSG_DONTWAIT` por descriptor, `sendmsg`/`recvmsg` con
  `iovec` y `socketpair`; hoy `recv` siempre duerme y los vectores de socket no
  existen.
- Checksum UDP de salida, reensamblado de fragmentos IPv4 y errores ICMP.
- IPv6, DHCP, resolución DNS en kernel, rutas múltiples, `setsockopt`/
  `getsockopt` y varias interfaces. La pila actual tiene una sola interfaz y
  configuración estática.
- netlink con `KOBJECT_UEVENT`/`ROUTE` y fuzzing de los parsers
  ARP/IPv4/TCP/pila.

## Memoria y page cache

- Contabilidad del heap: arena fija de 64 MiB con free-list (sin crecimiento
  ni compactación de fragmentos).
- Page cache: sin writeback, sin páginas sucias y sin `MAP_SHARED` escribible;
  la compartición se limita a inodos inmutables con `cache_sharable`.

## IPC, futex y terminal

- Futex compartido, `REQUEUE`/`WAKE_OP`/timeouts y procesamiento de la robust
  list en `exit`.
- `epoll` avanzado (`EPOLLET`, `EPOLLONESHOT`, `eventfd`, anidamiento),
  `rseq`/`pselect` completos y calibración del tick para timeouts reales.
- El bloqueo de `wait4`, pipes, PTY, futex privado, `poll`/`epoll`, `flock` y
  `NetRead` ya está implementado; `flock` usa `Pending::Flock` y libera el
  owner al cerrar el último duplicado.

## Scheduler

- EEVDF real (deadline y slice objetivo) sobre el mismo `vruntime`.
- Syscall `nice`/`setpriority` y pesos por proceso.
- Runqueue por CPU, balanceo SMP e IPI de reschedule.
- Tickless y medición del tiempo real de CPU (no 1 tick = 1 unidad).
- Quantum configurable; el bloqueo de `wait4`, pipes, PTY, futex privado y red
  ya usa `Pending`.
- Scheduler fair y SMP como cierre de la línea de planificación.

## Virtio, block layer y F3.3

1. F3.3-a está cerrado: devfs mantiene un registro global de dispositivos de
   bloque, publica nodos `S_IFBLK | 0o660` en `/dev`, virtio-blk registra `vda`
   y `vdaN` desde MBR/GPT (`kernel: block devices ...`) y el VFS resuelve
   `/dev/vda1` o `vda1` para `mount -t ext4`. El auto-mount de `/mnt` sigue
   funcionando. F3.3-b está cerrado: cliente 9P2000.L de solo lectura
   (`Tversion`/`Tattach`/`Twalk`/`Tlopen`/`Tread`/`Treaddir`/`Tgetattr`/
   `Tclunk`, `msize` 8192, fids y `Rlerror`) y transporte virtio-9p legacy
   (`1AF4:1009`, una cola, dos descriptores, polling, mount tag), montado en
   `/host`.
2. El siguiente bloque es ext4 RW con journal replay y caché, y 9p RW
   (write/create/rename/xattrs). Después, la integración `xpm`/`xpm-aur` y
   virtio-fs. F3.2 ya dejó la red y los sockets sobre los que `xpm` puede
   construir HTTP/TLS en userland; aún necesita escritura real y el filesystem
   de host.
3. El overlay actual soporta whiteouts, copy-up de datos/metadatos/xattrs,
   symlink, hard links, rename de ficheros y `chmod`/`chown`/`utimensat`; no
   tiene ACLs, opaque dirs, redirect, rename de directorios ni workdir
   transaccional.
4. Los drivers virtio siguen limitados al transporte legacy 0.9, polling, una
   petición en vuelo y DMA sin liberación (ver `06-virtio.md`). virtio-net
   comparte esas limitaciones y añade una sola cola RX/TX, MTU 1500 y una sola
   interfaz; virtio-9p usa una cola y no soporta virtio-fs ni el transporte
   moderno `0x1049`.
5. El block layer no tiene IRQ/MSI-X, transporte moderno, writeback/flush ni
   liberación de los frames DMA; la page cache compartida ya cubre mmap RO/RX y
   `MAP_SHARED` RO. Los nodos de bloque son de solo lectura y necesitan números
   de dispositivo reales en `Metadata`/`Stat` (`st_dev`/`st_rdev` siguen siendo
   0) para un hotplug o `mknod` completos.
