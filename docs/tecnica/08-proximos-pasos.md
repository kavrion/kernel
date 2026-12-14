# 08 — Próximos pasos

Hoja de ruta técnica tras F2.1 y estado de F3. F3.1 (metadatos, enlaces,
`dirfd`, xattrs, `flock`, `mknod`/FIFOs y overlay), F3.2 (virtio-net, pila
IPv4/ARP/ICMP/UDP/TCP cliente y sockets), F3.2-a (sincronización y búsqueda HTTP
de la base de datos de `xpm`), F3.3-a/b/c (nodos de bloque, 9p RO y 9p RW) y
F3.4 (xpm local y `/persist`) están cerrados; F5 integró NVMe, el fallback
e1000e sin virtio-net y el inventario ACPI/DMAR (`AcpiTables` + `Dmar`). El
siguiente bloque es ext4 RW, virtio-fs, la
descarga/instalación de paquetes `xpm` por HTTP (hoy falla después de la
extracción), TLS/GPG, `xpm-aur` y la deuda de red (renovación DHCP, DNS
runtime, varias interfaces y ventana TCP). Los límites vigentes están en los
archivos 01 a 07.

## Syscalls y userland

1. F3.1-a cubre `mkdir`/`mkdirat`/`rmdir`, `symlink`/`link`/`rename`,
   `readlink`, `chmod`/`chown`/`utimensat` y los metadatos de `stat`/`statx`.
   F3.1-b añade `dirfd` real en las variantes `*at`, xattrs `user.*` en tmpfs
   (188-199) y `flock` advisory con bloqueo real. F3.1-c cierra
   `mknod`/`mknodat` (133/259) y los FIFOs con nombre. El overlay añade hard
   links con copy-up, rename de ficheros con whiteouts y xattrs; el rename de
   directorios sigue en `-EXDEV`.
2. F3.2 cerró la red: virtio-net legacy y el fallback e1000e (F5), `NetStack`
   con ARP, IPv4, ICMP echo reply, UDP y TCP cliente; la pila global con
   configuración DHCP/estática de QEMU user-mode (`10.0.2.15/24`, gw
   `10.0.2.2`, DNS `10.0.2.3`); y los sockets
   41-53 (`socket`, `bind`, `connect`, `sendto`, `recvfrom`, `shutdown`,
   `getsockname`, `getpeername`) sobre `FdObject::Socket`. Después se añadieron
   eventfd/eventfd2 (284/290), `getsockopt` 55 (`SOL_SOCKET`, `SO_ERROR`/
   `SO_TYPE`/`SO_DOMAIN`/`SO_PROTOCOL`), `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e
   `IPPROTO_TCP`/`IPPROTO_UDP` en `socket`, y `sendto`/`recvfrom` sobre TCP con
   dirección nula. `recv`/`read` bloquean con `Pending::NetRead`; `send`/`write`
   no bloquean. F3.2-a cerró la sincronización y búsqueda HTTP de la base de
   datos de `xpm` (`xpm -Sy` descarga `xaudit.db`, `xpm -Ss` lista
   `xaudit/xaudit-hello 1.0.0-1`, smoke `xpm-net`); la descarga/instalación de
   paquetes por HTTP está integrada (F3.2-b) y TLS/GPG se validan con smokes
   locales.
3. F3.3-a cerró los nodos de bloque en `/dev` (registro global, lectura
   alineada, `EROFS`) y el montaje ext4 por fuente (`/dev/vda1` o `vda1`).
   F3.3-b cerró el 9P2000.L de solo lectura con transporte virtio-9p legacy y
   montaje en `/host`; F3.3-c lo amplió a read-write con
   `Tlcreate`/`Twrite`/`Trenameat`/`Tsetattr`/`Tlink`/`Tmkdir`/`Tmknod`/
   `Tunlinkat` y `NinePInode` implementando las mutaciones. Quedan `fchdir`
   (81), `statfs` (137), `faccessat2` (439), `openat2` (437) y `fchmodat2`
   (452); los locks POSIX de `fcntl` (`F_SETLK`/`F_SETLKW`/`F_GETLK`);
   `O_RDWR` de FIFO y `mknod` de char/block/socket; el rename de directorios en
   overlay, la unificación de los alias lower no copiados y el workdir
   transaccional. El `dirfd` actual guarda la ruta absoluta al abrir; un rename
   de directorio o un cambio de montaje puede dejarla obsoleta, y no hay
   resolución por dentry. En 9p faltan xattrs nativos (el adaptador del overlay
   persistente ve lista vacía), `mknod` de char/block/socket y los wrappers
   creados antes de un rename; `fsync`/`fdatasync` validan el fd y devuelven 0
   sin enviar `Tfsync`. El camino local de `xpm` está cerrado con el main
   `ET_DYN` alto, `fsync`/`futimens`, `getrandom` y el lock de colocación e
   inserción de VMAs; el smoke `xpm` instala un paquete en `/tmp/xpmsmoke/root`.
   La sincronización y búsqueda HTTP de la base de datos (F3.2-a) está cerrada
   con el smoke `xpm-net`; quedan la descarga/instalación de paquetes por HTTP
   (falla después de la extracción), TLS/GPG y `xpm-aur`.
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
- Servidor TCP: `listen`/`accept` con backlog y sockets pasivos ya existen;
  faltan retransmisión/RTO, temporizadores y ventana dinámica.
- `O_NONBLOCK` y `MSG_DONTWAIT` por descriptor de socket, `sendmsg`/`recvmsg`
  con `iovec` y `socketpair`; hoy `recv` siempre duerme y los vectores de socket
  no existen.
- Checksum UDP de salida, reensamblado de fragmentos IPv4 y errores ICMP.
- IPv6, renovación DHCP, resolución DNS en kernel, rutas múltiples,
  `setsockopt` y varias interfaces. `getsockopt` ya cubre las cuatro opciones
  `SOL_SOCKET` que usa un cliente HTTP; la pila actual tiene una sola interfaz
  (virtio-net o e1000e) y configuración de arranque.
- netlink `KOBJECT_UEVENT` con cola, multicast y snapshot de inventario;
  `ROUTE` sigue discard-only y faltan el productor hotplug y el fuzzing de los
  parsers ARP/IPv4/TCP/pila.

## Memoria y page cache

- Región alta de 256 MiB (`USER_HIGH_SIZE`): 8 MiB de intérprete, 16 MiB de
  main `ET_DYN` grande,
  `mmap` desde `USER_HIGH_MMAP_FLOOR` (el límite del main) hasta
  `USER_HIGH_MMAP_TOP` (~216 MiB menos una guard page) y 8 MiB de pila
  dinámica; la tabla es de 256 VMAs (`MAX_VMAS`). Un main alto conserva
  `brk = USER_BASE`; la colocación y la inserción de la VMA comparten lock para
  que dos `mmap` concurrentes no reserven el mismo hueco.
- Contabilidad del heap: arena fija de 64 MiB con free-list (sin crecimiento
  ni compactación de fragmentos).
- Page cache: sin writeback, sin páginas sucias y sin `MAP_SHARED` escribible;
  la compartición se limita a inodos inmutables con `cache_sharable`.

## IPC, futex y terminal

- Futex compartido, `REQUEUE`/`WAKE_OP`/timeouts y procesamiento de la robust
  list en `exit`.
- `epoll` avanzado (`EPOLLET`, `EPOLLONESHOT`, anidamiento), `rseq`/`pselect`
  completos y calibración del tick para timeouts reales. `eventfd` ya está
  implementado con `Pending::EventfdRead` y readiness en `poll`/`epoll`.
- El bloqueo de `wait4`, pipes, PTY, eventfd, futex privado, `poll`/`epoll`,
  `flock` y `NetRead` ya está implementado; `flock` usa `Pending::Flock` y
  libera el owner al cerrar el último duplicado.

## Scheduler

- EEVDF real (deadline y slice objetivo) sobre el mismo `vruntime`.
- Syscall `nice`/`setpriority` y pesos por proceso.
- Runqueue por CPU, balanceo SMP e IPI de reschedule.
- Tickless y medición del tiempo real de CPU (no 1 tick = 1 unidad).
- Quantum configurable; el bloqueo de `wait4`, pipes, PTY, futex privado y red
  ya usa `Pending`.
- Scheduler fair y SMP como cierre de la línea de planificación.

## ACPI, DMAR e IOMMU (deuda F5)

El inventario ACPI está integrado: `src/acpi.rs` conserva el recorrido
MADT/MCFG/FACP del timer/APs y ejecuta `AcpiTables::parse` para publicar
`kernel: acpi tables=N dsdt=yes|no ssdt=N` y el DMAR
(`kernel: iommu dmar units=N|none`). `iommu-smoke.py` cubre QEMU q35 con y sin
`-device intel-iommu`. Límites y siguiente trabajo:

1. No hay intérprete AML: DSDT/SSDT solo aportan dirección y longitud. Faltan
   namespace, `_CRS`/`_PRT`/`_DSM`, evaluación de métodos y reserva de regiones
   desde `_CRS`.
2. El IOMMU no se programa. El siguiente paso es mapear el MMIO de cada DRHD,
   verificar la versión/capabilities, crear una unidad de dominio con context
   tables y tablas de segundo nivel, habilitar translation y montar una fault
   queue; después, IOTLB invalidation y remapping de interrupciones (con
   `DMAR_FLAG_INTERRUPT_REMAP`), y reservar RMRR antes de asignar DMA.
3. Los device scopes se parsean pero no se usan para identificar el BDF de cada
   dispositivo ni para validar `include_pci_all`; hoy virtio, NVMe, e1000e y
   xHCI siguen usando direcciones físicas directas. Tampoco hay
   `IOMMU_FLAG`/passthrough por dispositivo, ni ATS/PRI, ni hotplug.
4. `iommu-smoke.py` demuestra inventario, no aislamiento DMA: no inyecta
   faults, no prueba IOTLB y no comprueba que un dispositivo no autorizado no
   pueda escribir memoria.

## Virtio, block layer y F3.3

1. F3.3-a está cerrado: devfs mantiene un registro global de dispositivos de
   bloque, publica nodos `S_IFBLK | 0o660` en `/dev`, virtio-blk registra `vda`
   y `vdaN` desde MBR/GPT (`kernel: block devices ...`) y el VFS resuelve
   `/dev/vda1` o `vda1` para `mount -t ext4`. El auto-mount de `/mnt` sigue
   funcionando. F3.3-b está cerrado: cliente 9P2000.L de solo lectura
   (`Tversion`/`Tattach`/`Twalk`/`Tlopen`/`Tread`/`Treaddir`/`Tgetattr`/
   `Tclunk`, `msize` 8192, fids y `Rlerror`) y transporte virtio-9p legacy
   (`1AF4:1009`, una cola, dos descriptores, polling, mount tag), montado en
   `/host`. F3.3-c está cerrado: el cliente añade `Tlcreate`, `Tsymlink`,
   `Tmknod`, `Treadlink`, `Tsetattr`, `Tfsync`, `Tlink`, `Tmkdir`,
   `Trenameat`, `Tunlinkat` y `Twrite` (troceado a `msize - 23`), y
   `NinePInode` implementa create/mkdir/mknod (REG/FIFO)/unlink/rmdir/symlink/
   hard_link/rename/write/truncate/set_mode/set_owner/set_times; el VFS monta
   `/host` con `MountFlags::empty`, `open_file` acepta `O_CREAT` y `rename`
   delega en `Trenameat` con `EXDEV` por `filesystem_id`. El módulo se reparte
   en `ninep.rs`, `ninep/proto.rs`, `ninep/inode.rs` y `ninep/tests.rs`. Tras el
   montaje RW, `mount_persistent_overlay` crea `/host/root/{lower,upper,work}` y
   monta `/persist`; el adaptador normaliza `ENOENT`/`EEXIST` y trata el listado
   de xattrs no soportado como vacío, y `persist-smoke` valida la escritura y la
   lectura tras un reinicio. Faltan xattrs nativos, `mknod` de
   char/block/socket y los wrappers anteriores a un rename; `fsync`/`fdatasync`
   validan el fd y devuelven 0 sin enviar `Tfsync`.
2. El siguiente bloque es ext4 RW con journal replay y caché; después,
   virtio-fs. El camino local de `xpm` ya está cerrado con el main `ET_DYN`
   alto, `fsync`/`futimens`, `getrandom` y el lock de VMAs, y F3.2-a cerró la
   sincronización/búsqueda HTTP de la base de datos. La descarga/instalación de
   paquetes por HTTP (F3.2-b), TLS/GPG y `xpm-aur` tier 0 están integrados;
   quedan el AUR real/builds en chroot, virtio-fs, IPv6 y la deuda de red
   (retransmisión y ventana TCP).
3. El overlay actual soporta whiteouts, copy-up de datos/metadatos/xattrs,
   symlink, hard links, rename de ficheros y `chmod`/`chown`/`utimensat`; no
   tiene ACLs, opaque dirs, redirect, rename de directorios ni workdir
   transaccional.
4. Los drivers virtio siguen limitados al transporte legacy 0.9, polling, una
   petición en vuelo y DMA sin liberación (ver [`06-virtio.md`](06-virtio.md)). virtio-net
   comparte esas limitaciones y añade una sola cola RX/TX, MTU 1500 y una sola
   interfaz; virtio-9p usa una cola y no soporta virtio-fs ni el transporte
   moderno `0x1049`.
5. El block layer no tiene IRQ/MSI-X, transporte moderno, writeback/flush ni
   liberación de los frames DMA; la page cache compartida ya cubre mmap RO/RX y
   `MAP_SHARED` RO. Los nodos de bloque son de solo lectura y necesitan números
   de dispositivo reales en `Metadata`/`Stat` (`st_dev`/`st_rdev` siguen siendo
   0) para un hotplug o `mknod` completos.


## F6 (2026-12-13): executor en marcha, cuelgue del fdinfo resuelto

systemd 262 monta los sistemas de archivos y lanza generadores y
`systemd-executor`. La cadena de ejecución ya funciona: capabilities/ambient
caps, credenciales, `close_range`, `clone3` con pidfd y `vfork` con pila; el
executor executa `/proc/self/fd/9`.

El cuelgue posterior tras la carga dinámica era una reentrada del lock global
del VFS, no un problema del LAPIC ni del loader. Evidencia recogida con el
gdbstub de QEMU sobre el guest colgado:

- CPU en ring 0 (`cs=0x8`), `IF=0`, girando en
  `SpinLock<kernel_fs::vfs::Vfs>::lock`.
- LVT del timer periódica (vector 32) y `IRR=32` pendiente; `TICKS` congelado
  en `0x158f`. El timer seguía armado: no llegaba el IRQ porque el syscall
  mantiene las interrupciones enmascaradas.
- `CURRENT_FRAME` apuntaba a una trama con `rax=257` (`openat`), `rdi=-100`
  (`AT_FDCWD`) y `rsi="/proc/self/fdinfo/55"`.
- La pila del kernel era
  `proc_backend::fdinfo -> vfs::mount_table -> SpinLock<Vfs>::lock`.

`fdinfo_lookup_with` consulta al backend durante el walk de la ruta. El
backend calculaba `mnt_id` con `mount_table`, que vuelve a tomar `VFS` cuando
`resolve_root_path` ya lo tiene: auto-deadlock en un solo CPU y con `IF=0`.
La corrección introduce `mount_table_try` (instantánea no bloqueante) y hace
que `fdinfo` use la tabla vacía cuando el registro ya está tomado; la lectura
de `/proc/<pid>/fdinfo/<fd>` fuera del walk conserva el `mnt_id` real. El test
directo en guest (`cat /proc/self/fdinfo/0`) devuelve `pos`, `flags`,
`mnt_id: 1` e `ino` y sale con 0.

Bloqueos restantes:

1. La tabla de montajes plana actual descarta los montajes descendientes al
   montar un padre (`Vfs::mount`). El laboratorio F6 montaba `/dev/shm` y
   `/dev/pts` antes de `devtmpfs` sobre `/dev` y dependía de que el walker
   resolviera el target exacto oculto; con el descarte, systemd no encuentra
   `/dev/shm` y aborta en "Failed to mount API filesystems" antes de llegar a
   journald. Hay que reconciliar el laboratorio con la semántica de montajes
   (o dar a devtmpfs un directorio `shm`) antes de repetir el smoke multi-user.
2. Namespaces de montaje y la API clásica/nueva (`open_tree`, `move_mount`,
   `fsopen`/`fsmount`, `mount_setattr`) para el sandbox de `systemd-executor`.
3. Seccomp, file capabilities y comprobación de permisos VFS.
4. `/sys` real con `.device`, udev/logind y una consola serie que no dependa
   del modo contenedor.
