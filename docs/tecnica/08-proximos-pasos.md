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
   41-55 (`socket`, `socketpair`, `bind`, `connect`, `listen`, `accept`/`accept4`,
   `sendto`, `recvfrom`, `sendmsg`/`recvmsg`, `shutdown`, `getsockname`,
   `getpeername`, `setsockopt`/`getsockopt`) sobre `FdObject::Socket`. Después se
   añadieron eventfd/eventfd2 (284/290), opciones de socket (`SOL_SOCKET` con
   timestamps/credenciales/filtros estructurales y `SOL_NETLINK` ADD/DROP/LIST),
   `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e `IPPROTO_TCP`/`IPPROTO_UDP` en `socket`,
   `sendmsg`/`recvmsg` para todas las familias y `sendto`/`recvfrom` sobre TCP con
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
   `Tunlinkat` y `NinePInode` implementando las mutaciones. `fchdir` (81),
   `mremap` (25), `splice` (275) e `ioprio_set`/`ioprio_get` (251/252) quedaron
   cubiertos en wave-1; quedan `statfs` (137), `faccessat2` (439), `openat2`
   (437), `fchmodat2` (452), `rt_sigtimedwait` (128), `kcmp` (312) y `rseq`
   (334); la tabla real de conflictos de los locks POSIX de `fcntl`
   (`F_SETLK`/`F_SETLKW`/`F_GETLK`, hoy validados como no-op);
   `mknod` de char/block/socket; el rename de directorios en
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
4. `fcntl` completo (tabla de conflictos de locks POSIX, flags) y pipes
   avanzados (`tee`, `vmsplice`, `F_SETPIPE_SZ`, `Pending::Splice` para pipes
   bloqueantes); `splice` ya cubre `pipe <-> fichero` y `pipe <-> pipe` (sin
   dormir: `EAGAIN`), y la tabla por proceso, los pipes básicos, los FIFOs con
   nombre, `flock`, la validación de `F_SETLK`/`F_SETLKW`/`F_GETLK` y los
   sockets ya están.
5. Resolución de symlinks en el path walk (`MAX_SYMLINKS`), conectar los
   permisos POSIX de `kernel-fs` en `kernel`, aplicación del `umask`,
   `siginfo`/`sigaltstack` y señales síncronas de hardware. En overlay faltan
   ACLs/opaque dirs/redirect, rename de directorios y workdir transaccional.
   En `kernel-fs` ya están `Credentials`/`AccessMode`/`InodeMeta`,
   `MountNamespace` clonable, `MountAttrUpdate`, `DetachedMountTree` y tmpfs
   `mode=`/`size=`; falta cablearlos en `kernel` (`unshare`, `open_tree`,
   `mount_setattr`, pasar `data` al driver).
6. `copy_from_user`/`copy_to_user` con tratamiento de fallos de página.
7. Inicialización ordenada de servicios (initcalls).

## Red (deuda de F3.2)

- TCP completo: retransmisión con RTO/backoff, temporizadores, ventana
  dinámica y reensamblado de segmentos fuera de orden. Hoy un segmento futuro
  solo provoca un ACK con `rcv_nxt` y no se reensambla.
- Servidor TCP: `listen`/`accept` con backlog y sockets pasivos ya existen;
  faltan retransmisión/RTO, temporizadores y ventana dinámica.
- `O_NONBLOCK` y `MSG_DONTWAIT` generales por descriptor de socket en UDP/TCP;
  `socketpair`, `sendmsg` AF_UNIX/netlink y `recvmsg` con `SCM_CREDENTIALS`,
  `SCM_RIGHTS` (incluida la entrega cross-slot con el mismo `FdObject`
  compartido) y timestamps ya están cableados. Quedan `SCM_PIDFD` (solo
  `SO_PASSPIDFD` almacenado) y los filtros BPF reales.
- Checksum UDP de salida, reensamblado de fragmentos IPv4 y errores ICMP.
- IPv6, renovación DHCP, resolución DNS en kernel, rutas múltiples y varias
  interfaces. `setsockopt`/`getsockopt` ya cubren `SOL_SOCKET` (timestamps,
  `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_PEERCRED`, buffers duplicados y
  `*BUFFORCE`, filtros estructurales) y `SOL_NETLINK`; la pila actual tiene una
  sola interfaz (virtio-net o e1000e) y configuración de arranque.
- netlink `KOBJECT_UEVENT` (cola, grupos 1/2/3, envío usuario-usuario
  unicast/multicast, snapshot de inventario, membresía ADD/DROP/LIST y hook de
  `/sys/.../uevent`) y `recvmsg` con `SCM_CREDENTIALS`/`SCM_RIGHTS`/timestamps; `ROUTE`
  comparte bind/cola/entrega pero no tiene atributos ni kernel input; faltan
  productor hotplug, `NETLINK_PKTINFO`, uevent escribible general y el fuzzing
  de los parsers ARP/IPv4/TCP/pila.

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
- Page cache: writeback básico para `MAP_SHARED` escribible de tmpfs
  (`shared_writable`) al desmapear/`exit`/`msync`; faltan páginas sucias por
  página y coherencia fuerte con `write(2)`/`truncate(2)` concurrentes; la
  compartición RO sigue limitada a inodos inmutables con `cache_sharable`.

## IPC, futex y terminal

- Futex compartido, `REQUEUE`/`WAKE_OP`/timeouts y procesamiento de la robust
  list en `exit`.
- `epoll` anidado y `EPOLLEXCLUSIVE`, `rseq`/`pselect` completos y calibración
  del tick para timeouts reales. `EPOLLET` y `EPOLLONESHOT` ya están
  soportados por registro (con contador de pipe/eventfd y rearme por
  `EPOLL_CTL_MOD`). `eventfd` ya está implementado con
  `Pending::EventfdRead` y readiness en `poll`/`epoll`.
- El bloqueo de `wait4`, pipes, PTY, eventfd, futex privado, `poll`/`epoll`,
  `flock` y `NetRead` ya está implementado; `flock` usa `Pending::Flock` y
  libera el owner al cerrar el último duplicado.

## Scheduler

- EEVDF real (deadline y slice objetivo) sobre el mismo `vruntime`.
- Integrar `setpriority`/`getpriority` (ya aceptados con tabla lateral por PID)
  con el peso del scheduler y la comprobación de `CAP_SYS_NICE`.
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

Estado: **Multi-User System y login serie verdes en imagen release** (KVM).
El getty de `ttyS0` inicia sesion con autologin root y da shell interactiva;
`filemap-smoke.py` es verde. La imagen debug es ~3x mas lenta y no cabe en el
timeout del laboratorio: usar `cargo xtask image --release`.

Pendiente:

1. Servicios no bloqueantes: `dbus-broker`, socket `systemd-coredump` y symlink
   `/dev/log`. `dm-event.socket` (FIFOs `O_RDWR`) y el lock de `/dev/console` ya
   tienen soporte en host y quedan por validar en QEMU. El loader ya soporta
   static PIE (`ldconfig`); queda validar `ldconfig.service` en QEMU.
2. Sandbox real: cablear en `kernel` los namespaces de montaje clonables,
   permisos DAC y árboles/atributos que ya expone `kernel-fs` (`MountNamespace`,
   `Credentials`, `MountAttrUpdate`, `DetachedMountTree`), `open_tree`/`fspick`/
   `mount_setattr`, `unshare`, seccomp y file capabilities.
3. cgroup2 (`cpu.stat` real y límites), inotify (ya real por `(fs_key, ino)` sin
   shim; faltan `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE` y `CLOSE_WRITE` en
   `close_range`/`dup2`/`dup3`) y
   netlink `ROUTE`/hotplug.
4. KMA-M3, hardware real, scheduler SMP real, aislamiento DMA estricto y CI.
   Secure Boot y TPM tienen smokes de firmware verificados (OVMF secboot con
   claves locales; ACPI TPM2 con `swtpm`), pero el driver TPM del kernel sigue
   pendiente (diseño en `kernel-packaging/docs/tpm2-diseno.md`).
