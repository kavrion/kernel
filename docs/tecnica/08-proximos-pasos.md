# 08 — Próximos pasos

Hoja de ruta técnica tras F6/F4.4. F3, F4 (hasta Mesa/Wayland de laboratorio),
F5 (NVMe, xHCI, e1000e, MSI-X, VT-d con IR y dominios por BDF, AML mínimo,
KMA-M0..M3) y F6 (systemd 262 multiplataforma y login serie) están cerrados;
también las oleadas de sandbox, cgroup2/inotify/netlink ROUTE, TPM 2.0 CRB,
Secure Boot/TPM en QEMU y Wayland genérico sin shim. La oleada de
red/arranque/integración (2026-12-17) cerró además netlink con ACK/DONE y
`nlmsg_pid` del emisor, sysfs/uevent con `IFINDEX`, el completion de
`poll`/`epoll` en hilos con `resource_slot_for`, la copia de `resolv.conf` y el
`argv` con NULL en `init.c`, la consola canónica con `/dev/tty0`/`getty@tty1`,
`getrusage`(98), `openat2` con `RESOLVE_*`, `fsopen` de `sysfs` y el branding
Kavrion. El cierre del 2026-12-17 añadió la identidad propia (histórico:
entonces en `kernel-abi/src/identity.rs`; hoy identidad de producto en
`repos/abi/src/identity.rs` y `SYSNAME="Linux"` en
`repos/abi-linux/src/identity.rs`:
`PRODUCT="Kavrion"`, release `0.1.0-kavrion`, `VERSION_LINE` de Kavrion,
usada por `uname`, `lib.rs` y procfs) y la caché de directorios por montaje de ext4
(`repos/fs/src/ext4_fs/dir_cache.rs`, LRU de 16384 entradas, invalidación en
mutaciones, tabla de inodos con `Weak<InodeSlot>`, `readdir_inode`), que baja el
arranque QEMU/OVMF/KVM de ~41 s a ~28 s de pared (kernel ~0.25 s, userspace
dominante) y mejora `os.stat /usr/bin/ls` de 1.004 ms a 0.068 ms. La validación
local (tests/formato/clippy/packaging y QEMU/OVMF ~28 s hasta Multi-User) está
registrada en `02-estado-y-hitos.md` y `10-build-y-testing.md`. El flujo
instalado de `xinstall` quedó cerrado el 2026-12-17 con validación
post-instalación y autoinstalación `cidata`, confirmado en la ISO online final
del 2026-12-20. Quedan virtio-fs, journal replay/consistencia de ext4 RW, el AUR
real/builds en chroot, la deuda de red (checksum UDP de salida, reensamblado de
fragmentos IPv4, FIB mutable, TLVs de ACK extendido, DNS/TLS/HTTP en userland,
IPv6 y varias interfaces), hardware físico, scheduler SMP real, aislamiento DMA
estricto, la firma del release de producción y CI local/remota. El live Kavrion
real (ISO9660 + SquashFS + loop + overlay, initramfs live y KBI UEFI) y el
sistema instalado con Kavrion quedaron cerrados y validados en libvirt
(`live`, `auto`, `installed`) con la ISO reproducible `final5`/`final6`;
sigue pendiente la validación en hardware físico. Límites vigentes: los sockets
ICMP `SOCK_DGRAM`/`SOCK_RAW` funcionan y `ping_group_range` se expone en
`/proc/sys/net/ipv4/ping_group_range`; faltan los errores ICMP completos, el DNS
externo no se puede verificar en el entorno, LUKS/btrfs quedan fuera del MVP,
systemd mantiene el Warning/taint old-kernel benigno por la versión numérica
`0.1.0` (< 5.14) aunque la identidad sea Kavrion y `sysname` siga `Linux` por
compatibilidad, y polkit/ACL de journal tienen limitaciones. Los límites por
dominio están en los archivos 01 a 07 y en `11-deuda-y-limites.md`.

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
   `mremap` (25), `splice` (275), `ioprio_set`/`ioprio_get` (251/252),
   `statfs`/`fstatfs` (137/138), `faccessat2` (439), `fchmodat2` (452),
   `rt_sigtimedwait` (128), `kcmp` (312), `openat2` v0 con `RESOLVE_*`
   best-effort (437), `getrusage` (98) y la validación de `rseq` (334, con
   `-EOPNOTSUPP` al registrar) ya están; faltan la resolución por dentry de
   `RESOLVE_*`, `rseq` real y la tabla de conflictos de los locks POSIX de
   `fcntl` (`F_SETLK`/`F_SETLKW`/`F_GETLK`, hoy validados como no-op);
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
   La sincronización y búsqueda HTTP (F3.2-a), la descarga/instalación de
   paquetes por HTTP (F3.2-b), TLS/GPG y `xpm-aur` tier 0 están integrados;
   quedan el AUR real y los builds en chroot.
4. `fcntl` completo (tabla de conflictos de locks POSIX, flags) y pipes
   avanzados (`tee`, `vmsplice`, `F_SETPIPE_SZ`, `Pending::Splice` para pipes
   bloqueantes); `splice` ya cubre `pipe <-> fichero` y `pipe <-> pipe` (sin
   dormir: `EAGAIN`), y la tabla por proceso, los pipes básicos, los FIFOs con
   nombre, `flock`, la validación de `F_SETLK`/`F_SETLKW`/`F_GETLK` y los
   sockets ya están.
5. Permisos POSIX DAC y resolución de symlinks (`MAX_SYMLINKS`) ya están
   cableados en el VFS; el `umask` se aplica en el adaptador Linux
   (`abi-linux/src/dispatch/fs`, modo socket por hook) y servicios parte de
   `DEFAULT_UMASK = 0`; quedan `siginfo`/`sigaltstack`, señales síncronas de hardware y
   el rename de directorios en overlay, ACLs/opaque dirs/redirect y workdir
   transaccional. El sandbox de montaje ya tiene namespaces de montaje y UTS por
   proceso (`unshare`/`setns` de `CLONE_NEWNS`/`CLONE_NEWUTS`, paths mágicos
   `/proc/<pid>/ns/{mnt,uts}`), `open_tree`, `mount_setattr`, seccomp BPF
   clásico, file capabilities y `fsconfig` con opciones tmpfs/proc/sysfs;
   quedan `fspick` (`-EOPNOTSUPP`), propagación de montajes no-op, otros
   namespaces (`user`/`pid`/`net`/`ipc`/`cgroup`/`time`), `IDMAP`/user
   namespaces y la notificación de usuario de seccomp.
6. `copy_from_user`/`copy_to_user` con tratamiento de fallos de página.
7. Inicialización ordenada de servicios (initcalls).

## Red (deuda de F3.2)

- TCP fiable ya cubre retransmisión/RTO con backoff, temporizadores, ventana
  del peer y `window scale`, reensamblado OOO, congestión mínima, keepalive,
  `TIME_WAIT`, servidor `listen`/`accept`/`accept4` y DHCP con renovación y
  rebinding en runtime. Quedan SACK selectivo, SYN cookies, PMTU y el envío de
  más de un MSS por llamada.
- `O_NONBLOCK`/`SOCK_NONBLOCK` y `MSG_DONTWAIT` ya se modelan en sockets
  UDP/TCP e ICMP; `socketpair`, `sendmsg` IPv4/AF_UNIX/netlink y `recvmsg` con
  `SCM_CREDENTIALS`, `SCM_RIGHTS` (incluida la entrega cross-slot con el mismo
  `FdObject` compartido) y timestamps están cableados. Quedan `SCM_PIDFD` (solo
  `SO_PASSPIDFD` almacenado) y los filtros BPF reales.
- Checksum UDP de salida, reensamblado de fragmentos IPv4 y errores ICMP
  completos (los sockets ping/raw, `ping_group_range` y el loopback local ya
  están implementados).
- IPv6, resolución DNS en kernel, rutas múltiples y varias interfaces; el DNS,
  TLS y HTTP quedan en userland fuera del v1. `setsockopt`/`getsockopt` ya
  cubren `SOL_SOCKET` (timestamps, `SO_PASSRIGHTS`, `SO_PASSPIDFD`,
  `SO_PEERCRED`, `SO_PEERGROUPS`, buffers duplicados y `*BUFFORCE`, filtros
  estructurales) y `SOL_NETLINK`; la pila actual tiene una sola interfaz
  (virtio-net o e1000e).
- netlink `KOBJECT_UEVENT` (cola, grupos 1/2/3, envío usuario-usuario
  unicast/multicast, snapshot de inventario con `IFINDEX`, membresía
  ADD/DROP/LIST y hook de `/sys/.../uevent`) y `recvmsg` con
  `SCM_CREDENTIALS`/`SCM_RIGHTS`/timestamps; `ROUTE` tiene provider neutral
  conectado en `repos/services/src/net/route.rs` sobre `kernel_net::network`
  (sin wire rtnetlink ni `network/convert.rs`; traducción en
  `abi-linux/src/dispatch/net/netlink/route/linux.rs`) con inventario `lo` (ifindex 1) / interfaz activa
  (`eth0`, ifindex 2), direcciones, rutas derivadas (subred/default) y vecinos
  ARP, GETLINK/GETADDR/GETROUTE/GETNEIGH con filtros, ACK/DONE y ACK con el
  `nlmsg_pid` del emisor, mutaciones NEW/SET/DEL con multicast a los grupos
  rtnetlink, `SOL_NETLINK` booleano, `NETLINK_PKTINFO`/cmsg,
  `MSG_PEEK|MSG_TRUNC`, tolerancia al padding de ceros/último frame no alineado de
  iproute2 y Ethernet físico sin `IFLA_INFO_KIND=ether`; `IFINDEX` en
  `/sys/class/net/*/uevent`; `GENERIC` cubre el controlador mínimo para
  NetworkManager. Faltan FIB mutable/rutas multipath, TLVs de ACK extendido,
  rings RX/TX, uevent escribible general, errores ICMP completos y el
  fuzzing de los parsers ARP/IPv4/TCP/pila; `ping_group_range` ya está
  expuesto por procfs.

## Memoria y page cache

- Ventana baja de 1 GiB (`0x0040_0000..0x4000_0000`) para `ET_EXEC` fijos
  grandes y `brk`; región alta de 4 GiB (`USER_HIGH_SIZE`) con 8 MiB de
  intérprete, 256 MiB de main `ET_DYN` grande, `mmap` desde
  `USER_HIGH_MMAP_FLOOR` (el límite del main) hasta `USER_HIGH_MMAP_TOP`
  (~3816 MiB menos una guard page) y 8 MiB de pila dinámica; la tabla es de
  hasta 65536 VMAs (`MAX_VMAS`, crece bajo demanda y fusiona adyacentes
  compatibles). Un main alto conserva
  `brk = USER_BASE`; la colocación y la inserción de la VMA comparten lock para
  que dos `mmap` concurrentes no reserven el mismo hueco.
- Contabilidad del heap: arena fija de 1 GiB (`HEAP_SIZE` del stub) con
  free-list (sin crecimiento ni compactación de fragmentos); las cargas ELF y
  las tablas de usuario usan reservas fallibles (`ENOMEM`), el page cache está
  acotado a 160 MiB en slabs con pool de ranuras libres y reclaim desde el
  allocator, sus páginas pinned pueden superar ese presupuesto y tmpfs mantiene
  ficheros dispersos (`ftruncate` no materializa heap hasta escribir).
- Page cache: writeback básico para `MAP_SHARED` escribible de tmpfs
  (`shared_writable`) al desmapear/`exit`/`msync`; faltan páginas sucias por
  página y coherencia fuerte con `write(2)`/`truncate(2)` concurrentes; la
  compartición RO sigue limitada a inodos inmutables con `cache_sharable`.

## IPC, futex y terminal

- Futex compartido, `REQUEUE`/`WAKE_OP` y procesamiento de la robust list en
  `exit`; los timeouts de `WAIT`/`WAIT_BITSET` ya existen.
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
- `getpriority`/`setpriority` ya traducen nice a nivel neutral en
  `abi-linux/src/dispatch/process/priority.rs`, instalan la tabla CFS Linux con
  `set_priority_weight_hook` y comprueban `CAP_SYS_NICE`; queda pulir
  medición/herencia y prioridades reales de hilos.
- Runqueue por CPU, balanceo SMP e IPI de reschedule.
- Tickless y medición del tiempo real de CPU (no 1 tick = 1 unidad).
- Quantum configurable; el bloqueo de `wait4`, pipes, PTY, futex privado y red
  ya usa `Pending`.
- Scheduler fair y SMP como cierre de la línea de planificación.

## ACPI, DMAR e IOMMU (deuda F5)

El inventario ACPI y la tabla TPM2 están integrados: `repos/services/src/acpi.rs` conserva el
recorrido MADT/MCFG/FACP del timer/APs, ejecuta `AcpiTables::parse` para
publicar `kernel: acpi tables=N dsdt=yes|no ssdt=N`, la tabla `TPM2` y el DMAR
(`kernel: iommu dmar units=N|none`). El IOMMU programa VT-d con dominio
identidad, remapping de interrupciones y dominios por BDF; el AML mínimo
resuelve `\_S5`/`_CRS`/`_PRT`/`_DSM`. Límites y siguiente trabajo:

1. Ampliar el intérprete AML: Embedded Controller, power resources, `_PRT`
   completo, métodos arbitrarios y reserva de regiones desde `_CRS`.
2. ATS/PRI y RMRR efectivo (el aislamiento DMA estricto por dispositivo ya se implementó en 2026-12-30; antes passthrough
   traducido), reserva efectiva de RMRR y liberación dinámica de dominios.
3. Los device scopes se usan para dominios de interrupción por BDF; falta
   validar `include_pci_all`, `IOMMU_FLAG`/passthrough selectivo y hotplug.
4. `iommu-smoke.py`/`iommu-ir-smoke.py` cubren inventario, remapping y
   dominios; faltan inyección de faults, prueba de IOTLB y un test negativo de
   dispositivo no autorizado.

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
2. Quedan journal replay/consistencia de ext4 RW y virtio-fs. El camino local
   de `xpm` está cerrado con el main `ET_DYN` alto, `fsync`/`futimens`,
   `getrandom` y el lock de VMAs; también la sincronización/búsqueda HTTP, la
   descarga/instalación de paquetes por HTTP, TLS/GPG y `xpm-aur` tier 0. Quedan
   el AUR real/builds en chroot, virtio-fs, IPv6 y la deuda de red pendiente
   (checksum UDP de salida, fragmentos IPv4, FIB mutable, TLVs de ACK extendido).
3. El overlay actual soporta whiteouts, copy-up de datos/metadatos/xattrs,
   symlink, hard links, rename de ficheros y `chmod`/`chown`/`utimensat`; no
   tiene ACLs, opaque dirs, redirect, rename de directorios ni workdir
   transaccional.
4. Los drivers virtio siguen limitados al transporte legacy 0.9, polling, una
   petición en vuelo y DMA sin liberación (ver [`06-virtio.md`](06-virtio.md)). virtio-net
   comparte esas limitaciones y añade una sola cola RX/TX, MTU 1500 y una sola
   interfaz; virtio-9p usa una cola y no soporta virtio-fs ni el transporte
   moderno `0x1049`.
5. NVMe y e1000e/xHCI usan MSI-X con IRQ real; virtio sigue en transporte
   legacy 0.9, polling y DMA sin liberación. `st_dev`/`st_rdev` ya se codifican
   desde `Metadata`; los nodos de bloque siguen siendo de solo lectura y
   necesitan hotplug/major-minor reales y `mknod` de bloque para completarse.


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

Estado posterior (2026-12-15):

1. **Servicios de usuario:** `dbus-broker`, `dm-event.socket`,
   `systemd-coredump.socket`, `/dev/log`, `ldconfig -X`, el lock de consola, el
   reloj calibrado y `ioprio_set/get` funcionan en QEMU/OVMF. Las syscalls
   `settimeofday`, `fadvise64`, `add_key`, `name_to_handle_at`, `bpf`,
   `copy_file_range`, `rseq`, `openat2`, `setxattrat` y `getrusage` están
   despachadas con validación y errores honestos; en la validación final solo
   queda `kernel: enosys 467` benigno. Con UTS/mnt namespaces
   (`CLONE_NEWUTS`/`CLONE_NEWNS`, `sethostname`/`setdomainname`,
   `/proc/<pid>/ns/{mnt,uts}`) cerrados, siguen fuera el resto de namespaces y
   `rseq`/`bpf`/`add_key`/`name_to_handle_at` reales.
2. **Sandbox real:** namespaces de montaje y UTS por proceso
   (`unshare`/`setns`), `open_tree`/`mount_setattr`, seccomp BPF, file
   capabilities, DAC y `fsconfig` con opciones tmpfs/proc/sysfs implementados y
   cubiertos por `sandbox-smoke.py`; quedan `fspick` (`-EOPNOTSUPP`),
   propagación no-op, otros namespaces, `IDMAP` y notificación de seccomp.
3. **cgroup2/inotify/netlink:** `cgroup.events` con `IN_MODIFY`, inotify real
   por `(fs_key, ino)` sin shim y `NETLINK_ROUTE` con provider del kernel,
   rutas/vecinos, multicast, `SOL_NETLINK` booleano, `NETLINK_PKTINFO` y
   `GENERIC` mínimo están implementados; faltan límites reales de cgroup,
   `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`, `CLOSE_WRITE` en
   `close_range`/`dup2`/`dup3`, FIB mutable/rutas multipath y TLVs de ACK
   extendido.
4. **Cierre:** KMA-M3 está integrado en el arranque y TPM 2.0 CRB tiene driver
   (`ACPI TPM2`, PCR 16, `/dev/tpm0`, `/sys/class/tpm/tpm0`); Secure Boot/TPM
   tienen smokes verdes y Mesa/Wayland pasan sin shim (no cableados en la
   matriz). Quedan hardware real, scheduler SMP real, ATS/RMRR efectivo,
   TPM 1.2/TIS/`/dev/tpmrm0`/log de eventos/sellado y CI del workspace.

## Pendientes obligatorios del propietario

1. Identidad del kernel: **cerrada** el 2026-12-17. Tras el split, la
   identidad de producto vive en `repos/abi/src/identity.rs` (`PRODUCT="Kavrion"`,
   `PRODUCT_VERSION="0.1.0"`, `RELEASE="0.1.0-kavrion"`, `VERSION="#1 Kavrion
   0.1.0"`, `MACHINE="x86_64"`, `VERSION_LINE="Kavrion version 0.1.0-kavrion
   (Kavrion) #1 Kavrion 0.1.0"`, `OS_RELEASE=RELEASE`,
   `VERSION_SYSCTL=VERSION`) y `SYSNAME="Linux"` en
   `repos/abi-linux/src/identity.rs`; la identidad de la vista `/proc` se
   instala desde `repos/abi-linux/src/linux_views/` con `ProcIdentity`/
   `set_proc_identity` (`ostype` `Kavrion` en nativo y `Linux` en compat).
   Verificado en VM: `uname -a` ->
   `Linux kavrion 0.1.0-kavrion #1 Kavrion 0.1.0 x86_64 GNU/Linux`;
   `hostnamectl` -> `Operating System: Kavrion`, `Kernel: Linux 0.1.0-kavrion`;
   `/proc/sys/kernel/osrelease` -> `0.1.0-kavrion`. El Warning/taint old-kernel
   de systemd sigue apareciendo por la versión numérica `0.1.0` < 5.14 (benigno).
2. Tiempo de arranque: **cerrado** el 2026-12-17 con la caché de directorios de
   ext4 (`repos/fs/src/ext4_fs/dir_cache.rs`, 16384 entradas LRU, invalidación
   en mutaciones; `inode_cache.rs` con `Weak<InodeSlot>`; `readdir_inode` en
   `ext4-ro`); QEMU/OVMF/KVM instalado pasa de ~41 s a ~28 s de pared y la línea
   final de systemd es `Startup finished in 250ms (kernel) + 24.897s
   (userspace) = 25.148s` (kernel ~0.25 s, userspace dominante). Evidencia:
   `cache/live-test/install-target.qcow2` y `cache/live-test/final4-serial.log`
   (ignorados por git).
3. Instalación completa de `xinstall`: **cerrada** el 2026-12-17 con
   validación post-instalación, fallos fatales, NetworkManager por defecto y
   E2E `core` + autoinstalación `cidata` superadas, confirmada en la ISO online
   final del 2026-12-20. El live Kavrion real (ISO9660/SquashFS/loop/overlay,
   initramfs live, KBI UEFI) está cerrado y validado en libvirt con la ISO
   reproducible `final5`/`final6`; el sistema instalado arranca con Kavrion.
   Siguen abiertos hardware físico, scheduler SMP por CPU, aislamiento DMA
   estricto, release firmado y CI local/remota.
