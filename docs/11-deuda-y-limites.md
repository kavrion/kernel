# 11 — Deuda y límites

La hoja de ruta por dominio y el estado de la deuda están en
[tecnica/08-proximos-pasos.md](tecnica/08-proximos-pasos.md); el resumen de
estado verificado, en [docs/README.md](README.md).

## Limitaciones actuales

- El quantum del timer no está calibrado y el scheduler es CFS-like sin
  deadline/EEVDF: usa `vruntime` y peso por nice, pero no hay syscall `nice`
  todavía (todos los procesos pesan `NICE_0_LOAD`), no mide el tiempo real de
  CPU (1 tick = 1 unidad), el quantum es fijo y SMP/runqueues por CPU siguen
  pendientes; `wait4`, los pipes, los PTY, eventfd, la red y el futex privado
  usan `Pending` y el hook de salida. La inanición está acotada por `vruntime`,
  no por una cota de latencia.
- `futex` cubre `WAIT`/`WAKE` y bitsets dentro del mismo tgid; sin futex
  compartido entre procesos, `REQUEUE`, `WAKE_OP`, prioridad heredada ni
  timeouts (no hay hrtimers). La robust list se guarda pero no se procesa en
  `exit`; los robust mutexes no se liberan todavía.
- `vfork`/`clone` se sirven como `fork`: no comparten address space ni
  suspenden al padre; los hilos usan `clone(CLONE_THREAD|CLONE_VM)`.
- Las señales 1..=64 tienen acciones, pending, entrega real y stop/reanudación
  por grupo, pero el modelo es un subconjunto: no hay `siginfo`, `sigaltstack`,
  señales síncronas de hardware ni `SA_RESTART`. El `sa_mask` del handler es
  simplificado (solo se restaura la máscara guardada) y la pila de señal se
  valida contra la ventana de usuario baja o alta, no contra las páginas
  mapeadas. Si la entrega de un handler falla, el pending se conserva.
- `poll`/`ppoll`/`epoll` soportan bloqueo y deadline, pero el timeout se mide
  en ticks del LAPIC sin calibrar (precisión de un tick, redondeo hacia arriba);
  `ppoll`/`epoll_pwait`/`epoll_pwait2` ignoran la máscara de señales. La
  familia `epoll` es
  básica: sin `epoll_create` (213), `EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`
  ni anidamiento de epoll; `eventfd` y `pidfd` ya se pueden observar con
  `epoll_ctl` y `epoll_wait`, y solo existen `epoll_create1`, `epoll_ctl` y
  `epoll_wait`/`epoll_pwait`/`epoll_pwait2`.
- La red usa una sola interfaz (virtio-net legacy o el fallback e1000e) con
  configuración de QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS
  `10.0.2.3`). El DHCP solo se ejecuta en el arranque y no hay renovación, DNS
  resuelto en kernel, IPv6, rutas múltiples ni `setsockopt`; `getsockopt`
  solo cubre `SOL_SOCKET` (`SO_ERROR`, `SO_TYPE`, `SO_DOMAIN` y `SO_PROTOCOL`).
  Los sockets son `AF_INET` `SOCK_DGRAM`/`SOCK_STREAM` cliente y servidor;
  `listen`/`accept`/`accept4` ya crean listeners y consumen handles aceptados
  de `kernel-net`, mientras `sendmsg`/`recvmsg` y `socketpair` devuelven
  `EOPNOTSUPP`. La dirección nula de `sendto`/`recvfrom` sobre TCP usa el
  stream conectado (no hay origen de datagrama). No hay `O_NONBLOCK` ni
  `MSG_DONTWAIT` para sockets: `recv`/`read` bloquean con `Pending::NetRead` y
  `accept` con `Pending::NetAccept`; el `SOCK_NONBLOCK` de `accept4` solo se
  guarda en el descriptor nuevo. TCP no tiene retransmisión, RTO, ventana
  dinámica, temporizadores ni reensamblado fuera de orden, y `send` acepta como
  mucho un MSS. La pila descarta fragmentos IPv4 y no implementa checksum UDP de
  salida.
- `execve` soporta ELF estáticos y dinámicos (`PT_INTERP`); un `ET_DYN` que no
  cabe en la ventana baja usa la ventana alta de main de 16 MiB (`xpm`), el
  intérprete dispone de 8 MiB y no hay COW/demand paging.
- `envp` se copia a la pila; la shell pasa `NULL`, pero bash/ld.so reciben un
  entorno mínimo cuando el fixture lo construye.
- Cada proceso tiene 512 descriptores como máximo (`FD_MAX`); no hay fds
  >= 512. Las tablas ocupan 64 KiB de BSS y `RLIMIT_NOFILE` informa el mismo
  límite. Los pidfd identifican al proceso por PID numérico: no hay generación
  de identidad, aunque el reciclado de PIDs es poco probable en esta fase.
  Los pipes usan un buffer circular (`VecDeque`) de 4 KiB, extremos con
  contadores de readers/writers y `Pending::PipeRead`/`PipeWrite` para el
  bloqueo. `readv`/`writev` sobre un pipe no duermen (devuelven `-EAGAIN` si no
  hay progreso); `poll`/`epoll` sí informan de datos disponibles y del espacio
  libre. No hay `splice`/`tee`; los FIFOs con nombre existen en tmpfs y
  comparten un `Pipe` por inodo, pero no admiten `O_RDWR` ni bloquean en
  `open` esperando al otro extremo.
- `fcntl` solo modela `FD_CLOEXEC`, `F_DUPFD`/`F_DUPFD_CLOEXEC`, `O_NONBLOCK`
  de pipes, PTY y eventfd y los flags básicos; no hay `F_SETLK`/`F_SETLKW`/`F_GETLK`,
  leases ni flags avanzados. `flock` (73) es independiente: cubre
  `SH`/`EX`/`UN`/`NB` con owner por open-file-description, bloqueo con
  `Pending::Flock` y liberación al cerrar el último duplicado; overlay, devfs y
  procfs no exponen `cache_id` y devuelven `-EOPNOTSUPP`.
- La consola tiene termios y winsize globales reales y cada PTY su propio
  estado; los procesos tienen `pgid`/`sid` y un terminal de control por sesión
  (`src/process/tty.rs`). `TIOCGPGRP`/`TIOCSPGRP` mueven el grupo de primer
  plano y `TIOCSCTTY`/`TIOCNOTTY` lo instalan o retiran. `Ctrl-C`/`Ctrl-\`
  generan `SIGINT`/`SIGQUIT` por `ISIG`, `Ctrl-Z` genera `SIGTSTP` y
  `kill`/`tgkill` entregan señales 1..=64; stop/reanudación y `jobs`/`bg`/`fg`
  funcionan sobre PTY. Las reglas de `setpgid` siguen simplificadas: no se
  comprueba que el hijo haya hecho `execve`.
- Los zombies solo se cosechan con `wait4`; si nadie espera, el slot queda
  ocupado (8 procesos como máximo). El reaping y `execve` liberan el root y los
  frames privados; las hojas `SHARED` las posee el page cache y solo se
  desenlazan.
- ACPI/AML cubre namespace mínimo y `\_S5`/`_CRS`/`_PRT`/`_DSM` simples; faltan
  Embedded Controller, power resources, `_PRT` completo y métodos AML
  arbitrarios. `_S5` y `_CRS` de QEMU/OVMF funcionan.
- VT-d programa un dominio identidad global: root/context tables, SLPT de 48
  bits, fault records e IOTLB por QI. Faltan interrupt remapping, ATS, dominios
  por dispositivo, reserva efectiva de RMRR y liberación dinámica de dominios.
  Los drivers (virtio, NVMe, e1000e, xHCI) usan direcciones físicas, pero el
  IOMMU las traduce en modo passthrough; `IOMMU=1` valida remapping real y
  `nvme+iommu` valida DMA traducido.
- MSI-X está implementado y e1000e lo usa; NVMe y xHCI siguen en polling y
  virtio no negocia MSI-X. El reparto de vectores es fijo (0x50-0x5F) y el
  destino es el BSP.
- Las APs están online con IPIs y TLB shootdown, pero el scheduler y las
  runqueues siguen en el BSP, sin timer ni TSS/GS por CPU y con el root clonado
  de arranque (los mapeos nuevos no se propagan a las APs).
- `munmap`/`mprotect` son reales en la región alta y `brk` al decrecer sigue sin
  liberar frames. La ventana baja es de 4 MiB, la región alta de 256 MiB, el
  intérprete de 8 MiB, el main alto de 16 MiB y `mmap` cubre el tramo hasta
  `USER_HIGH_MMAP_TOP` (~216 MiB menos una guard page); la tabla de VMAs es de
  256 entradas (`MAX_VMAS`), sin COW, sin writeback ni `MAP_SHARED` escribible.
- `fchdir` (81), `statfs` (137), `faccessat2` (439), `openat2` (437) y
  `fchmodat2` (452) siguen devolviendo `-ENOSYS`.
  `statx` (332), `readlink`/`readlinkat` (89/267), `mkdir`/`rmdir`,
  `mknod`/`mknodat` (133/259), `symlink`/`link`/`rename`, `chmod`/`chown`,
  `utimensat`, `flock` y las syscalls de xattrs ya están implementados. El VFS
  no sigue symlinks: los crea y `readlink` lee el payload, pero
  `stat`/`lstat`/`open` operan sobre el inodo del enlace; `execve` solo resuelve
  los `S_IFLNK` del initramfs (máximo 8 saltos, `..` acotado en `/`). Overlay
  implementa symlink, `hard_link`, `take_child`/`put_child` (rename de ficheros,
  `-EXDEV` en directorios) y xattrs con copy-up; ext4 sigue read-only. Un
  montaje `RDONLY` corta las mutaciones de ruta con `-EROFS`; `unlink`/`rmdir`
  no usan ese guard y dependen del driver. El `dirfd` real guarda la ruta del
  `FileObject` y puede quedar obsoleto si el directorio se renombra o cambia el
  montaje. `sendfile` (40), `writev`, `fcntl`, `ioctl`, `getcwd`, `chdir`,
  `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`,
  `rt_sigreturn`, `kill`, `tgkill`, `fsync`/`fdatasync` y la forma `futimens`
  de `utimensat` ya están cubiertos.
- tmpfs, overlay y 9p reportan uid/gid/nlink/atime/mtime/ctime reales (overlay
  delega en upper o lower; 9p los lee con `Tgetattr`); cpio, ext4, devfs y
  procfs conservan los defaults (`0/0/1/cero`). Los timestamps de tmpfs se
  inicializan a cero y no se actualizan en `write`/`truncate`: solo cambian con
  `utimensat`/`set_times`; la forma de ruta con `times == NULL`/`UTIME_NOW` los
  deja a cero en esta fase (la misma limitación alcanza a 9p, que recibe la
  época), mientras que `futimens` (`utimensat(fd, NULL, times, 0)`) aplica los
  tiempos explícitos al inodo abierto. Los
  xattrs existen en tmpfs (`user.*`, nombres de hasta 255 bytes, valor y lista
  de hasta 64 KiB, presupuesto de 64 KiB por inodo, `ENODATA` si falta) y en
  overlay (get/list del backing efectivo, set/remove con copy-up y copia de los
  xattrs lower; el copy-up falla si el backing no los soporta). ext4, cpio,
  devfs, procfs y 9p devuelven `-EOPNOTSUPP`/`-ENOSYS`. No hay permisos reales
  (los ids de proceso siguen siendo 0) ni se aplica `umask` a
  `open`/`create`/`mkdir`; tampoco `O_RDWR` de FIFO, `mknod` de
  char/block/socket, locks POSIX de `fcntl` ni resolución de symlinks en el path
  walk.
- `wait4` bloquea sin `WNOHANG` con `Pending::Wait`, acepta `WUNTRACED` y
  `WCONTINUED`; `waitid` añade `Pending::WaitId` y `P_ALL`/`P_PID`/`P_PGID`/
  `P_PIDFD`, pero no hay restart con `SA_RESTART` (una señal
  entregable devuelve `-EINTR`). Los filtros de pgrp (`pid <= 0`) comparan el
  `pgid` actual del hijo.
- `int 0x80` no participa en el cambio de tarea; `fork`/`execve`/`exit` usan la
  entrada nativa `syscall`.
- La pila de kernel por proceso es de 64 KiB y vive en el heap (se reserva
  una vez en `process::init` y no se libera). El loader usa un mapeador
  out-of-line (`user::map_page`) para no materializar varios `PageTable::new()`
  de 4 KiB en la pila.


## F6: arranque de systemd y deuda viva (2026-12-13)

Cerrado:

- El EIO intermitente de virtio-blk era una lectura no atómica de `used.idx`:
  `DmaBuffer::read_u16` hacía dos cargas de byte y el tear desincronizaba la
  cola, corrompiendo metadatos y datos. Ahora la lectura es una única carga
  `volatile` de 16 bits alineada con fences; el camino byte a byte solo queda
  para offsets impares. Stress de 10 rondas por virtio (KVM) y NVMe limpios.
- systemd 262 monta `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run` y
  cgroup2; `inotify`, `waitid`, `memfd_create` + `ftruncate` + `F_ADD_SEALS`,
  netlink `KOBJECT_UEVENT`, `epoll_ctl` con `EPERM` para ficheros regulares y
  `mkdir` con `EEXIST` sobre montajes están cubiertos.
- La cadena de ejecución ya funciona: capabilities/ambient caps, credenciales,
  `close_range`, `clone3` con pidfd y `vfork` con pila. Los generadores salen
  con 0 y `systemd-executor` executa `/proc/self/fd/9`. Antes de estos cambios
  los servicios morían en `EINVAL` antes de arrancar.

Pendiente:

- Cuelgue del executor/loader: tras la carga dinámica del executor
  (`openat2`, `keyctl`, `mmap` de libs) el guest gira al 100 % y el timer deja
  de entregar IRQs (ticks parados, sin `halt` ni page fault). El smoke
  multi-user está en rojo mientras no se aísle (LAPIC, spin con IF=0 o bucle
  del loader).
- Sandbox real de systemd: la semántica clásica de `mount(2)`/`umount2(2)` ya
  cubre `MS_BIND`/`MS_REC` (fichero y directorio), `MS_REMOUNT`, `MS_MOVE`,
  sobremontaje, `MNT_DETACH` y las peticiones de propagación como no-op
  controlado. Faltan namespaces de montaje por proceso (la tabla sigue siendo
  global y plana), la nueva mount API, seccomp y la aplicación de `data`
  (`tmpfs mode=`/`size=`). Las capabilities por proceso y `no_new_privs` ya
  están modeladas; faltan file capabilities y comprobación de permisos VFS.
- `/sys` real y device units: en modo contenedor systemd deshabilita
  `.device`, así que `serial-getty@ttyS0` no llega a login serie. Hace falta
  resolver la consulta XTGETTCAP de `/dev/console` para poder salir del modo
  `container=docker` del laboratorio.
- Atributos `memory.*`/`pids.*` de cgroup2: systemd los escribe y hoy recibe
  `ENOENT`.
- Netlink: no hay productor hotplug (el inventario se reproduce al bind),
  `NETLINK_ROUTE` sigue discard-only y faltan fuzzers.
- inotify identifica los watches por ruta canónica, no por `(fs_id, ino)`, y
  `cgroup.events` interno no sintetiza eventos; un rename invalida la ruta.
- memfd: sin hugetlb, sin efecto real de `MFD_EXEC` (solo se acepta el flag) y
  sin aplicar `F_SEAL_FUTURE_WRITE` a mapeos.
- El shim de laboratorio `f6-sysconf.so` sigue sustituyendo `inotify` por un
  eventfd y falseando `sysconf`/`sysinfo`. La parte de `statx` ya es nativa:
  `STATX_MNT_ID`/`STATX_MNT_ID_UNIQUE` salen de `MountPoint::id` y
  `STATX_ATTR_MOUNT_ROOT` se mantiene coherente, así que el interceptor de
  `statx` puede retirarse. Queda pendiente `sysconf`/`sysinfo` real (páginas,
  CPUs, `_SC_*`) e `inotify` nativo para eliminar el shim por completo.
  `/proc/<pid>/fdinfo/<fd>` ya existe (incluida la línea `Pid:` de los pidfds),
  de modo que el fallback de systemd cuando no hay
  `ioctl(PIDFD_GET_INFO)` tiene contenido que leer.
