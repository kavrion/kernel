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
- `poll`/`ppoll`/`epoll` soportan bloqueo y deadline, pero el timeout de la
  llamada se mide en ticks del LAPIC sin calibrar (precisión de un tick,
  redondeo hacia arriba); `timerfd` e `ITIMER_REAL` calculan el vencimiento con
  el reloj monótono calibrado y solo convierten el restante a ticks para
  despertar. `ppoll`/`epoll_pwait`/`epoll_pwait2` ignoran la máscara de señales. La
  familia `epoll` es
  básica: sin `epoll_create` (213), `EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`
  ni anidamiento de epoll; `eventfd` y `pidfd` ya se pueden observar con
  `epoll_ctl` y `epoll_wait`, y solo existen `epoll_create1`, `epoll_ctl` y
  `epoll_wait`/`epoll_pwait`/`epoll_pwait2`.
- La red usa una sola interfaz (virtio-net legacy o el fallback e1000e) con
  configuración de QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS
  `10.0.2.3`). El DHCP solo se ejecuta en el arranque y no hay renovación, DNS
  resuelto en kernel, IPv6 ni rutas múltiples. `setsockopt`/`getsockopt` cubren
  `SOL_SOCKET` (timestamps OLD/NEW, `SO_PASSRIGHTS`, `SO_PASSPIDFD`,
  `SO_PEERCRED`, `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes, `*BUFFORCE` con
  `CAP_NET_ADMIN` y `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`) y `SOL_NETLINK`
  (`NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS`). Los sockets
  son `AF_INET`, `AF_UNIX` y `AF_NETLINK`; `listen`/`accept`/`accept4` y
  `socketpair` están cableados; `AF_UNIX` cubre stream, datagram y
  `SOCK_SEQPACKET` (conexión, límites de mensaje, truncado `MSG_TRUNC`,
  `SO_TYPE`/`SO_ACCEPTCONN` y colas acotadas); `sockaddr_un` pathname acepta
  nombres sin NUL final; `sendmsg`/`sendmmsg` AF_UNIX aceptan `sockaddr_un` o
  peer, escriben streams grandes parcialmente según la capacidad del canal y
  llevan `SCM_RIGHTS`, y `recvmsg` entrega `SCM_CREDENTIALS`,
  `SCM_RIGHTS` (instala el mismo `FdObject` compartido también cross-slot, con
  `MSG_CMSG_CLOEXEC`, cierra no entregados y marca `MSG_CTRUNC`) y cmsgs de timestamp. La dirección nula de `sendto`/`recvfrom` sobre TCP usa el stream
  conectado. No hay `O_NONBLOCK` ni `MSG_DONTWAIT` generales para UDP/TCP:
  `recv`/`read` bloquean con `Pending::NetRead` y `accept` con
  `Pending::NetAccept`; el `SOCK_NONBLOCK` de `accept4` solo se guarda en el
  descriptor nuevo. TCP no tiene retransmisión, RTO, ventana dinámica,
  temporizadores ni reensamblado fuera de orden, y `send` acepta como mucho un
  MSS. La pila descarta fragmentos IPv4 y no implementa checksum UDP de salida;
  `SCM_PIDFD`, filtros BPF reales y timestamps de hardware siguen pendientes.
- Cierre masivo de descriptores (`repos/kernel/src/fd/ops.rs:89` `fd_close_all` y
  `:107` `fd_close_cloexec`) no llama a `wake_net_waiters`; si un proceso sale
  con un peer bloqueado en `poll`/`epoll`/`NetRead` sobre su socket, el peer no
  se despierta hasta el siguiente timeout o evento. Cambio mínimo propuesto:
  llamar a `wake_net_waiters()` tras soltar `removed` si había algún
  `FdObject::Socket`; no se editó por estar `fd/**` fuera del alcance.
- `execve` soporta ELF `ET_EXEC` estáticos, dinámicos (`PT_INTERP`) y static
  PIE (`ET_DYN` sin `PT_INTERP`, con bias, W^X, pila alta y auxv con
  `AT_BASE = 0`/`AT_PHDR`/`AT_ENTRY` para que glibc se auto-relocalice); un
  `ET_DYN` que no cabe en la ventana baja usa la ventana alta de main de 16 MiB
  (`xpm`), el intérprete dispone de 8 MiB y no hay COW/demand paging. En la
  ventana baja `mprotect` sigue siendo no-op, por lo que el RELRO de un main o
  static PIE bajo no se aplica; en la ventana alta las VMAs registradas sí
  permiten el `mprotect` de RELRO.
- `execve` copia `argv`/`envp` a `Vec<String>` en heap con límites de 128
  entradas de `argv`, 256 de `envp` y 4096 B por cadena (`E2BIG` al exceder,
  `ENOMEM` si falla la reserva, `EFAULT`/`EINVAL` en punteros/UTF-8). El stack
  inicial es de 16 KiB para `ET_EXEC` estáticos sin intérprete y de 8 MiB para
  dinámicos y static PIE; un frame que no cabe devuelve `E2BIG`. La shell pasa
  `NULL`, pero systemd/udev pueden pasar entornos grandes sin desbordar la pila
  del kernel.
- Cada proceso tiene 512 descriptores como máximo (`FD_MAX`); no hay fds
  >= 512. Las tablas de 32 slots ocupan 256 KiB de BSS (`32 * 512 * 16`) y
  `RLIMIT_NOFILE` informa el mismo límite. Los pidfd identifican al proceso por PID numérico: no hay generación
  de identidad, aunque el reciclado de PIDs es poco probable en esta fase.
  Los pipes usan un buffer circular (`VecDeque`) de 4 KiB, extremos con
  contadores de readers/writers y `Pending::PipeRead`/`PipeWrite` para el
  bloqueo. `readv`/`writev` sobre un pipe no duermen (devuelven `-EAGAIN` si no
  hay progreso); `poll`/`epoll` sí informan de datos disponibles y del espacio
  libre. No hay `splice`/`tee`; los FIFOs con nombre existen en tmpfs y
  comparten un `Pipe` por inodo; `O_RDWR` usa `PipeDual` (lector y escritor del
  mismo `Pipe`, mantiene ambos extremos vivos y respeta `O_NONBLOCK`), y
  `open` no bloquea esperando al otro extremo.
- `fcntl` modela `FD_CLOEXEC`, `F_DUPFD`/`F_DUPFD_CLOEXEC`, `O_NONBLOCK`
  de pipes, PTY y eventfd y los flags básicos; `F_SETLK`/`F_SETLKW`/`F_GETLK`
  validan fd y `struct flock` de 32 bytes y `F_GETLK` responde `F_UNLCK`, sin
  tabla real de conflictos entre procesos; no hay leases ni flags avanzados.
  `flock` (73) es independiente: cubre
  `SH`/`EX`/`UN`/`NB` con owner por open-file-description, bloqueo con
  `Pending::Flock` y liberación al cerrar el último duplicado. La clave usa el
  `cache_id` cuando existe, `filesystem_id + ino` en 9P y un dominio sintético
  por montaje (`MOUNT_KEY_FLAG | mount_id`) para devtmpfs, procfs, sysfs,
  overlay y demás pseudofilesystems sin identidad propia; así funcionan
  `/dev/console`, los nodos de carácter y las FIFOs sin colisiones entre
  filesystems. Pipes anónimos, sockets, eventfd, epoll y PTY devuelven
  `-EINVAL`.
- La consola tiene termios, winsize, `pgrp` y `sid` globales reales y cada PTY
  su propio estado; los procesos tienen `pgid`/`sid` y un terminal de control
  por sesión (`src/process/tty.rs`). `TIOCGPGRP`/`TIOCSPGRP` mueven el grupo de
  primer plano, `TIOCSCTTY`/`TIOCNOTTY` lo instalan o retiran, `TIOCGSID`
  consulta la sesión, `TCFLSH` vacía colas (no-op en consola) y `TIOCVHANGUP`
  es no-op para systemd. `Ctrl-C`/`Ctrl-\`
  generan `SIGINT`/`SIGQUIT` por `ISIG`, `Ctrl-Z` genera `SIGTSTP` y
  `kill`/`tgkill` entregan señales 1..=64; stop/reanudación y `jobs`/`bg`/`fg`
  funcionan sobre PTY. Las reglas de `setpgid` siguen simplificadas: no se
  comprueba que el hijo haya hecho `execve`.
- Los zombies solo se cosechan con `wait4`; si nadie espera, el slot queda
  ocupado (32 procesos/hilos como máximo: PID 1 y 31 hijos; la tabla llena
  devuelve `ENOMEM` y no se aplica `RLIMIT_NPROC`). El reaping y `execve`
  liberan el root y los frames privados; las hojas `SHARED` las posee el page
  cache y solo se desenlazan.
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
  256 entradas (`MAX_VMAS`), sin COW ni demanda de páginas. Los mapeos
  `MAP_SHARED` escribibles existen solo para tmpfs (`shared_writable`) y hacen
  writeback al inodo al desmapear, al reapear o en `msync`, sin páginas sucias
  por página ni coherencia fuerte con `write(2)`/`truncate(2)` concurrentes.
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
  `open`/`create`/`mkdir`; tampoco `mknod` de char/block/socket, locks POSIX de
  `fcntl` ni resolución de symlinks en el path walk.
- `wait4` bloquea sin `WNOHANG` con `Pending::Wait`, acepta `WUNTRACED` y
  `WCONTINUED`; `waitid` añade `Pending::WaitId` y `P_ALL`/`P_PID`/`P_PGID`/
  `P_PIDFD`, pero no hay restart con `SA_RESTART` (una señal
  entregable devuelve `-EINTR`). Los filtros de pgrp (`pid <= 0`) comparan el
  `pgid` actual del hijo.
- `int 0x80` no participa en el cambio de tarea; `fork`/`execve`/`exit` usan la
  entrada nativa `syscall`.
- La pila de kernel por proceso es de 128 KiB y vive en el heap (32 pilas =
  4 MiB en la arena de 64 MiB; se reservan una vez en `process::init` y no se
  liberan). El pool estático de `kernel-core` (pila de syscall de 16 KiB + 31
  pilas hijas de 16 KiB = 512 KiB de BSS) queda solo como respaldo temprano. El
  loader usa un mapeador out-of-line (`user::map_page`) para no materializar
  varios `PageTable::new()` de 4 KiB en la pila.


## F6: arranque de systemd y deuda viva (2026-12-13)

Cerrado:

- El EIO intermitente de virtio-blk era una lectura no atómica de `used.idx`:
  `DmaBuffer::read_u16` hacía dos cargas de byte y el tear desincronizaba la
  cola, corrompiendo metadatos y datos. Ahora la lectura es una única carga
  `volatile` de 16 bits alineada; la ruta alineada no emite fences por
  iteración y los llamadores ejecutan `fence(SeqCst)` al ver el cambio o tras
  el bucle, mientras el camino byte a byte solo queda para offsets impares.
  Stress de 10 rondas por virtio (KVM) y NVMe limpios. virtio-blk admite
  además peticiones de hasta 32 KiB mediante un búfer bulk opcional (layout de
  anillos intacto) y el adaptador ext4 cachea bloques de 4 KiB con read-ahead;
  las lecturas regulares por descriptor usan el page cache read-through si son
  menores de 128 KiB y leen directas del inodo si son mayores o iguales
  (`LARGE_READ_BYPASS`), sin poblar el page cache.
- systemd 262 monta `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run` y
  cgroup2; `inotify`, `waitid`, `memfd_create` + `ftruncate` + `F_ADD_SEALS`,
  netlink `KOBJECT_UEVENT`, `epoll_ctl` con `EPERM` para ficheros regulares y
  `mkdir` con `EEXIST` sobre montajes están cubiertos.
- La cadena de ejecución ya funciona: capabilities/ambient caps, credenciales,
  `close_range`, `clone3` con pidfd y `vfork` con pila. Los generadores salen
  con 0 y `systemd-executor` executa `/proc/self/fd/9`. Antes de estos cambios
  los servicios morían en `EINVAL` antes de arrancar.

Estado del arranque (2026-12-14, imagen **release**):

- `systemd 262` alcanza **Multi-User System** en KVM (~42 s de pared en
  contenedor) y `serial-getty@ttyS0` da login autologin root con shell
  interactiva en `/dev/ttyS0` en `F6_SYSTEMD_NOCONTAINER=1` (~60 s de pared).
  `filemap-smoke.py` es verde. El cuelgue del executor era un auto-deadlock del
  VFS en `fdinfo` (corregido con `mount_table_try`), y el del getty una espera
  de consola con `IF=0` (ahora `Pending::ConsoleRead` + sondeo UART).
- La imagen **release** es necesaria para el arranque completo: el perfil debug
  compila el kernel sin optimizar y multiplica por ~3 el tiempo de arranque.
- Se corrigieron ademas `st_dev`/`st_rdev` de `stat`/`statx`, `/dev/char` y
  `/dev/block` sinteticos en devtmpfs, `rt_sigqueueinfo`/`rt_tgsigqueueinfo`,
  `fchownat`/`utimensat` con `AT_EMPTY_PATH`, y las caches de inodos/bloques
  ext4 y el bulk DMA de virtio-blk.

Pendiente (no bloqueante para multi-user/login):

- **Servicios de usuario:** `dbus-broker.service` falla con status 1 y acaba
  en `start-limit-hit`; `systemd-coredump.socket` sigue fallando al escuchar
  (`EINVAL`); el symlink `/dev/log` devuelve `ENOSYS`; `dm-event.socket` ya
  abre FIFOs `O_RDWR` en host y el lock de `/dev/console` ya está soportado en
  host, ambos pendientes de validar en QEMU. `NETLINK_ROUTE` sigue sin responder, lo que
  deja `Failed to open netlink` de `loopback_setup` (ignorado). `ldconfig`
  (`ET_DYN` static PIE sin `PT_INTERP`) ya tiene soporte en el loader con bias,
  W^X, stack alto y auxv `AT_BASE=0`; queda validar `ldconfig.service` en QEMU.
- **Sandbox real de systemd:** la semantica clasica de `mount(2)`/`umount2(2)`
  cubre `MS_BIND`/`MS_REC`/`MS_REMOUNT`/`MS_MOVE`/sobremontaje/`MNT_DETACH`, y
  la API nueva minima para tmpfs (`fsopen`/`fsconfig`/`fsmount`/`move_mount`)
  esta implementada. Faltan namespaces de montaje por proceso (tabla global y
  plana), `open_tree`/`fspick`/`mount_setattr` (de momento `-ENOSYS` a
  proposito), seccomp, file capabilities y permisos VFS, y aplicar `data`
  (`tmpfs mode=`/`size=`).
- **cgroup2:** `memory.*`/`pids.*` basicos existen, pero `cgroup.events` no
  sintetiza `IN_MODIFY` al cambiar la poblacion y `rmdir` no emite
  `DELETE_SELF`/`IGNORED`.
- **inotify:** watches por ruta (no por `(fs_id, ino)`), faltan
  `DELETE_SELF`/`MOVE_SELF`, `IN_CLOSE_WRITE` en cierres masivos, `ftruncate`
  no notifica `IN_MODIFY`, y el shim de laboratorio sigue sustituyendo inotify
  por eventfd y falseando `sysconf`.
- **Netlink:** sin productor hotplug real (replay al bind), `NETLINK_ROUTE`
  sin atributos/respuestas, cola que descarta el mensaje nuevo al llenarse,
  faltan `NETLINK_PKTINFO` y fuzzers.
- **Resto:** memfd sin hugetlb/`MFD_EXEC` real; KMA-M3, hardware real, Secure
  Boot/TPM, scheduler SMP real, aislamiento DMA estricto y CI del workspace.

## Login serie (`serial-getty@ttyS0`): hallazgos y estado (2026-12-14)

Preparación del camino de login serie con el drop-in
`serial-getty@ttyS0.service.d/autologin.conf` (`agetty --autologin root
--noreset --noclear --keep-baud ... - ${TERM}`). El inventario del rootfs, el
mapa de PAM/NSS y la verificación planificada están en
`repos/kernel-tests/docs/login-serie.md`.

Cubierto en este cambio (archivos permitidos):

- `kernel/src/console.rs` + `kernel/src/syscall/io.rs`: la consola guarda
  `pgrp` y `sid`, implementa `TIOCSCTTY` (líder de sesión o `arg == 1` con
  `CAP_SYS_ADMIN`), `TIOCGSID`, `TIOCNOTTY` condicionado a la sesión dueña y
  `TCFLSH` validado; `TIOCVHANGUP` se acepta como no-op para
  `TTYVHangup=yes` de systemd.
- `kernel/src/pty.rs` + `kernel/src/syscall/io.rs`: `flush_output`, `TCFLSH`
  (entrada/salida/ambas), `TIOCGSID`, `TIOCVHANGUP` y robo de `TIOCSCTTY` con
  `arg == 1` y `CAP_SYS_ADMIN`.
- `kernel/src/syscall/io.rs`: `fcntl(F_GETLK/F_SETLK/F_SETLKW)` valida fd y
  `struct flock` de 32 bytes (`l_type`/`l_whence`), y `F_GETLK` responde
  `F_UNLCK`; libc utmp/wtmp y `lckpwdf` dejan de fallar con `-EINVAL`. No hay
  tabla de conflictos POSIX; es una aproximación documentada.
- `kernel-fs/src/procfs.rs`: nodos sintéticos `/proc/<pid>/loginuid` (lectura
  `4294967295`, escritura decimal/`-1`, `truncate(0)`), `/proc/<pid>/uid_map`
  (contenido exacto del namespace inicial) y `/proc/<pid>/limits` (16 filas
  coherentes con `rlimit_for`). Limitación: `loginuid` guarda solo el último
  PID escritor (suficiente para una consola/pam_loginuid; una tabla por PID
  necesitaría un hook en `ProcBackend`).

Seguimiento (2026-12-14): cubierto en host

1. **devtmpfs `set_mode`/`set_owner`** (`kernel-fs/src/devfs.rs`): `DeviceMeta`
   con `AtomicU32` para `mode`/`uid`/`gid`; `set_mode` conserva los bits de tipo
   (`S_IFCHR`/`S_IFBLK`/`S_IFDIR`) y aplica `0o7777`, `set_owner` guarda
   `uid`/`gid`, y `mode()`/`uid()`/`gid()` los leen. Aplica a `DevInode`,
   `BlockInode` (compartido en `BlockEntry`), `CharInode` y `DevDirectory`
   (mapas `CHAR_META`/`CHAR_DIR_META` con limpieza en retirada/reset). Con esto
   `fchown`/`fchmod` de `agetty`/`login` sobre `/dev/ttyS0` no devuelven
   `ENOSYS`; el resto de mutaciones sigue en solo lectura (`write`/`truncate`
   `EROFS`, `create`/`mkdir`/`unlink`/`rmdir` `NotSupported`). Tests host en
   `devfs::tests` (19 tests).
2. **`PR_GET_DUMPABLE` (3)** (`syscall/misc.rs` + `syscall/mod.rs`): devuelve
   `1`; `PR_SET_DUMPABLE` sigue siendo no-op (no se modela el flag todavía).
3. **`getpriority`/`setpriority` (140/141)** (`syscall/process.rs` +
   `syscall/mod.rs`): validan `which` (`PRIO_PROCESS=0`, `PRIO_PGRP=1`,
   `PRIO_USER=2`), `who == 0` como el llamador, `ESRCH` sin coincidencias y
   `EINVAL` para selector o nice fuera de `-20..=19`; `getpriority` devuelve
   `20 - nice` (20 por defecto). El nice vive en una tabla lateral acotada de
   16 entradas por PID (para no cambiar `Process` en archivos fuera del
   alcance) y `fork`/`clone_thread` lo heredan con `inherit_priority`. No hay
   comprobación de `CAP_SYS_NICE` y el peso del scheduler sigue fijo en
   `NICE_0_LOAD`.
4. **`alarm`/`getitimer`/`setitimer` (37/36/38)** (`syscall/time.rs` +
   `syscall/mod.rs` + `process/sched.rs`): `ITIMER_REAL` por PID con deadline en
   nanosegundos monótonos del reloj calibrado (legible con `IF=0`) y tabla
   acotada de 16 entradas; `alarm(segundos)` reutiliza el mismo `ITIMER_REAL` y
   devuelve los segundos restantes redondeados hacia arriba;
   `setitimer`/`getitimer` validan punteros y `timespec` y soportan intervalo.
   `take_expired_timers` compara contra el reloj monótono y lo llaman `on_timer`
   (solo frame ring 3), `on_syscall_exit` y el bucle idle (que combina el
   deadline de alarma convertido a ticks nominales por `next_alarm_deadline`
   con `next_io_deadline`), y `mark_expired_alarms` encola `SIGALRM` directamente
   en la tabla sin asignar memoria en IRQ. `ITIMER_VIRTUAL`/`ITIMER_PROF` y otros
   selectores devuelven `EINVAL`; los timers no se heredan en `fork` (los
   one-shot se eliminan al vencer; un periódico de un PID muerto sigue
   rearmándose sin efecto visible en `mark_expired_alarms`).
5. **`vhangup` (153)** (`syscall/process.rs` + `syscall/mod.rs`): devuelve 0
   como no-op controlado; systemd ya usaba `ioctl(TIOCVHANGUP)`.
6. **`keyctl` (250)** (`syscall/misc.rs` + `syscall/mod.rs`): stub mínimo para
   `pam_keyinit`: `KEYCTL_GET_KEYRING_ID` y `KEYCTL_JOIN_SESSION_KEYRING`
   devuelven 0 (éxito sin keyring); `KEYCTL_REVOKE` y `KEYCTL_LINK` devuelven
   0; el resto `-ENOSYS`. No se dereferencian argumentos ni se persisten
   keyrings.

Pendiente para login serie (no bloqueante para autologin root):

- `PR_SET_DUMPABLE` no guarda el valor; `getpriority` no aplica permisos ni
  actualiza el peso del scheduler; los intervalos `ITIMER_VIRTUAL`/`ITIMER_PROF`
  no existen y un `alarm` mientras la tarea está bloqueada en una lectura de
  consola en ring 0 solo se entrega al volver a ring 3 o en el siguiente tick
  de usuario/idle.
- `devtmpfs` no comparte metadata entre montajes distintos (cada `DevFs::mount`
  reconstruye los nodos fijos) y sigue sin `create`/`mkdir`/`unlink`/`rmdir`;
  `pam_systemd` puede leer `/proc/sys/kernel/random/boot_id` (ausente),
  `libaudit` usa `NETLINK_AUDIT` y la consola serie sigue sin line discipline
  `ICANON`/`ECHO` para un login sin `--autologin`.

Verificación: `cargo test -p kernel --offline`, `cargo test -p kernel-fs
--offline` y `repos/kernel-tests/docs/login-serie.md` (comandos exactos de
`f6-rootfs-smoke.py` y smoke planificado de login).
