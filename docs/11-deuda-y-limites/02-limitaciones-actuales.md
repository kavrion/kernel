# Limitaciones actuales

[← Índice](../11-deuda-y-limites.md) · [Anterior: Deuda del refactor ABI](01-deuda-refactor-abi.md) · [Siguiente: Histórico: F6, login serie y oleada de red →](03-historico-f6-login-red.md)

## Limitaciones actuales

Las rutas `src/...` de servicios que aparecen en las limitaciones y notas
históricas de este documento corresponden a módulos reexportados por `kernel`
cuyo código físico vive ahora en `repos/services/src/`; el dispatcher Linux
está en `repos/abi-linux/src/dispatch/`.

- El quantum del timer no está calibrado y el scheduler es CFS-like sin
  deadline/EEVDF: services guarda niveles/pesos neutrales
  (`DEFAULT_WEIGHT`/`weight_for_priority` y `set_priority_weight_hook`) y
  `abi-linux/src/dispatch/process/priority.rs` instala la tabla CFS Linux y
  traduce `getpriority`/`setpriority` al nivel neutral por PID; no mide el
  tiempo real de CPU (1 tick = 1 unidad), el quantum es fijo y
  SMP/runqueues por CPU siguen pendientes; `wait4`, los pipes, los PTY,
  eventfd, la red y el futex privado usan `Pending` y el hook de salida. La
  inanición está acotada por `vruntime`, no por una cota de latencia.
- `futex` cubre `WAIT`/`WAKE`, bitsets dentro del mismo tgid, con timeouts
  (`WAIT` relativo y `WAIT_BITSET` absoluto monótono/realtime) y PI
  `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`; sin requeue PI para condvar
  ni futex compartido entre procesos, `REQUEUE` ni `WAKE_OP`. La robust list se
  guarda pero no se procesa en `exit`; los robust mutexes no se liberan
  todavía.
- `clone`/`clone3` con `CLONE_VFORK` suspenden al padre en `Pending::Vfork`
  hasta el `execve`/exit del hijo; sin `CLONE_VFORK` el hijo es un fork normal
  (no comparte address space). La syscall `vfork` (58) sigue sirviéndose como
  `fork` normal. Los hilos usan `clone(CLONE_THREAD|CLONE_VM)`.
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
  despertar. `ppoll` aplica la máscara temporalmente (`begin_wait_sigmask`/`end_wait_sigmask`) y la restaura al completar o al entregar el handler; `epoll_pwait`/`epoll_pwait2` y `pselect6` aún ignoran la máscara de señales. La
  familia `epoll` soporta `EPOLLET` (estado por registro con contador de
  pipe/eventfd), `EPOLLONESHOT` (rearme con `EPOLL_CTL_MOD`) y anidamiento
  (un fd epoll se puede sondear con `poll` o registrar en otro epoll sin
  consumir el borde de mountinfo), pero faltan `EPOLLEXCLUSIVE` y el
  control de otros flags avanzados; `epoll_create` (213) ya existe como
  `epoll_create1(0)`; `eventfd`, `timerfd`, sockets, `pidfd` e inotify se
  pueden observar con `epoll_ctl` y `epoll_wait`, y existen `epoll_create`,
  `epoll_create1`, `epoll_ctl` y `epoll_wait`/`epoll_pwait`/`epoll_pwait2`.
- La red usa una sola interfaz (virtio-net legacy o el fallback e1000e) con
  configuración de QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS
  `10.0.2.3`); el DHCP runtime renueva/rebindea el lease, pero no hay DNS
  resuelto en kernel, IPv6 ni rutas múltiples. `kernel-net` expone el modelo
  neutral (`kernel_net::network`/`netlink::route`, sin wire rtnetlink ni
  `network/convert.rs`) y `abi-linux/src/dispatch/net/netlink/route/linux.rs`
  traduce el contrato Linux; `services/net/route.rs` convierte semánticamente.
  `ping_group_range` está en `abi-linux/src/dispatch/net/ping_group_range.rs`.
  `setsockopt`/`getsockopt` cubren
  `SOL_SOCKET` (timestamps OLD/NEW, `SO_PASSRIGHTS`, `SO_PASSPIDFD`,
  `SO_PEERCRED`, `SO_PEERGROUPS`, `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes, `*BUFFORCE` con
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
  conectado. `O_NONBLOCK`/`SOCK_NONBLOCK` y `MSG_DONTWAIT` se modelan en
  sockets UDP/TCP (`fcntl(F_SETFL)` actualiza el flag compartido);
  `recv`/`read` bloquean con `Pending::NetRead` salvo no bloqueo y `accept` con
  `Pending::NetAccept` (`SOCK_NONBLOCK` de `accept4` en el descriptor nuevo).
  TCP tiene ventana de recepción dinámica (hueco de la cola RX, máximo 64 KiB,
  con retransmisión/RTO, OOO, ventana del peer y `window scale` del peer y
  congestión mínima; quedan SACK selectivo, SYN cookies y PMTU, y `send`
  acepta como mucho un MSS. La pila descarta fragmentos IPv4 y no implementa checksum UDP de salida;
  `SCM_PIDFD`, filtros BPF reales y timestamps de hardware siguen pendientes.
- El cierre masivo de descriptores (`fd_close_all`/`fd_close_cloexec` en
  `repos/services/src/fd/ops/mod.rs`) ya llama a `wake_net_waiters` si había algún
  `FdObject::Socket` y emite `IN_CLOSE_WRITE` para ficheros escribibles;
  `close_range` y `dup2`/`dup3` sobre un destino abierto siguen sin emitir
  `IN_CLOSE_WRITE` y `close_range` no despierta waiters de red por sí mismo.
- `execve` soporta ELF `ET_EXEC` estáticos, dinámicos (`PT_INTERP`) y static
  PIE (`ET_DYN` sin `PT_INTERP`, con bias, W^X, pila alta y auxv con
  `AT_BASE = 0`/`AT_PHDR`/`AT_ENTRY` para que glibc se auto-relocalice); un
  `ET_DYN` que no cabe en la ventana PIE de ~8 MiB usa la ventana alta de main de
  256 MiB (`xpm`, `Hyprland`, `xwww`), un `ET_EXEC` fijo grande (`cc1`) usa la
  ventana baja de 1 GiB, el intérprete dispone de 8 MiB y no hay COW/demand
  paging. Agotar heap o frames en el loader o en las tablas devuelve `ENOMEM`,
  nunca un panic. En la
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
- Cada proceso tiene 4096 descriptores como máximo (`FD_MAX`); no hay fds
  >= 4096. `FD_TABLES` guarda solo un índice en BSS y asigna en el heap cada
  tabla (`FD_MAX * 16` B) la primera vez que el slot la usa; `RLIMIT_NOFILE`
  informa el mismo límite y puede rebajarse por proceso. Los pidfd identifican al proceso por PID numérico: no hay generación
  de identidad, aunque el reciclado de PIDs es poco probable en esta fase.
  Los pipes usan un buffer circular (`VecDeque`) de 4 KiB, extremos con
  contadores de readers/writers y `Pending::PipeRead`/`PipeWrite` para el
  bloqueo. `readv`/`writev` sobre un pipe no duermen (devuelven `-EAGAIN` si no
  hay progreso); `poll`/`epoll` sí informan de datos disponibles y del espacio
  libre. `splice` (275) existe para `pipe <-> fichero` y `pipe <-> pipe` en
  trozos de 4 KiB con offsets y flags, pero sin `Pending` propio (sin progreso
  devuelve `EAGAIN`); `tee`, `vmsplice` y `F_SETPIPE_SZ` no existen. Los FIFOs con nombre existen en tmpfs y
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
- La consola tiene termios, winsize, `pgrp` y `sid` globales reales, disciplina
  canónica (`ICANON`/`ECHO`/`ISIG` y `Pending::ConsoleRead` con sondeo UART) y
  alias `/dev/tty0`/`/dev/tty1`/`/dev/ttyS0`; cada PTY tiene su propio estado;
  los procesos tienen `pgid`/`sid` y un terminal de control
  por sesión (`repos/services/src/process/tty.rs`). `TIOCGPGRP`/`TIOCSPGRP` mueven el grupo de
  primer plano, `TIOCSCTTY`/`TIOCNOTTY` lo instalan o retiran, `TIOCGSID`
  consulta la sesión, `TCFLSH` vacía colas (no-op en consola) y `TIOCVHANGUP`
  es no-op para systemd. `Ctrl-C`/`Ctrl-\`
  generan `SIGINT`/`SIGQUIT` por `ISIG`, `Ctrl-Z` genera `SIGTSTP` y
  `kill`/`tgkill` entregan señales 1..=64; stop/reanudación y `jobs`/`bg`/`fg`
  funcionan sobre PTY. Las reglas de `setpgid` siguen simplificadas: no se
  comprueba que el hijo haya hecho `execve`.
- Los zombies se cosechan con `wait4`/`waitid`, se auto-cosechan si el padre
  puso `SIGCHLD` a `SIG_IGN` o `SA_NOCLDWAIT`, y los hijos de un padre que muere
  se reparentan a PID 1. Si nadie espera ni aplica auto-reap, el slot queda
  ocupado (2048 procesos/hilos como máximo: PID 1 y 2047 hijos/hilos; la tabla
  llena devuelve `ENOMEM` y no se aplica `RLIMIT_NPROC`). El reaping y `execve`
  liberan el root y los frames privados; las hojas `SHARED` las posee el page
  cache y solo se desenlazan. El aviso de `SIGCHLD` actualiza la caché de
  readiness de los signalfds del padre para que un despachador que espera por
  signalfd/`epoll` (systemd) no pierda salidas de hijos.
- ACPI/AML cubre namespace mínimo y `\_S5`/`_CRS`/`_PRT`/`_DSM` simples; faltan
  Embedded Controller, power resources, `_PRT` completo y métodos AML
  arbitrarios. `_S5` y `_CRS` de QEMU/OVMF funcionan.
- VT-d programa un dominio identidad global y remapping de interrupciones:
  root/context tables, SLPT de 48 bits, fault records, IOTLB por QI y dominios
  por BDF para MSI (`iommu-ir-smoke.py`). El aislamiento DMA estricto está
  implementado en services (e1000e/NVMe/xHCI); faltan ATS y RMRR efectivo
  por dispositivo, reserva efectiva de RMRR y liberación dinámica de dominios.
  Los drivers (virtio, NVMe, e1000e, xHCI) usan direcciones físicas que el
  IOMMU traduce en passthrough; `IOMMU=1` valida remapping real y
  `nvme+iommu` valida DMA traducido.
- MSI-X está implementado y lo usan e1000e (vector 0x50), NVMe (0x51) y xHCI
  (0x52) con IRQ real; virtio no negocia MSI-X y sigue en polling. El reparto
  de vectores es fijo (0x50-0x5F) y el destino es el BSP.
- Las APs están online con IPIs y TLB shootdown, pero el scheduler y las
  runqueues siguen en el BSP, sin timer ni TSS/GS por CPU y con el root clonado
  de arranque (los mapeos nuevos no se propagan a las APs).
- Política W^X de usuario: `core/src/policy.rs` usa
  `WriteExecutePolicy::Strict` por defecto (nativo estricto); el perfil Linux
  instala `AllowUser` en `abi-linux/src/linux_entry.rs` y la regla de VMA en
  `process::vma::set_exec_map_policy` (instalada por
  `abi-linux/src/dispatch/process/exec/mod.rs`), que acepta
  `PROT_WRITE|PROT_EXEC` únicamente en mapeos/VMAs anónimos privados
  (`MAP_PRIVATE|MAP_ANONYMOUS`), como Linux, para no romper libffi, CPython
  `_ctypes`, `ctypes.CDLL`, Python y JITs. Los mapeos de fichero (privados o
  `MAP_SHARED`) y los de dispositivo rechazan W+X con `EINVAL`; las páginas de
  kernel (`PageFlags::is_wx()` sin `USER`), MMIO y el cargador ELF mantienen su
  W^X. `MAP_SHARED|MAP_ANONYMOUS` sigue devolviendo `EINVAL` (limitación previa,
  Linux lo permitiría). Detalle en `tecnica/03-memoria-y-page-cache.md`.
- `munmap`/`mprotect` son reales en la región alta y `brk` al decrecer
  desmapea y libera las páginas completamente por encima del nuevo break. La
  ventana baja es de 1 GiB (~8 MiB para la colocación de `ET_DYN`), la región
  alta de 4 GiB, el intérprete de 8 MiB, el main alto de 256 MiB y `mmap` cubre
  el tramo hasta `USER_HIGH_MMAP_TOP` (~3816 MiB menos una guard page); la tabla de VMAs es de hasta
  65536 entradas (`MAX_VMAS`, crece bajo demanda, fusiona adyacentes compatibles
  y se libera al reapear; rustc y Mesa llvmpipe caben sin agotarla). Los mapeos anónimos y los privados de fichero son bajo demanda (fallo de página y `MADV_DONTNEED`/`MADV_FREE` reales para páginas privadas); no hay COW. `execve` desde un hilo no líder termina los hilos hermanos y promueve al llamante al slot líder. Los mapeos
  `MAP_SHARED` escribibles existen solo para tmpfs (`shared_writable`) y hacen
  writeback al inodo al desmapear, al reapear o en `msync`, sin páginas sucias
  por página ni coherencia fuerte con `write(2)`/`truncate(2)` concurrentes.
- `openat2` (437) implementa `open_how` v0 y acepta la máscara `RESOLVE_*`
  (0x3f) delegada al path walker existente, con contención/`NO_SYMLINKS`
  best-effort y rechazo de `RESOLVE_BENEATH|RESOLVE_IN_ROOT` juntos; `rseq`
  (334) valida registro/desregistro pero devuelve
  `-EOPNOTSUPP` al registrar (sin estado restartable real); `statfs` (137),
  `faccessat2` (439), `fchmodat2` (452), `rt_sigtimedwait` (128), `kcmp` (312),
  `fchdir` (81), `mremap` (25), `splice` (275), `ioprio_set`/`ioprio_get`
  (251/252), `unshare`/`setns` (272/308), `seccomp` (317) y la API nueva de
  montaje (`open_tree`/`mount_setattr`; `fspick` queda `-EOPNOTSUPP`) ya están
  implementados (con los límites de arriba).
  `statx` (332), `readlink`/`readlinkat` (89/267), `mkdir`/`rmdir`,
  `mknod`/`mknodat` (133/259), `symlink`/`link`/`rename`, `chmod`/`chown`,
  `utimensat`, `flock` y las syscalls de xattrs ya están implementados. El VFS
  sigue symlinks en el path walk (`kernel_fs::vfs::walk_mount` y variantes
  `nofollow`) con `MAX_SYMLINKS = 40` y `ELOOP`; `stat`/`open` siguen el enlace
  final, `lstat`/`readlink`/`O_NOFOLLOW` no, y `execve` usa el mismo walk del
  VFS. Overlay implementa symlink, `hard_link`, `take_child`/`put_child`
  (rename de ficheros, `-EXDEV` en directorios) y xattrs con copy-up; ext4 es
  RO/RW acotado (sin journal). Un
  montaje `RDONLY` corta las mutaciones de ruta con `-EROFS`; `unlink`/`rmdir`
  no usan ese guard y dependen del driver. El `dirfd` real guarda la ruta del
  `FileObject` y puede quedar obsoleto si el directorio se renombra o cambia el
  montaje. `sendfile` (40), `writev`, `fcntl`, `ioctl`, `getcwd`, `chdir`,
  `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`,
  `rt_sigreturn`, `kill`, `tgkill`, `fsync`/`fdatasync` y la forma `futimens`
  de `utimensat` ya están cubiertos.
- `stat`/`statx` de Linux codifican `st_dev`/`st_rdev` desde el empaquetado
  neutral `kernel_fs::vfs::device_number` (`(major << 32) | minor`) en
  `abi-linux/src/dispatch/fs/meta.rs`; tmpfs usa modo raíz neutral `0o755` y
  `sys_mount` de abi-linux inyecta `mode=1777` cuando falta. Las vistas Linux
  (`/proc`, `/sys`, cgroup2, `/dev`, `/dev/pts`, `/dev/kmsg`) viven en
  `abi-linux/src/linux_views/`; los fallbacks `sysfs/fallback.rs` y
  `devfs/catalog.rs` de `kernel-fs` son neutrales vacíos y el catálogo de nodos
  Linux de host de services está solo en `vfs/state/test_support.rs` (test).
  Los fixtures Linux están en `repos/tests/userland/linux/` con `build.sh`
  gateado (por defecto rc=2; requiere `KAVRION_ABI=linux` o
  `KAVRION_BUILD_LINUX_FIXTURES=1`).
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
  devfs, procfs y 9p devuelven `-EOPNOTSUPP`/`-ENOSYS`. Los permisos POSIX DAC
  se aplican con las credenciales del proceso (`vfs/permissions.rs`), igual que
  sticky/rename/open; el `umask` se aplica en el adaptador Linux
  (`abi-linux/src/dispatch/fs/mod.rs` y `set_socket_node_mode_hook` para el
  inodo `S_IFSOCK` de `AF_UNIX`; servicios parte de `DEFAULT_UMASK = 0` y el
  perfil Linux instala `0o022`), y faltan `mknod` de char/block/socket (tmpfs
  los rechaza con `EOPNOTSUPP`) y la tabla de conflictos de los locks POSIX de
  `fcntl`.
- `wait4` bloquea sin `WNOHANG` con `Pending::Wait`, acepta `WUNTRACED` y
  `WCONTINUED`; `waitid` añade `Pending::WaitId` y `P_ALL`/`P_PID`/`P_PGID`/
  `P_PIDFD`, pero no hay restart con `SA_RESTART` (una señal
  entregable devuelve `-EINTR`). Los filtros de pgrp (`pid <= 0`) comparan el
  `pgid` actual del hijo.
- `int 0x80` no participa en el cambio de tarea; `fork`/`execve`/`exit` usan la
  entrada nativa `syscall`.
- La pila de kernel por proceso es de 128 KiB y vive en el heap: se reserva
  perezosamente la primera vez que cada slot se usa (`try_reserve_exact`, hasta
  256 MiB con 2048 slots en la arena de 1 GiB) y se devuelve al heap al cosechar
  el slot o liberar un hilo no actual (`release_kernel_stack`). El pool estático
  de `kernel-core` (pila de syscall de 16 KiB + 31 pilas hijas de 16 KiB =
  512 KiB de BSS) queda solo como respaldo temprano. El
  loader usa un mapeador out-of-line (`user::map_page`) para no materializar
  varios `PageTable::new()` de 4 KiB en la pila.
