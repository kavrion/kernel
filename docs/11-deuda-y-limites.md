# 11 — Deuda y límites

La hoja de ruta por dominio y el estado de la deuda están en
[tecnica/08-proximos-pasos.md](tecnica/08-proximos-pasos.md); el resumen de
estado verificado, en [docs/README.md](README.md).

## Deuda del refactor ABI (Fase 2/3 y extracción de semántica Linux residual, 2026-12-29)

- El dispatcher Linux ya no vive en `repos/kernel`: se movió a
  `repos/abi-linux/src/dispatch/` (más de 130 archivos `.rs`, adaptador fino
  sobre `kernel-services`), junto con el motor seccomp
  (`src/seccomp/{mod,abi,engine,tests}.rs`), el codec Linux del frame de señal
  (`src/signal_frame.rs`), `security_uapi/`, las vistas Linux `linux_views/`
  (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`) y el runtime
  Linux `user_runtime/` (feature `user-runtime`). Aloja también toda la uAPI
  Linux extraída de red/netlink (`dispatch/net/`), DRM/input
  (`dispatch/io/{drm,input}`), proceso/exec/rlimit
  (`dispatch/process/{rlimit,exec}`), montajes (`dispatch/fs/{mount,mount_api}`),
  consola/termios (`dispatch/io/console.rs`), poll/select
  (`dispatch/{poll,select}.rs` con límite 1024 y rutas especiales), SysV IPC
  (`dispatch/sysvipc/`) y klog (`linux_views/kmsg.rs`). Se activa con la feature
  `kernel-adapter` del crate `abi-linux` y el `kernel` solo lo enlaza con su
  feature opcional `abi-linux`. El build por defecto es native-only
  (`default = ["abi-native"]`; `cargo tree -p kernel` no incluye `abi-linux`);
  sin la feature, `src/native.rs` ejecuta el init nativo KNA-1 de línea y el
  default de tareas en `kernel-services` es `AbiId::NATIVE`. El perfil
  Arch-compat (systemd/Hyprland/xpm) activa `--features abi-linux`, llama a
  `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()`,
  `abi_linux::linux_views::install()` y fija PID 1 a `AbiId::LINUX`; en nativo
  se instalan `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`.
- `kernel-services` (`repos/services`, 705 tests) contiene los servicios
  neutrales extraídos de `repos/kernel/src`, con APIs/hooks neutrales de red
  (`kernel_net::network`, `SocketOption*`, `AuxData`/`SocketRights`,
  `ShutdownHow`, `MessageSocket`/`NetlinkOption`), DRM/input
  (`InputDeviceOps`/`InputEventCodec`/`DrmIoctlHook`/`DrmEventCodec`), proceso/
  exec/señales/file caps (`Resource`/`ResourceLimit`, `WaitSelector`/
  `WaitOptions`/`Wait4Options`/`ProcessExitStatus`, `SignalOrigin`,
  `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`, `ExecPolicyHook`/
  `FilePrivilegeReader`), terminal (`TerminalConfig`/`ControlChar(s)`/
  `WindowSize`/`FlushQueue`), poll/select (`Readiness`/`Interest`/`EpollOp`),
  SysV IPC solo tipos/hooks y klog ring (`LogRecord`), más `process::result`,
  `process::policy`, señales, `waitid`/`wait4`, signalfd/inotify, timerfd, cache
  lock-free `CURRENT_ABI` y feature `test-support`; `kernel` reexporta sus
  módulos y conserva solo `lib.rs`, `init.rs`, `abi.rs`, `native.rs`,
  `panic.rs` y `bin/uefi.rs`. Los servicios no dependen de
  `abi-linux`/`abi-native`/`kernel` (fijado por
  `repos/core/tests/architecture.rs`, 5 tests, que incluye `kernel-services`
  entre los 7 servicios y verifica que la dep `abi-linux` de `kernel` sea
  opcional y que `default` contenga `abi-native` sin `abi-linux`).
- `repos/user` (`kernel-user`, 22 tests) es ahora userland nativo KNA-1 mínimo
  sobre `kavrion-abi` (sin `abi-linux` ni `kernel-services`), con wrappers KNA
  y esqueletos `sh.rs`/`compositor.rs`; el runtime Linux se movió a
  `abi_linux::user_runtime` (feature `user-runtime`).
- El repo `repos/abi-linux` incluye el manifiesto `abi-linux.toml` (schema 1,
  `default=false`, `kernel-adapter`, `user-runtime`, runtime
  arch/systemd/hyprland/xpm, `contract_tests=50`, `adapter_tests=723`,
  `signed=false`) y el `PKGBUILD` de `kavrion-abi-linux` (provides
  `abi-linux`, depends `kavrion-kernel`, instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`); la firma del adaptador y la
  activación modular completa por perfiles quedan pendientes.
- `kernel-core` (`repos/core`, 230 tests + 5 de arquitectura) tiene
  `WriteExecutePolicy::{Strict,AllowUser}` con hooks
  `set_write_execute_policy`/`write_execute_allowed`/`check_write_execute`
  (default de librería `AllowUser` por compatibilidad de tests de servicios; el
  kernel nativo instala `Strict`), `SyscallEntryLayout`/`RegisterSlot`/
  `NEUTRAL_FMASK`/`set_entry_layout` y `int 0x80` neutral con
  `set_int80_hook`/`clear_int80_hook`; `abi-linux/src/linux_entry.rs` instala
  `LINUX_FMASK=0x257fd5`, `LINUX_ENTRY_LAYOUT`, hook int80 y `AllowUser`.
- **Deuda restante honesta:** `TASK_SPAWN`, transferencia de handles IPC, VM
  shared/reserve/guard/parcial y timers con wait-queue pendientes de servicios
  nativos; `abi-linux.toml` `signed=false` (sin clave del propietario en el
  workspace); tablas numéricas rtnetlink privadas en
  `kernel-net/src/netlink/route.rs` (API pública neutral `kernel_net::network`
  separada y `network/convert.rs` traduce); `kernel-fs/src/sysfs/fallback.rs` y
  `devfs/catalog.rs` conservan catálogo mínimo neutral para tests nativos
  (mientras las vistas Linux y sus 130+ tests están en `abi-linux`);
  `services/src/fd/mount.rs`/comentarios residuales; `repos/tests/userland/
  compositor.rs` usa constantes DRM antiguas (fuera de workspace tests); el
  wrapper `dynamic::plan_main(&Elf64Header)`/`ElfError` en services lo usa
  `abi-linux/dispatch/mm.rs`; reloj/timers KNA con polling/yield; `kavrion-abi`
  aún conserva `Timespec`, escalares y `CLOCK_*`. Los servidores KNA-1 nativos
  completos, el userland ring3 nativo y ARM/microkernel son el siguiente gran
  bloque; el init nativo actual es una consola de línea en contexto kernel.
- Validación de este corte: workspace 3006 passed, 0 failed y 1 ignored
  (`kavrion-abi` 33; `abi-native` 3; `abi-linux` 773 = 50 contrato + 723
  adaptador y 50 standalone; `kernel-core` 230 + 5 de arquitectura;
  `kernel-services` 705; `kernel-fs` 280; `kernel-net` 166; `kernel-gfx` 59 unit
  + 28 integración; `kernel-drivers` 404; `kernel-user` 22; `kernel-tools` 6;
  `kernel` 5 por defecto y 5 con `abi-linux`).
  `cargo fmt --check`, clippy host/bare-metal/UEFI (`--features uefi,abi-linux
  --bin kernel-uefi`) OK; `cargo xtask uefi --release --offline` OK; UEFI
  native-only `--features uefi` OK; `repos/packaging/tests/run.sh` OK
  (`kernel-packaging: ok`); `mkxiso/tests/test.sh` no se re-ejecutó tras la
  última oleada (última ejecución: 785 passed, 1 failed por caso 629
  preexistente, 0 skipped). No se ejecutaron smokes QEMU/libvirt/E2E, builds de
  ISO ni `xpm`/`xpkg`/`xpm-aur`; no hay VM ni build corriendo.

## Limitaciones actuales

Las rutas `src/...` de servicios que aparecen en las limitaciones y notas
históricas de este documento corresponden a módulos reexportados por `kernel`
cuyo código físico vive ahora en `repos/services/src/`; el dispatcher Linux
está en `repos/abi-linux/src/dispatch/`.

- El quantum del timer no está calibrado y el scheduler es CFS-like sin
  deadline/EEVDF: usa `vruntime` y peso por nice, pero no hay syscall `nice`
  todavía (todos los procesos pesan `NICE_0_LOAD`), no mide el tiempo real de
  CPU (1 tick = 1 unidad), el quantum es fijo y SMP/runqueues por CPU siguen
  pendientes; `wait4`, los pipes, los PTY, eventfd, la red y el futex privado
  usan `Pending` y el hook de salida. La inanición está acotada por `vruntime`,
  no por una cota de latencia.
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
  `10.0.2.3`). El DHCP solo se ejecuta en el arranque y no hay renovación, DNS
  resuelto en kernel, IPv6 ni rutas múltiples. `setsockopt`/`getsockopt` cubren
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
- Cada proceso tiene 512 descriptores como máximo (`FD_MAX`); no hay fds
  >= 512. `FD_TABLES` guarda solo un índice de 2 KiB en BSS y asigna en el
  heap cada tabla de 8 KiB (`512 * 16`) la primera vez que el slot la usa;
  `RLIMIT_NOFILE` informa el mismo límite. Los pidfd identifican al proceso por PID numérico: no hay generación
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
  por sesión (`src/process/tty.rs`). `TIOCGPGRP`/`TIOCSPGRP` mueven el grupo de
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
  por BDF para MSI (`iommu-ir-smoke.py`). Faltan ATS, aislamiento DMA estricto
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
- Política W^X de usuario: `mmap` y `mprotect` aceptan
  `PROT_WRITE|PROT_EXEC` únicamente en mapeos/VMAs anónimos privados
  (`MAP_PRIVATE|MAP_ANONYMOUS`), como Linux, para no romper libffi, CPython
  `_ctypes`, `ctypes.CDLL`, Python y JITs. Los mapeos de fichero (privados o
  `MAP_SHARED`) y los de dispositivo rechazan W+X con `EINVAL`; las páginas de
  kernel (`PageFlags::is_wx()` sin `USER`), MMIO y el cargador ELF mantienen su
  W^X. `MAP_SHARED|MAP_ANONYMOUS` sigue devolviendo `EINVAL` (limitación previa,
  Linux lo permitiría). W^X estricto para procesos de usuario queda como
  hardening opcional del usuario/runtime, no como rechazo del kernel. Detalle
  en `tecnica/03-memoria-y-page-cache.md`.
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
  sigue symlinks en el path walk (`kernel-fs::vfs::walk_mount` y variantes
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
  sticky/rename/open; el `umask` del proceso se aplica a
  `open(O_CREAT)`/`creat`, `mkdir`/`mkdirat`, `mknod`/`mknodat` y al inodo
  `S_IFSOCK` de `AF_UNIX`, y faltan `mknod` de char/block/socket (tmpfs los
  rechaza con `EOPNOTSUPP`) y la tabla de conflictos de los locks POSIX de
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


## F6: arranque de systemd y deuda viva (2026-12-13)

Cerrado:

- El EIO intermitente de virtio-blk era una lectura no atómica de `used.idx`:
  `DmaBuffer::read_u16` hacía dos cargas de byte y el tear desincronizaba la
  cola, corrompiendo metadatos y datos. Ahora la lectura es una única carga
  `volatile` de 16 bits alineada; la ruta alineada no emite fences por
  iteración y los llamadores ejecutan `fence(SeqCst)` al ver el cambio o tras
  el bucle, mientras el camino byte a byte solo queda para offsets impares.
  Stress de 10 rondas por virtio (KVM) y NVMe limpios. virtio-blk admite
  además peticiones de hasta 16 MiB mediante un búfer bulk opcional (layout de
  anillos intacto) y el adaptador ext4 cachea bloques de 4 KiB con read-ahead,
  inodos con `Weak<InodeSlot>` y directorios por montaje (`dir_cache.rs`, LRU de
  16384 entradas invalidada en mutaciones); las lecturas regulares por descriptor usan el page cache read-through si son
  menores de 128 KiB con read-ahead adaptativo y leen directas del inodo si son
  mayores o iguales (`LARGE_READ_BYPASS`), sin poblar el page cache.
- systemd 262 monta `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run` y
  cgroup2; `inotify`, `waitid`, `memfd_create` + `ftruncate` + `F_ADD_SEALS`,
  netlink `KOBJECT_UEVENT`, `epoll_ctl` con `EPERM` para ficheros regulares y
  `mkdir` con `EEXIST` sobre montajes están cubiertos.
- La cadena de ejecución ya funciona: capabilities/ambient caps, credenciales,
  `close_range`, `clone3` con pidfd y `vfork` con pila. Los generadores salen
  con 0 y `systemd-executor` executa `/proc/self/fd/9`. Antes de estos cambios
  los servicios morían en `EINVAL` antes de arrancar.

Estado del arranque (2026-12-14, imagen **release**; histórico: el corte
2026-12-17 baja a ~28 s de pared con `ext4_fs/dir_cache.rs`):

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

Validado en las oleadas posteriores (release KVM, logs en `cache/f6/logs/`):

- **Servicios de usuario:** `dbus-broker`, `dm-event.socket`,
  `systemd-coredump.socket`, `/dev/log`, `ldconfig -X`, el lock de consola y el
  reloj/uptime calibrado funcionan; `shadow.service` dejó de fallar al añadir
  `ioprio_set/get`. `settimeofday` (164), `fadvise64` (221), `add_key` (248),
  `name_to_handle_at` (303), `bpf` (321), `copy_file_range` (326), `rseq`
  (334), `openat2` (437) y `setxattrat` (463) ya están despachados con
  validación y errores honestos (sin log de `ENOSYS`). Límites: `openat2`
  acepta `RESOLVE_*` de forma best-effort (sin resolución por dentry);
  `rseq` no registra estado real
  (`-EOPNOTSUPP`), `bpf`/`add_key`/`name_to_handle_at` responden
  `-EOPNOTSUPP`; `settimeofday` ajusta el epoch con granularidad de segundos y
  rechaza tiempos anteriores al origen monótono; `copy_file_range` trabaja solo
  entre ficheros regulares; `setxattrat` hereda la resolución de xattrs
  existente.
- **Sandbox real de systemd:** namespace de montaje por proceso
  (`unshare`/`setns` de `CLONE_NEWNS`), `open_tree` y `mount_setattr`, seccomp
  BPF clásico, `security.capability`/file capabilities y permisos POSIX DAC en
  VFS; `fsconfig` aplica `tmpfs mode=`/`size=`/`uid=`/`gid=`/`nr_inodes=`.
  UTS (`CLONE_NEWUTS`, `unshare`/`setns`, `/proc/.../ns/uts`,
  `sethostname`/`setdomainname`, hostname/domainname por namespace en
  `/proc/sys/kernel/`) está soportado; quedan `fspick` en `-EOPNOTSUPP`,
  propagación de montajes no-op, otros namespaces
  (`user`/`pid`/`net`/`ipc`/`cgroup`/`time`) `EINVAL`, `IDMAP`/user namespaces
  sin soporte y notificación de usuario de seccomp (`NEW_LISTENER`
  `-EOPNOTSUPP`).
- **cgroup2:** `memory.*`/`pids.*`/`cpu.*` basicos existen; el driver guarda
  owner/modo por directorio y atributo (delegación de systemd), filtra PIDs
  muertos/zombis en `cgroup.procs`, `pids.current` y `populated`, migra PIDs
  entre nodos, publica `0::<ruta>` en `/proc/<pid>/cgroup` (`PidCgroupHook` +
  `proc_backend`) con herencia por `ppid`; `cgroup.events` emite transiciones
  `populated`/`frozen` por hook (`set_event_hook`) y `rmdir` avisa `Removed`
  antes de soltar el nodo; los límites no se aplican y `cpu.stat` solo refleja
  contadores de `CgroupHandle` o el hook de CPU. `MAX_PROCESSES=256` y el
  aviso de `SIGCHLD` a signalfd evitan el agotamiento de la tabla con muchos
  servicios de usuario (p. ej. dbus-broker/pipewire).
- **inotify:** watches por identidad `(fs_key, ino)` con
  `DELETE_SELF`/`MOVE_SELF`/`IGNORED`/`UNMOUNT`/`Q_OVERFLOW`, `ONESHOT`/
  `EXCL_UNLINK`/`MASK_ADD`/`MASK_CREATE`/`ONLYDIR`/`DONT_FOLLOW`,
  `CLOSE_WRITE` en cierres (incluidos `close_all`/`close_cloexec`) y
  `ftruncate` como `MODIFY`. Faltan `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`,
  `CLOSE_WRITE` en `close_range` y `dup2`/`dup3` sobre destino abierto, y
  `fchmod`/`fchown`/`futimens`/`fsetxattr` por fd no emiten `IN_ATTRIB` de
  ruta. El shim de laboratorio ya no es necesario (`F6_SYSTEMD_SHIM=0` y
  `WAYLAND_SMOKE_SHIM=0` por defecto).
- **Netlink:** `NETLINK_ROUTE` tiene provider conectado en
  `repos/services/src/net/route.rs` con inventario `lo` (ifindex 1, `ARPHRD_LOOPBACK`) +
  la NIC activa (`eth0`, ifindex 2), direcciones, rutas derivadas de la
  configuración de arranque y vecinos ARP; GETLINK/GETADDR/GETROUTE/GETNEIGH
  con filtros, ACK/DONE y ACK con el `nlmsg_pid` del emisor; NEW/SET/DEL de
  enlace/dirección/ruta/vecino con multicast a los grupos rtnetlink; el dispatch
  tolera padding de ceros y un último frame no alineado (iproute2); Ethernet
  físico ya no publica `IFLA_INFO_KIND=ether`; `SOL_NETLINK` booleano y
  `NETLINK_PKTINFO`/cmsg, `MSG_PEEK|MSG_TRUNC` y `NETLINK_GENERIC` mínimo de
  controlador; `IFINDEX` aparece en `/sys/class/net/*/uevent` y en el snapshot
  `NETLINK_KOBJECT_UEVENT`. El provider mantiene `lo` con overlay de flags y
  valida el enlace de la interfaz activa en las mutaciones, aunque el snapshot
  sigue derivado de la NIC y no hay FIB mutable con persistencia de rutas ni
  varias interfaces; sin multipath/`RTA_VIA`/`RTA_SRC`, TLVs de ACK extendido,
  rings RX/TX, `NETLINK_AUDIT` ni familias genéricas reales; la cola descarta
  el mensaje nuevo al llenarse; los sockets ICMP `SOCK_DGRAM`/`SOCK_RAW` ya
  funcionan (ping validado en QEMU); el sysctl
  `/proc/sys/net/ipv4/ping_group_range` (0644, `"low high"` en
  `0..=0x7fffffff`, por defecto `0 2147483647`) actualiza el rango efectivo;
  quedan los errores ICMP completos, el DNS externo verificable en el entorno
  y fuzzers.
- **DRM/KMS:** `/dev/dri/card0` y `/dev/dri/renderD128` (no master) con GEM,
  PRIME/dma-buf (`DRM_CAP_PRIME=IMPORT|EXPORT`, fds reales, mmap y handles
  compartidos), propiedades/blobs con `DRM_MODE_OBJECT_ANY`, plano primario,
  `MODE_ATOMIC`, `MODE_CLOSEFB`, `CRTC_GET_SEQUENCE`, `LIST_LESSEES` vacío y
  eventos vblank; `ADDFB2` acepta `DRM_MODE_FB_MODIFIERS` con `LINEAR (0)` y
  handles PRIME de GBM, el CRTC expone `GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` a 0
  y los flips completados síncronamente encolan su `FLIP_COMPLETE` aunque haya
  eventos anteriores sin leer; sin cursor, flip asíncrono, modifiers con
  tiling, syncobj, leases operativas ni más de un plano primario a pantalla
  completa.
- **Entrada:** hasta ocho nodos `/dev/input/event0..7` (teclado, puntero y
  resto), cada descriptor abierto con su propia cola (los eventos se
  difunden a todos los clientes sin que un lector robe eventos a otro);
  virtio-input usa polling sin MSI-X y el fallback xHCI habilita MSI-X opcional
  (0x52) con IRQ y sondeo del event ring; evdev cubre `EVIOCGNAME/PHYS/UNIQ`,
  `PROP`, `GBIT` por tipo, estado key/LED/SW/SND/ABS, grab/ungrab y
  `EVIOCSCLOCKID`; sin repeat timer, LED output ni multitouch. El sysfs
  sintético de `kernel-fs` todavía publica solo `event0`/`event1` con
  capacidades fijas, por lo que dispositivos extra (p. ej. tableta) no se
  anuncian a udev/libinput.
- **Resto:** memfd sin hugetlb/`MFD_EXEC` real; KMA-M3 está integrado en el
  arranque y TPM 2.0 CRB tiene driver (`ACPI TPM2`, PCR 16, `/dev/tpm0`,
  `/sys/class/tpm/tpm0`); quedan hardware real, scheduler SMP real, aislamiento
  DMA estricto y CI del workspace. Secure Boot/TPM tienen smokes en QEMU/OVMF
  (`secureboot-smoke.py`, `tpm-smoke.py`); TPM 1.2, TIS, `/dev/tpmrm0`, log de
  eventos y sellado/atestación quedan fuera. Mesa y Wayland pasan en el
  laboratorio sin shim; no están cableados en `matrix-smoke.sh`.

## Login serie (`serial-getty@ttyS0`): hallazgos y estado (2026-12-14)

Preparación del camino de login serie con el drop-in
`serial-getty@ttyS0.service.d/autologin.conf` (`agetty --autologin root
--noreset --noclear --keep-baud ... - ${TERM}`). El inventario del rootfs, el
mapa de PAM/NSS y la verificación planificada están en
`repos/tests/docs/login-serie.md`.

Cubierto en este cambio (archivos permitidos):

- `repos/services/src/console.rs` + `repos/abi-linux/src/dispatch/io.rs`: la consola guarda
  `pgrp` y `sid`, implementa `TIOCSCTTY` (líder de sesión o `arg == 1` con
  `CAP_SYS_ADMIN`), `TIOCGSID`, `TIOCNOTTY` condicionado a la sesión dueña y
  `TCFLSH` validado; `TIOCVHANGUP` se acepta como no-op para
  `TTYVHangup=yes` de systemd.
- `repos/services/src/pty.rs` + `repos/abi-linux/src/dispatch/io.rs`: `flush_output`, `TCFLSH`
  (entrada/salida/ambas), `TIOCGSID`, `TIOCVHANGUP` y robo de `TIOCSCTTY` con
  `arg == 1` y `CAP_SYS_ADMIN`.
- `repos/abi-linux/src/dispatch/io.rs`: `fcntl(F_GETLK/F_SETLK/F_SETLKW)` valida fd y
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

1. **devtmpfs `set_mode`/`set_owner`** (`kernel-fs/src/devfs/mod.rs`): `DeviceMeta`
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
   `setitimer`/`getitimer` usan `struct itimerval` (microsegundos), validan
   punteros y soportan intervalo. El periodo real de tick LAPIC se calibra una
   vez contra el reloj monótono para que los deadlines no despierten ~6x antes.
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
  `/proc/sys/kernel/random/boot_id` ya existe; `libaudit` usa `NETLINK_AUDIT` y
  la consola ya aplica la disciplina canónica `ICANON`/`ECHO`/`ISIG` (incluido
  `Pending::ConsoleRead`), por lo que un login sin `--autologin` dispone de
  edición de línea y eco.

Verificación: `cargo test -p kernel --offline`, `cargo test -p kernel-fs
--offline` y `repos/tests/docs/login-serie.md` (comandos exactos de
`f6-rootfs-smoke.py` y smoke planificado de login).

## Oleada de red/arranque/integración: límites y pendientes (2026-12-17)

Cerrado en esta oleada:

- Netlink/route: dumps, ACK/DONE, mutaciones, grupos, opciones y
  `NETLINK_GENERIC`, ACK con el `nlmsg_pid` del emisor, provider de la NIC
  activa, tolerancia al padding de ceros/último frame no alineado de iproute2
  y retirada de `IFLA_INFO_KIND=ether` en Ethernet físico.
- Sysfs/uevent: `lo` (ifindex 1, `ARPHRD_LOOPBACK`) y `eth0` (ifindex 2) con
  `IFINDEX` en `/sys/class/net/*/uevent` y en el snapshot
  `NETLINK_KOBJECT_UEVENT`.
- Poll/epoll en hilos: `complete.rs`/`deadline.rs` usan `resource_slot_for`
  para resolver el líder; desaparecen el crash GLib/NetworkManager
  (`iks->is_bored`) y los falsos `POLLNVAL`.
- initramfs: `init.c` copia `/etc/resolv.conf` del initramfs a
  `/mnt/etc/resolv.conf` y fija el terminador NULL de `argv` (antes `execve`
  rc=-14).
- Consola/login/UTS/syscalls: disciplina canónica de consola (`ICANON`/`ECHO`/
  `ISIG`, `Pending::ConsoleRead`), `getrusage` (98), `openat2` con `RESOLVE_*`
  best-effort, namespaces UTS/mnt en `/proc/<pid>/ns`, resolución de paths
  mágicos/`access`, `/dev/tty0`, `fsopen` de `sysfs`, `getty@tty1`, hwdb
  pregenerado/enmascarado, branding Kavrion en `os-release`/`issue`/systemd y
  login x/kavrion con `zsh`.

Límites vigentes:

- `ping -c 1 127.0.0.1` y `ping -c 1 10.0.2.2` funcionan con sockets ICMP
  `SOCK_DGRAM` (usuario `x` y root) y `SOCK_RAW` (root);
  `/proc/sys/net/ipv4/ping_group_range` permite restringir o deshabilitar
  (`low > high`, p. ej. `1 0`) los sockets ping sin `CAP_NET_RAW`; quedan los
  errores ICMP completos y el DNS externo no se puede verificar en el entorno.
- LUKS y btrfs quedan fuera del MVP.
- `uname`/`hostnamectl` ya muestran Kavrion (`SYSNAME="Linux"`, release
  `0.1.0-kavrion`, `hostnamectl`: `Operating System: Kavrion`, `Kernel: Linux
  0.1.0-kavrion`; `uname -a` -> `Linux kavrion 0.1.0-kavrion #1 Kavrion 0.1.0
  x86_64 GNU/Linux`); systemd conserva el Warning/taint old-kernel benigno por
  la versión numérica `0.1.0` (< 5.14), con `sysname` fijo en `Linux` por
  compatibilidad.
- polkit y las ACL de journal tienen limitaciones.
- `getrusage` y `/proc/<pid>/stat` usan contabilidad aproximada: `utime` suma un
  tick calibrado en cada interrupción de timer en modo usuario y `stime` suma el
  tiempo de dispatch de cada syscall; `RUSAGE_CHILDREN`/`cutime`/`cstime` quedan a
  cero y no hay contabilidad por hilo separada del grupo. El log del kernel es un
  ring en RAM de 256 registros de 256 B sin persistencia; `/proc/kmsg` devuelve una
  foto no destructiva (journald usa `/dev/kmsg`), las escrituras de usuario en
  `/dev/console` no se capturan y `dmesg_restrict` está fijo en 0 para permitir
  `dmesg` sin privilegios. `journalctl -k` funciona como root (journald importa
  `/dev/kmsg`); el usuario sin grupo `systemd-journal`/ACL sigue sin permiso de
  lectura de los ficheros de journal hasta que packaging ajuste grupos o se
  soporte `system.posix_acl_access`. `openat2` aplica `RESOLVE_*` de forma best-effort y sin
  dentry cache global (ext4 tiene `DirCache` por montaje).
- Validación local: `cargo test --workspace --offline` (kernel 940, kernel-fs
  340, kernel-abi 45, ext4-ro 31), `cargo fmt --check`, clippy host+UEFI y tests
  de packaging OK; QEMU/OVMF final ~28 s hasta Multi-User, validación
  post-instalación superada (`polkit.service` falla en el perfil `core` mínimo
  por falta de `polkitd`, limitación conocida), sin crash GLib y solo
  `kernel: enosys 467` benigno (imagen
  `cache/live-test/install-target.qcow2`, log `cache/live-test/final4-serial.log`,
  ignorados por git); línea final de systemd `Startup finished in 250ms (kernel)
  + 24.897s (userspace) = 25.148s`.

Pendientes obligatorios del propietario:

1. Identidad del kernel: cerrada el 2026-12-17 (entonces en
   `kernel-abi/src/identity.rs`; hoy identidad de producto en `kavrion-abi` y
   `SYSNAME="Linux"` en `abi-linux`).
2. Reducir el tiempo de arranque del kernel: cerrado el 2026-12-17 con la caché
   de directorios de ext4 (`kernel-fs/src/ext4_fs/dir_cache.rs`, 16384 entradas
   LRU, invalidación en mutaciones; `Weak<InodeSlot>` y `readdir_inode`); QEMU
   pasa de ~41 s a ~28 s de pared (kernel ~0.25 s, userspace dominante).
3. Garantizar que `xinstall` instale todo lo que contempla (paquetes,
   servicios, bootloader, usuario, NetworkManager, perfiles/autoinstall) sin
   fallos silenciosos y con validación post-instalación: cerrado el 2026-12-17
   con `installer/validate.sh`, fallos fatales, NetworkManager por defecto y E2E
   `core` + autoinstalación `cidata` superadas.
