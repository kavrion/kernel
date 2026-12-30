# 04 — Arranque y ABI

El detalle canónico del arranque, del stub UEFI y de la entrada de syscalls
está en [tecnica/01-arranque-y-abi.md](tecnica/01-arranque-y-abi.md); el
contrato neutral KNA-1 está en
[`repos/abi/docs/README.md`](../../abi/docs/README.md), la personalidad Linux
en [`repos/abi-linux/docs/README.md`](../../abi-linux/docs/README.md) y la
nativa en [`repos/abi-native/docs/README.md`](../../abi-native/docs/README.md).

## ABI neutral y personalidades (Fase 2/3)

- **`kavrion-abi` (`repos/abi`)** es el contrato neutral KNA-1 sin
  dependencias: `KvError`/`KvResult` con 60 variantes semánticas y códigos
  propios `-0x1000_0000-code` (distintos del `errno` Linux), tipos neutrales
  (`Timespec`, escalares, `CLOCK_*`, módulo `time`, `USEC_PER_SEC`,
  `NSEC_PER_SEC_U64`, `PeerCredentials`, `FileKind`/`FileMetadata`/`FsDirEntry`),
  flags, capacidades neutrales (sin prefijo `CAP_`), atributos de montaje,
  identidad de producto (sin `SYSNAME`), handles (`Handle`/`Rights`/`ObjectKind`/
  `HandleInfo`), `IpcHub`/colas/timers/VM/FS handles, `AbiId`/`AbiDescriptor`/
  `AbiPersonality`, tabla KNA-1 (`KNA_VERSION_MAJOR=1`, `MINOR=0`, números
  `0..=25`, `NEXT=26`), memoria W^X (`VmMapRequest`), IPC (`TimerSpec`) y
  features `HANDLES|IPC|EVENT_QUEUE|HANDLE_FS|TIMERS|VM|CONSOLE|TIME`; 33
  tests. Todos los layouts POSIX/Linux (`Timeval`, `Itimerval`, `Itimerspec`,
  `Termios`, `WinSize`, `Rlimit`, `UtsName`, `SockaddrIn`, `SigEvent`,
  `SignalfdSiginfo`) están en `repos/abi-linux/src/structs.rs`.
- **`kernel-services` (`repos/services`)** contiene los servicios neutrales
  (procesos, fd, VFS, consola, red, DRM, input, almacenamiento, drivers,
  `user_mem`, `console_io`, `timer`, `poll_support`, `select`, `sysvipc`,
  `init`, APIs/hooks neutrales de red/DRM/input/proceso/terminal/poll/SysV/
  klog y cache `CURRENT_ABI`), con errores neutrales
  `KernelError`/`KernelResult`, sin dependencia de `abi-linux`, `abi-native` ni
  `kernel`; 773 tests. `kernel` los reexporta. La feature
  `test-support = []` expone helpers de prueba para `abi-linux`; los servicios
  exponen hooks neutrales de scheduler/VMA/umask, VFS/montaje y FD
  (`set_priority_weight_hook`, `set_exec_map_policy`, `set_default_umask`,
  `set_root_layout_hook`, `set_virtual_mount_hook`, `set_unmount_hook`,
  `set_mount_authorization_hook`, `set_mknod_authorization_hook`,
  `set_capability_gate_hook`, `set_socket_node_mode_hook`, `SealCodec`,
  `EventfdFlags`, `NamespaceKind`, `fd_block_device`,
  `set_pending_address_writer`).
- **`abi-linux` (`repos/abi-linux`)** es la personalidad Linux opcional no
  default: errno, números de syscall, structs (todos los layouts POSIX/Linux,
  incluidos `Timeval`/`Rlimit`/`Termios`/`WinSize`/`Itimerval`/`Itimerspec`,
  locales en `structs.rs`), flags Linux-only, `CAP_*`, montaje Linux, señal,
  socket, `statfs`, cuota, `seccomp`, tiempo e identidad `SYSNAME="Linux"`;
  `Ucred` es alias de `PeerCredentials` y `Timespec` se reexporta del contrato
  neutral. Aporta `convert.rs` (`From<KvError> for Errno`, conversión inversa
  para variantes usadas, `ErrnoExt::as_errno` y `result`), `personality.rs`
  (`LinuxPersonality`, descriptor `LINUX`, nombre `"linux"`, capacidades
  `LINUX_COMPAT|HANDLE_TRANSFER|COEXISTENT`, `error_value=-errno`), el motor
  `src/seccomp/{mod,abi,engine,tests}.rs`, el codec `src/signal_frame.rs`,
  `src/security_uapi/`, las vistas `src/linux_views/` (`proc`, `sysfs`,
  `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`), el runtime
  `src/user_runtime/` (`user-runtime`) y el dispatcher Linux `src/dispatch/`
  (más de 130 archivos `.rs`, adaptador fino sobre `kernel-services` con uAPI
  de red/netlink, DRM/input, proceso/exec/rlimit, montajes, consola, poll/
  select, SysV IPC y klog). La feature `kernel-adapter` (default del crate)
  añade `kernel-core` y `kernel-services` (`pub use kernel_services`) y
  compila   `dispatch/`, `signal_frame.rs`, `security_uapi/`, `linux_views/` y el
  motor seccomp; `--no-default-features` deja el contrato standalone (50 tests)
  y con adaptador suma 880 tests (60 contrato + 820 adaptador).
  `dispatch::install_kernel_hooks()` y `linux_views::install()` registran hooks
  y vistas; `linux_entry.rs` instala layout Linux/`LINUX_FMASK=0x257fd5`/hook
  int80/`AllowUser` (incluida la política W^X de VMA de servicios, instalada
  desde `dispatch/process/exec/mod.rs`). Incluye manifiesto `abi-linux.toml`
  (`contract_tests=60`, `adapter_tests=820`, `signed=false`) y `PKGBUILD` de
  `kavrion-abi-linux`.
- **`abi-native` (`repos/abi-native`)** es la personalidad KNA-1 default (3 tests):
  `NativePersonality` con descriptor `AbiDescriptor::NATIVE` (`id=NATIVE`,
  nombre `"kna-1"`, capacidades `NATIVE|HANDLE_TRANSFER|COEXISTENT`) y
  `error_value = KvError::as_status()`.
- **Registro y enrutado en `repos/kernel/src/abi.rs`:** tabla estática sin
  locks ni allocations con `NATIVE_PERSONALITY` siempre y `LINUX_PERSONALITY`
  solo bajo `#[cfg(feature = "abi-linux")]`; la Linux apunta a
  `abi_linux::dispatch::dispatch`. Cada tarea lleva su `AbiId` en
  `Process.abi_id` (herencia en `fork`/`clone`; `current_abi_id` cacheado en
  `CURRENT_ABI` por `publish_current_abi`/`set_current_abi_id`) y
  `dispatch_for`/`dispatch_current` enrutan por personalidad (match directo
  `NATIVE`/`LINUX` sin trait object); `init.rs` instala
  `crate::abi::dispatch_current` como handler de syscall de `kernel-core` y
  `set_result_encoder(crate::abi::encode_result)` para traducir estados
  neutrales a `-errno` solo en `AbiId::LINUX` con feature `abi-linux`.
  `init.rs` llama en compat a `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()`; en nativo instala
  `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`.
- **Dispatcher nativo KNA-1:** implementa `VERSION`, `TASK_SELF`, `YIELD`,
  `EXIT`, `CONSOLE_WRITE`, `TIME_MONOTONIC/REALTIME`, handles
  (`HANDLE_CLOSE/DUP/INFO`), canales (`CHANNEL_*`), `EVENT_WAIT`, VM
  (`VM_CREATE/MAP/UNMAP/PROTECT` con `VmProtection::validate`/W^X estricto y
  mappings exactos), FS por handles (`FS_OPEN/READ/WRITE/STAT/READDIR` sobre
  FDs internos de servicios nunca expuestos) y timers (`TIMER_CREATE/SET`,
  expiración en `EVENT_WAIT`). `TASK_SPAWN` sigue reservado y devuelve
  `KvError::NotSupported`: falta un loader nativo validado y bootstrap de
  handles; nunca cae a numeración Linux. Los punteros se validan con
  `kernel_services::user_mem`.
- **Matriz native-only / compat:** las features de `kernel` son
  `default = ["abi-native"]`, `abi-native = []`, `abi-linux = ["dep:abi-linux"]`
  y `uefi = ["dep:uefi", "dep:free-list-alloc"]`. El build por defecto es
  native-only: `cargo tree -p kernel` no incluye `abi-linux`; sin la feature,
  `init.rs` ejecuta `crate::native::run(console)` (banner `X (Kavrion): KNA-1
  native init`, info KNA 1.0 y consola de línea `help/version/info/echo` sobre
  `console_io`, en contexto kernel) y el default de tareas en
  `kernel-services` es `AbiId::NATIVE`. El perfil Arch-compat activa la feature
  `abi-linux` (`cargo xtask uefi` compila con `--features uefi,abi-linux`); en
  `init.rs`, el bloque `#[cfg(feature = "abi-linux")]` inicializa procesos,
  llama `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()`,
  `abi_linux::linux_views::install()`, fija PID 1 a `AbiId::LINUX` y entra en
  ring 3 con el userland Linux/Arch. `repos/user` (`kernel-user`, 22 tests) es
  userland nativo KNA-1 sobre `kavrion-abi`; el runtime Linux vive en
  `abi_linux::user_runtime`.
- **Deuda restante honesta:** modelo POSIX de proceso en services
  (`process/{session,tty,fork}.rs`), DAC chmod/chown en `vfs/permissions.rs`,
  nombres de opciones tmpfs en `fd/mount.rs`, rutas/sysfs DRM, `ping_group_range`
  en `net/icmp_socket.rs`, comentarios `CLONE_NEWUTS` y catálogo de nodos Linux
  solo de test en `vfs/state/test_support.rs` (producción vacía); `TASK_SPAWN`,
  transferencia de handles IPC, VM shared/reserve/guard/parcial y timers con
  wait-queue pendientes de servicios nativos; `abi-linux.toml` `signed=false`;
  reloj/timers KNA con polling/yield; `kavrion-abi` conserva `Timespec`,
  escalares y `CLOCK_*`. `repos/core/src/policy.rs` usa
  `WriteExecutePolicy::Strict` por defecto y `AllowUser` solo lo instala
  `abi-linux/src/linux_entry.rs`; `kernel-net` conserva el modelo neutral
  (`kernel_net::network`/`netlink::route` sin wire ni `network/convert.rs`, con
  traducción rtnetlink en `abi-linux/src/dispatch/net/netlink/route/linux.rs`);
  los fallbacks `fs/src/sysfs/fallback.rs` y `fs/src/devfs/catalog.rs` son
  neutrales vacíos y las vistas Linux (`/proc`, `/sys`, cgroup2, `/dev`,
  `/dev/pts`, `/dev/kmsg`) viven en `abi-linux/src/linux_views/`. El ELF64 se
  parsea en `abi-linux/src/dispatch/process/exec/linux_elf.rs` (sin wrapper
  `plan_main(&Elf64Header)`/`image_info_from_elf` en producción; queda
  `dynamic::plan_main_image(&ImageInfo)`), la tabla CFS y nice/prioridad en
  `abi-linux/src/dispatch/process/priority.rs`, las transiciones de
  credenciales en `abi-linux/src/dispatch/cred.rs`, master/auth DRM en
  `abi-linux/src/dispatch/io/drm/master.rs`, el keymap en
  `services/src/console/keymap.rs` y los fixtures Linux en
  `repos/tests/userland/linux/` con `build.sh` gateado (por defecto rc=2). El
  userland/servicios KNA-1 completos, el userland ring3 nativo y
  ARM/microkernel son trabajo posterior.

## Flujo de arranque

`kernel_main` valida el `BootInfo`, inicializa GDT/TSS/IDT y la entrada de
syscalls (`crate::abi::dispatch_current`), dibuja el framebuffer, inicializa
frame allocator/initramfs/espacios con `kernel_services::init::with_frames`,
construye page tables con permisos por sección PE (`.text` RX, `.data/.bss` RW),
stack/framebuffer RW, direct map, parsea FADT/MADT/MCFG y el inventario
ACPI/DMAR (`AcpiTables` + `Dmar`), activa CR3, inicializa el LAPIC/timer, monta
el tmpfs raíz, inicializa virtio-blk, registra `vda`/`vdaN` y `sr0`, monta
ext4/9p/overlay, inicializa virtio-rng, prueba virtio-net/e1000e, publica la
pila de red si hay NIC, registra DRM/input y RTC, y después bifurca por feature:

- **Con `#[cfg(feature = "abi-linux")]` (perfil Arch-compat):** inicializa la
  tabla de procesos con `kernel_services::process::init`, instala layout/hooks/
  vistas con `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()` (esta última fija la identidad de
  `/proc`), fija PID 1 a `AbiId::LINUX` y entra en ring 3 con el userland
  Linux/Arch (systemd, initramfs oficial).
- **Sin `abi-linux` (native-only, default):** ejecuta
  `crate::native::run(console)`, que imprime `kernel: abi=native`, el banner
  `X (Kavrion): KNA-1 native init`, versión KNA 1.0 y atiende la consola de
  línea `help`/`version`/`info`/`echo` en contexto kernel. El userland KNA-1
  ring 3 completo queda como trabajo posterior.

Antes de la primera sonda de driver, `kma` usa `KmaManager` (KMA-M0..M3) para
cargar, inicializar y descargar los módulos de demostración con firma Ed25519
verificada, imports y rechazo de manipulado. La DNS activa se escribe en
`/etc/resolv.conf`; el initramfs (`init.c` de `repos/packaging`) copia
`/etc/resolv.conf` a `/mnt/etc/resolv.conf` y construye `argv` con terminador
NULL (el defecto anterior causaba `execve` rc=-14).

## KMA-M0..M3 en el arranque

El crate embebe `repos/libs/kma/fixtures/demo.kmod`,
`demo-imports.kmod` y `demo-bad.kmod`, y usa `KmaManager` justo después de
activar CR3 y aparcar las APs, antes de virtio-blk. `kernel_core::kma` parsea
con `repos/libs/kma`, exige ABI 1.0 y `vermagic = 0x4b4d4130`, verifica
firma Ed25519/keyring/revocación, planifica `.text`/`.rodata`/`.data`/`.bss`/
`.kma.meta` con W^X en un slot PML4 288, aplica las relocaciones locales y
mapea la imagen. El demo se carga, inicializa (`0x4b4d41`), se referencia para
comprobar `Busy`, se libera y se descarga con `exit`/teardown;
`demo-imports.kmod` valida imports/exports y `demo-bad.kmod` se rechaza antes
de mapear (`kernel: kma tampered=rejected`). No hay descarga en caliente SMP
real ni exposición de stats por `/proc`/sysfs.

Logs: `kernel: kma loaded name=kma-demo relocs=3`, `kernel: kma
init=0x4b4d41`, `kernel: kma exit=ok`, `kernel: kma unload ok`; un fallo emite
`kernel: kma error <motivo>` y el arranque continúa. Contrato completo en
[`repos/core/docs/tecnica/06-kma-m3.md`](../../core/docs/tecnica/06-kma-m3.md);
smoke en `repos/tests/qemu/kma-smoke.py`.

## Entrada y cobertura de syscalls

La entrada nativa `syscall` con retorno por `iretq` está activa (`EFER.SCE`,
`STAR`, `LSTAR`, `FMASK` y área GS) y `int 0x80` se mantiene como puente
mínimo neutral: `set_int80_hook`/`clear_int80_hook` (`Int80Hook = fn(&mut
InterruptFrame)`) delegan en la personalidad y, sin hook ni handler, devuelven
`KernelError::NotSupported.as_status()`. Ambas llaman a `abi::dispatch_current`,
que enruta por el `AbiId` cacheado en `CURRENT_ABI` y comparte el frame canónico
`InterruptFrame` de 22 palabras. La tabla siguiente describe la personalidad Linux (`AbiId::LINUX`),
disponible solo cuando `kernel` se compila con la feature `abi-linux`: el
dispatcher vive en `repos/abi-linux/src/dispatch/` (más de 130 archivos `.rs`) y se enlaza a
través de `LinuxPersonality` en `src/abi.rs`. En el build native-only por
defecto, las tareas usan `AbiId::NATIVE` y el dispatcher nativo KNA-1 (`VERSION`,
`TASK_SELF`, `YIELD`, `EXIT`; resto `KvError::NotSupported`), sin numeración
Linux. Implementadas en el perfil compat: `read`
(0, consola, fichero o pipe; un pipe vacío con writers bloquea con
`Pending::PipeRead`), `write` (1, consola, fichero o pipe; un pipe lleno bloquea
con `Pending::PipeWrite`, y sin readers devuelve `-EPIPE` y encola `SIGPIPE`),
`pipe`/`pipe2` (22/293, buffer de 4 KiB y extremos read/write en los dos fds
libres más bajos), `readv`/`writev` (19/20, `struct iovec` Linux de 16 bytes,
hasta 1024 entradas, consola o VFS; sobre pipes no bloquean), `ioctl` (16,
consola, `/dev/tty` y PTY: termios y termios2, winsize, `TIOCGPGRP`/
`TIOCSPGRP`, `TIOCSCTTY`/`TIOCNOTTY` y `SIGWINCH`),
`fcntl` (72, flags, `F_DUPFD*` y `O_NONBLOCK` en pipes, PTY, eventfd, sockets, consola y ficheros), `flock` (73,
`LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB`, owner por open-file-description y
bloqueo con `Pending::Flock`), `dup`/`dup2`/`dup3`
(32/33/292), `eventfd`/`eventfd2` (284/290, contador de 8 bytes con
`EFD_SEMAPHORE`/`EFD_NONBLOCK`/`EFD_CLOEXEC`, `Pending::EventfdRead` y
readiness en `poll`/`epoll`), `poll`/`ppoll` (7/271) y
`epoll_create`/`epoll_create1`/`epoll_ctl`/`epoll_wait`/`epoll_pwait`
(213/291/233/232/281) con readiness de consola, ficheros, pipes, PTY, eventfd
y sockets, bloqueo con
`Pending::Poll`/`Pending::Epoll`, deadline por tick y `-EINTR` por señal,
`open`/`openat` (`AT_FDCWD` o un `dirfd` de directorio real, con rutas
absolutas o relativas al cwd), `close` (incluye 0..=2),
`unlink`/`unlinkat` (87/263, VFS; `AT_REMOVEDIR` usa `rmdir`), `mkdir`/`mkdirat`/`rmdir`
(83/258/84, `mkdir("/")` devuelve `-EEXIST`), `mknod`/`mknodat` (133/259,
ficheros regulares y FIFOs), `readlink`/`readlinkat` (89/267),
`symlink`/`symlinkat` (88/266), `link`/`linkat` (86/265), `rename`/`renameat`
(82/264), `chmod`/`fchmod`/`fchmodat` (90/91/268), `chown`/`lchown`/`fchown`/
`fchownat` (92/94/93/260), `utimensat` (280, incluida la forma `futimens`
`utimensat(fd, NULL, times, 0)`) y las doce syscalls de xattrs
(188-199, tmpfs `user.*` y overlay con copy-up); las variantes `*at` resuelven
una ruta relativa contra el `dirfd` abierto (una ruta absoluta lo ignora), con
`-EBADF` si el descriptor está cerrado y `-ENOTDIR` si no es un directorio. `lseek`,
`getdents`/`getdents64` (78/217), `statx` (332), `fork` (57), `vfork` (58) y el subconjunto de `clone` (56) que se
comporta como fork, `wait4` (61), `execve` (59), `exit`/`exit_group` (zombie y
cambio de tarea), `getpid`/`gettid` (PID actual), `getppid` (PPID actual),
`getuid`/`geteuid`/`getgid`/`getegid` (0), `capget`/`capset` (125/126,
capability sets v1/v2/v3), `uname` (63), `prctl` (157, capabilities, securebits y
no-ops), `arch_prctl` (158, FS base), `sysinfo` (99), `getrusage` (98, `struct rusage` de
144 bytes con `ru_utime`/`ru_stime` de `RUSAGE_SELF`/`RUSAGE_THREAD` y ceros para
`RUSAGE_CHILDREN`), `syslog` (103, `READ`/`READ_ALL`/`READ_CLEAR`/`SIZE_UNREAD`/
`SIZE_BUFFER`/`CLEAR`/`CONSOLE_*` sobre el ring del kernel), `sched_get_priority_max`/
`sched_get_priority_min` (146/147), `set_tid_address` (218),
`set_robust_list`/`get_robust_list` (273/274),
`futex` (202, `WAIT`/`WAKE`, bitsets privados y `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`), `getrandom` (318, acepta
`GRND_NONBLOCK`/`GRND_RANDOM`/`GRND_INSECURE`),
`brk` (12), `mmap` (9, anónimo y file-backed con `MAP_PRIVATE` o `MAP_SHARED`
RO/RW en inodos `shared_writable`), `munmap` (11), `mprotect` (10) y `msync`
(26) reales en la región alta,
`stat`/`lstat`/`fstat`/`newfstatat` y `access`/`faccessat`
(metadatos VFS, rutas relativas al cwd), `getcwd` (79), `chdir` (80),
`umask` (95), `rt_sigaction` (13, acciones por proceso para señales 1..=64),
`rt_sigprocmask` (14), `rt_sigpending` (127), `rt_sigsuspend` (130, bloquea el
proceso hasta una señal entregable), `rt_sigreturn` (15), `kill` (62) y
`tgkill` (234) con pending por proceso y entrega real,
`getpgid`/`getpgrp`/`setpgid`/`setsid`/`getsid` (121/111/109/112/124, con
`pgid`/`sid` por proceso y grupos reales),
`clock_gettime`/`clock_getres`/`gettimeofday`/`time` (reloj monótono calibrado
y epoch RTC),
`nanosleep`/`clock_nanosleep` (bloqueo real por deadline con `Pending::Poll`
vacío, `TIMER_ABSTIME` y `EINTR` con restante), `timer_create`/`timer_settime`/
`timer_gettime`/`timer_getoverrun`/`timer_delete` (222-226, POSIX timers con
`SIGEV_SIGNAL`/`SIGEV_NONE`/`SIGEV_THREAD_ID`), `ioperm` (173, `EPERM` sin
bitmap de E/S) y `get_mempolicy` (239, política por defecto de un nodo),
`sendfile` (40, descriptor a descriptor, 1 MiB por llamada),
`fsync`/`fdatasync` (74/75, validan el fd y devuelven 0 porque el VFS escribe
de forma síncrona),
`socket`/`socketpair`/`connect`/`accept`/`accept4`/`sendto`/`recvfrom`/
`sendmsg`/`sendmmsg`/`recvmsg`/`shutdown`/`bind`/`listen`/`getsockname`/`getpeername`/
`setsockopt`/`getsockopt` (41-55 y 307, `AF_INET` `SOCK_DGRAM`/`SOCK_STREAM`,
`AF_UNIX` y `AF_NETLINK`; `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e
`IPPROTO_TCP`/`IPPROTO_UDP` en `socket`; `listen`/`accept`/`accept4` pasivos
sobre `kernel-net`; `sendmsg`/`sendmmsg`/`recvmsg` cableados en `syscall/mod.rs`
para todas las familias: `sockaddr_un` pathname acepta también nombres sin NUL
final, `sendmsg` de stream grande escribe parcialmente según la capacidad del
canal (sin tope de 256 KiB), `sendmmsg` recorre `mmsghdr` y escribe `msg_len`,
`sendmsg` AF_UNIX acepta `sockaddr_un` o el peer conectado y `SCM_RIGHTS`, y
`recvmsg` entrega `SCM_CREDENTIALS` bajo `SO_PASSCRED`,
`SCM_RIGHTS` (mismo `FdObject` compartido también cross-slot) con
`MSG_CMSG_CLOEXEC`/cierre de no entregados y cmsgs de timestamp; netlink cubre `ROUTE`/`KOBJECT_UEVENT`/`GENERIC` mínimo con grupos, rutas/vecinos, dumps con ACK/DONE (el ACK devuelve el `nlmsg_pid` del emisor), mutaciones, multicast, snapshot al grupo 1 con `IFINDEX`, hook de `/sys/.../uevent` y tolerancia al padding de ceros de iproute2; el provider de `ROUTE` describe la NIC activa (`lo` ifindex 1, `eth0` ifindex 2) y Ethernet físico ya no publica `IFLA_INFO_KIND=ether`; `SOL_NETLINK` ADD/DROP/LIST y booleanas (`PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`); `SO_RCVBUF`/`SO_SNDBUF` se duplican
con topes, `*BUFFORCE` exige `CAP_NET_ADMIN`, `SO_PASSPIDFD` se almacena y
`SO_ATTACH_FILTER`/`SO_DETACH_FILTER` se validan como no-op; `socketpair` crea
pares `AF_UNIX`), `getsockopt` (55, `SOL_SOCKET`: `SO_ERROR`, `SO_TYPE`,
`SO_DOMAIN`, `SO_PROTOCOL`, buffers duplicados, `SO_PEERCRED` y
`SO_PEERGROUPS` en `AF_UNIX`, `SOCK_DGRAM`/`SOCK_RAW` con `IPPROTO_ICMP`,
opciones guardadas y timestamps; `SOL_NETLINK`: `NETLINK_LIST_MEMBERSHIPS` y booleanas),
`mount`/`umount2` (165/166, `proc`/`tmpfs`/`devtmpfs`/`sysfs`, namespace de
montaje por proceso con `unshare`/`setns`), la API nueva de montaje
(`fsopen`/`fsconfig`/`fsmount`/`move_mount`, `open_tree` y `mount_setattr`;
`fsopen` acepta `tmpfs`/`proc`/`sysfs` y `fspick` devuelve `-EOPNOTSUPP`), `seccomp` (317) y
`sched_yield` (carga un quantum de `vruntime` y el hook de salida planifica);
el resto devuelve `-ENOSYS` y registra
`kernel: enosys <nr>` una sola vez por número (bitset estático de 512 números;
los `nr >= 512` se registran sin deduplicar). Es un diagnóstico permanente: no
cambia el valor de retorno.

## Syscalls

| Syscall | nr | Comportamiento |
|---|---|---|
| `read` | 0 | lee del objeto del fd: consola si tiene `read`, fichero VFS con su offset, extremo de lectura de pipe, eventfd (8 bytes LE) o socket; en un pipe vacío con writers bloquea con `Pending::PipeRead`, con `O_NONBLOCK` devuelve `-EAGAIN` y sin writers devuelve 0 (EOF); un eventfd con contador cero bloquea con `Pending::EventfdRead` o devuelve `-EAGAIN` con `EFD_NONBLOCK`; un socket sin datos bloquea con `Pending::NetRead` o devuelve `-EAGAIN` si es no bloqueante (TCP devuelve 0 tras FIN/RST); `-EBADF` si el fd está cerrado o no es legible |
| `write` | 1 | escribe en el objeto del fd: consola si tiene `write`, fichero VFS con su offset, extremo de escritura de pipe, eventfd (suma 8 bytes LE) o socket; un pipe lleno bloquea con `Pending::PipeWrite` o devuelve `-EAGAIN` con `O_NONBLOCK`; sin readers devuelve `-EPIPE` y encola `SIGPIPE`; un eventfd que desborda `u64::MAX - 1` devuelve `-EAGAIN`; en TCP acepta como mucho un MSS y en UDP no bloquea; admite escritura parcial; `-EBADF` si está cerrado o no es escribible |
| `pipe`/`pipe2` | 22/293 | crea un pipe anónimo de 4 KiB (`VecDeque`), instala el extremo de lectura y luego el de escritura en los dos fds libres más bajos; `pipe2` solo acepta `O_CLOEXEC` (0o2000000) y `O_NONBLOCK` (0o4000), otro flag `-EINVAL`; valida el buffer de dos `i32` LE (`-EFAULT`) antes de instalar; devuelve 0. `dup`/`fork` comparten los `Arc` de cada extremo y los contadores bajan al cerrar el último |
| `dup` | 32 | duplica `old` en el menor fd libre; comparte objeto y offset (o extremo de pipe); `-EBADF`/`-EMFILE` |
| `dup2` | 33 | redirige `new` a `old`, cierra el destino; `old == new` es no-op; `-EBADF` |
| `dup3` | 292 | como `dup2`; solo acepta `O_CLOEXEC`, `old == new` `-EINVAL`, resto de flags `-EINVAL` |
| `eventfd`/`eventfd2` | 284/290 | crea un contador de 64 bits compartido por `dup`/`fork`; `eventfd2` acepta `EFD_SEMAPHORE` (1), `EFD_NONBLOCK` (0o4000) y `EFD_CLOEXEC` (0o2000000), otro bit `-EINVAL`; `read`/`write` usan exactamente 8 bytes LE (buffers menores `-EINVAL`, mayores solo transfieren 8); una lectura normal drena el contador y `EFD_SEMAPHORE` consume 1; contador cero bloquea con `Pending::EventfdRead` o `-EAGAIN` con `EFD_NONBLOCK`; un write que supere `u64::MAX - 1` da `-EAGAIN`; `poll`/`epoll` informan `POLLIN` con contador no cero y `POLLOUT` mientras no esté lleno |
| `ioctl` | 16 | consola, nodos devtmpfs `console`/`tty` y PTY: `TIOCGWINSZ`/`TIOCSWINSZ` (winsize real; un cambio emite `SIGWINCH` al pgrp de primer plano), `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` de 60 bytes, `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2` de 44 bytes, `TCFLSH` (selectores 0/1/2; no-op en consola, vacía colas en PTY), `TIOCGPGRP`/`TIOCSPGRP` (`i32`; en PTY se valida que el pgrp pertenezca a la sesión), `TIOCGSID` (sesión del terminal), `TIOCSCTTY`/`TIOCNOTTY` (terminal de control por sesión; en consola admite líder o `arg == 1` con `CAP_SYS_ADMIN`), `TIOCVHANGUP` no-op, `TIOCGPTN`/`TIOCSPTLCK` en el maestro; fichero normal `-ENOTTY`; fd cerrado `-EBADF`; puntero inválido `-EFAULT` |
| `readv` | 19 | iovec Linux de 16 bytes, máximo 1024; en sockets lee un mensaje contiguo y lo reparte entre los iovecs (sin partir datagramas); en el resto valida buffers y usa `fd_read`; `-EINVAL`/`-EFAULT`/`-EBADF` |
| `writev` | 20 | iovec Linux de 16 bytes, máximo 1024; en `AF_UNIX` datagram/seqpacket reúne los iovecs en un solo mensaje y en streams devuelve escritura parcial; en el resto usa `fd_write`; `-EINVAL`/`-EFAULT`/`-EBADF`/`-EMSGSIZE` |
| `quotactl_fd` | 443 | valida fd (`EBADF`) y tipo de cuota (`EINVAL`); sin soporte de cuotas en el filesystem devuelve `-ENOSYS` sin tocar `addr` |
| `pwrite64` | 18 | escritura posicional en fichero regular con `fd_pwrite`: no mueve el cursor, extiende con ceros si pasa de EOF, offset negativo `-EINVAL`; fd de solo lectura `-EBADF`, consola/pipe/socket `-ESPIPE` |
| `preadv`/`pwritev` | 295/296 | variantes posicionales de `readv`/`writev`: el offset completo de 64 bits llega en el cuarto argumento x86_64; validan fd, offset e iovecs antes de transferir, avanzan el offset por iovec y no mueven el cursor; mismo corte en transferencia corta |
| `open` | 2 | `openat(AT_FDCWD, ...)`; `openat`/`openat2` y `creat` (85, `open(O_CREAT\|O_WRONLY\|O_TRUNC, mode)`) aplican el `umask` del proceso al modo de creación (`mode & 0o7777 & !umask`) antes de llamar al VFS |
| `close` | 3 | cierra cualquier fd abierto, incluidos 0..=2; un fd ya cerrado o fuera de `0..FD_MAX` da `-EBADF` |
| `unlink` | 87 | resuelve la ruta contra el cwd y llama a `vfs::unlink`; ext4 devuelve `-EROFS`; en overlay crea el whiteout si la entrada solo existe en lower |
| `unlinkat` | 263 | `AT_FDCWD` o un `dirfd` de directorio real; una ruta absoluta ignora el descriptor; `AT_REMOVEDIR` (0x200) llama a `rmdir`, el resto a `unlink`; flags desconocidos `-EINVAL`; fd cerrado `-EBADF`, descriptor no directorio `-ENOTDIR`; `-EFAULT`/`-ENOENT`/`-ENOTEMPTY` |
| `mkdir`/`mkdirat` | 83/258 | crea un directorio con `mode & 0o7777 & !umask` (el `umask` del proceso se aplica a los bits rwx; setuid/setgid/sticky pasan); resuelve `AT_FDCWD` o un `dirfd` de directorio real (una ruta absoluta ignora el descriptor); un montaje `RDONLY` devuelve `-EROFS`; ruta existente `-EEXIST`, padre inexistente `-ENOENT`, padre no directorio `-ENOTDIR`; `mkdir("/")` devuelve `-EEXIST` para que `mkdir -p /` de busybox funcione |
| `mknod`/`mknodat` | 133/259 | crea un inodo con el tipo de `mode` y permisos `mode & 07777` enmascarados por el `umask` del proceso (los bits `S_IF*` y especiales se conservan): `S_IFREG` produce un fichero regular vacío y `S_IFIFO` una FIFO con nombre; `S_IFCHR`/`S_IFBLK`/`S_IFSOCK` devuelven `-EOPNOTSUPP` y un tipo desconocido `-EINVAL`; `dev` se propaga al driver pero tmpfs lo ignora; solo tmpfs lo implementa (overlay `-ENOSYS`, ext4 `-EROFS` por `RDONLY`); el padre debe existir y estar en un montaje escribible (`-EROFS`), ruta existente `-EEXIST`, padre no directorio `-ENOTDIR`; `mknodat` acepta `AT_FDCWD` o un `dirfd` real (una ruta absoluta lo ignora, `-EBADF`/`-ENOTDIR`) |
| `rmdir` | 84 | elimina un directorio vacío vía `vfs::rmdir`; directorio no vacío `-ENOTEMPTY`, fichero `-ENOTDIR`; en ext4 devuelve `-EROFS`; `/` `-EINVAL`; no pasa por el guard `RDONLY` del VFS |
| `readlink`/`readlinkat` | 89/267 | lee el payload del inodo symlink sin NUL y devuelve los bytes copiados (mínimo entre payload y `buf`); `bufsize == 0` `-EINVAL`; inodo no symlink `-EINVAL`; `AT_FDCWD` o `dirfd` de directorio real; una ruta absoluta ignora el descriptor; fd cerrado `-EBADF`, no directorio `-ENOTDIR` |
| `symlink`/`symlinkat` | 88/266 | crea un symlink con el target copiado tal cual; target vacío, con NUL o mayor que `MAX_PATH_LEN` `-EINVAL`; nombre existente `-EEXIST`; tmpfs y overlay lo implementan (overlay escribe en upper y retira el whiteout); ext4 `-EROFS`; un montaje `RDONLY` se corta en el VFS con `-EROFS`; `symlinkat` acepta `dirfd` real |
| `link`/`linkat` | 86/265 | crea un hard link a un inodo existente; directorios `-EPERM`; tmpfs incrementa `nlink` y revierte la entrada si falla; `AT_SYMLINK_FOLLOW` se acepta pero no se sigue ningún symlink; otro flag `-EINVAL`; `linkat` acepta `dirfd` reales en ambos lados; tmpfs y overlay (el overlay materializa el target con copy-up; los alias lower que nunca se copiaron no se unifican); ext4 `-EROFS`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `rename`/`renameat` | 82/264 | rename con `take_child`/`put_child`: mismo path o dos enlaces al mismo inodo son no-op, el destino no directorio se `unlink`a y el directorio vacío se `rmdir`a; el origen se restaura si falla la inserción; `renameat` acepta `dirfd` reales; sin ciclos ni validación completa de tipos; tmpfs y overlay de ficheros (el overlay hace copy-up del origen lower-only y deja whiteout del nombre anterior); el rename de directorios en overlay devuelve `-EXDEV`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `chmod`/`fchmod`/`fchmodat` | 90/91/268 | cambia los bits `mode & 0o7777` conservando el tipo; exige ser owner o `CAP_FOWNER` (`-EPERM`); ruta en montaje `RDONLY` `-EROFS`; `fchmodat` acepta `dirfd` real y una ruta absoluta ignora el descriptor; overlay hace copy-up del fichero, symlink o directorio; `fchmod` opera sobre el inodo del fd y no pasa por el guard de montaje |
| `fchmodat2` | 452 | `(dirfd, path, mode, flags)`: acepta `AT_EMPTY_PATH` (0x1000) para cambiar el modo del fd indicado por `dirfd` y `AT_SYMLINK_NOFOLLOW` (0x100); otros flags `-EINVAL`; la mutación depende de `Inode::set_mode` (tmpfs, overlay y ext4 con override en memoria lo implementan; ext4 RO devuelve `-EROFS`) |
| `chown`/`lchown`/`fchown`/`fchownat` | 92/94/93/260 | fija uid/gid; `-1` (`u32::MAX`) deja el campo intacto; `lchown` no sigue el enlace final y `fchown` usa el inodo del fd; `fchownat` acepta `AT_SYMLINK_NOFOLLOW` y `dirfd` real; overlay hace copy-up con los mismos metadatos; sin comprobación de privilegios; ruta en montaje `RDONLY` `-EROFS`, `fchown` va directo al inodo |
| `utimensat` | 280 | fija `atime`/`mtime` desde dos `Timespec`; `UTIME_OMIT` deja el campo y `times == NULL` guarda `{0,0}`; en la forma de ruta `UTIME_NOW` también se guarda como `{0,0}` en esta fase, mientras que `utimensat(fd, NULL, times, 0)` (`futimens`) aplica los tiempos explícitos al inodo abierto; los tiempos explícitos se copian sin validar `tv_nsec`; solo `AT_SYMLINK_NOFOLLOW`; en la forma de ruta, `dirfd` real y ruta absoluta ignora el descriptor; overlay hace copy-up preservando el campo omitido; ruta en montaje `RDONLY` `-EROFS`; sin `AT_EMPTY_PATH` |
| `setxattr`…`fremovexattr` | 188-199 | xattrs de inodo; las variantes `l*` no siguen el symlink final y `f*` usan el inodo del fd; nombres vacíos `-EINVAL` y mayores que `xattr::NAME_MAX` (255) `-ERANGE`; valor o lista por encima de 64 KiB `-E2BIG`; `XATTR_CREATE`/`XATTR_REPLACE` (ambos o desconocidos `-EINVAL`); `size == 0` consulta la longitud, buffer corto `-ERANGE` y puntero inválido `-EFAULT`; atributo ausente `-ENODATA`; tmpfs (`user.*`, presupuesto de 64 KiB por inodo) y overlay (get/list del backing efectivo; set/remove con copy-up y copia de los xattrs lower en ficheros y symlinks); ext4/cpio/devfs/procfs/sysfs `-EOPNOTSUPP`; `set*`/`remove*` de ruta en montaje `RDONLY` `-EROFS` |
| `stat`/`lstat` | 4/6 | resuelve contra el cwd y escribe `struct stat`; `stat` sigue el symlink final y `lstat` no (los intermedios se siguen en ambos); ruta vacía `-EINVAL`, inexistente `-ENOENT`, buffer inválido `-EFAULT` |
| `fstat` | 5 | consola/PTY: caracter ficticio `S_IFCHR\|0o620` (ino `fd+1` o número de par, tamaño 0, metadata por defecto); pipe/epoll y FIFO abierta: FIFO `S_IFIFO\|0o600` (tamaño 0); fichero: inodo del descriptor con uid/gid/nlink/timestamps reales en tmpfs y overlay; fd cerrado `-EBADF` |
| `access` | 21 | comprueba existencia y DAC POSIX (R/W/X con root/capabilities) de la ruta contra el cwd; `mode` se aplica con las credenciales del proceso |
| `newfstatat` | 262 | `AT_FDCWD` resuelve contra el cwd; un `dirfd` de directorio real resuelve la ruta relativa contra su ruta absoluta y una ruta absoluta ignora el descriptor; path vacío + `AT_EMPTY_PATH` -> `fstat(dirfd)`; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; `AT_SYMLINK_NOFOLLOW` usa `lstat_path` |
| `statx` | 332 | misma resolución que `newfstatat`; escribe 256 bytes con `stx_mask = STATX_BASIC_STATS` (0x7ff), `stx_blksize = 4096`, `stx_nlink`/`stx_uid`/`stx_gid`/timestamps desde el inodo (tmpfs y overlay reales; cpio/ext4/devfs/procfs conservan los defaults 0/0/1/cero), modo/ino/tamaño/bloques reales y `stx_dev_*`/`stx_rdev_*` traducidos desde `Metadata::dev`/`rdev` (`encode_linux_dev` de `abi-linux/src/dispatch/fs/meta.rs`). `stx_mnt_id` y los bits `STATX_MNT_ID`/`STATX_MNT_ID_UNIQUE` se rellenan cuando el `mask` los pide; ambos comparten el ID monotónico del `MountPoint` que cubre la ruta. `STATX_ATTR_MOUNT_ROOT` se reporta para el target del montaje. El primer campo de `/proc/self/mountinfo` y el `mnt_id:` de `fdinfo` usan el mismo `MountPoint::id()`. `AT_SYMLINK_NOFOLLOW` se respeta; buffer inválido `-EFAULT` |
| `faccessat` | 269 | como `newfstatat` sin buffer de salida, con `dirfd` real; sin flags, path vacío `-ENOENT` |
| `getcwd` | 79 | copia el cwd absoluto relativo a la raíz lógica del proceso (sin prefijo `chroot`) + NUL; `size < len+1` `-ERANGE`, buffer inválido `-EFAULT`; devuelve la longitud incluido el NUL |
| `chdir` | 80 | resuelve contra el cwd, exige un directorio en el VFS y lo guarda; `-ENOTDIR`, `-ENOENT`, `-EFAULT`, `-ENAMETOOLONG` |
| `fchdir` | 81 | exige un `dirfd` de directorio real: fd cerrado `-EBADF`, no directorio `-ENOTDIR`, objeto interno sin ruta `-EINVAL`; valida que la ruta caiga dentro del `chroot` (`-ENOENT` fuera) y guarda el cwd global canónico |
| `lseek` | 8 | `SET`/`CUR`/`END`; fichero VFS; consola y pipes `-ESPIPE`; posición negativa `-EINVAL` |
| `sendfile` | 40 | `in_fd` y `out_fd` deben estar abiertos; copia en trozos de 4 KiB con `fd_read`/`fd_write`, `count` limitado a 1 MiB; `offset` no nulo lee en esa posición, restaura el cursor y actualiza `*offset`; `-EBADF`/`-EFAULT`/`-EINVAL` |
| `fsync`/`fdatasync` | 74/75 | validan el descriptor con `fd_inode`; un fichero devuelve 0, un fd cerrado `-EBADF` y un descriptor sin inodo (consola, pipe, PTY o socket) `-EINVAL`; no hay flush explícito porque el VFS escribe de forma síncrona y no se envía `Tfsync` al 9p |
| `socket` | 41 | `AF_INET` (2); `SOCK_DGRAM` (2) instala un `UdpSocket` y `SOCK_STREAM` (1) un `TcpSocket` en un `FdObject::Socket`; acepta `SOCK_CLOEXEC` (0o2000000) y `SOCK_NONBLOCK` (0o4000) en `type` y los registra en el descriptor y en el socket (el no-bloqueo se comparte por `dup`/`fork`); `protocol` 0 o el `IPPROTO_TCP`/`IPPROTO_UDP` que corresponda, otro `-EPROTONOSUPPORT`; otra familia `-EAFNOSUPPORT`, otro tipo `-EINVAL`; devuelve el fd |
| `connect` | 42 | `sockaddr_in` de 16 bytes (`sin_family` host, `sin_port`/`sin_addr` red); UDP fija el peer y enlaza un puerto efímero si hace falta; TCP hace apertura activa y drena la pila hasta el handshake con un límite acotado, devolviendo `-EAGAIN`/`-ECONNREFUSED`; longitud corta `-EINVAL`, puntero nulo `-EFAULT`, familia no `AF_INET` `-EAFNOSUPPORT`, fd no socket `-ENOTSOCK` |
| `accept` | 43 | `accept4` con `flags = 0`; exige un listener TCP (`EINVAL` si el socket no llamó a `listen`), extrae una conexión establecida y devuelve el fd; sin conexión registra `Pending::NetAccept` y bloquea hasta el handshake; `sockaddr` nulo se acepta y, si no lo es, exige capacidad `>= 16`; UDP `-EOPNOTSUPP`, fd no socket `-ENOTSOCK` |
| `accept4` | 288 | como `accept`; solo acepta `SOCK_CLOEXEC` (0o2000000) y `SOCK_NONBLOCK` (0o4000), otro bit `-EINVAL`; CLOEXEC se registra en el nuevo fd y NONBLOCK se aplica al descriptor aceptado; el bloqueo o `EAGAIN` del `accept` depende solo de `O_NONBLOCK` del listener (systemd-userwork llama `accept4(..., SOCK_NONBLOCK)` sobre un listener bloqueante) |
| `sendto` | 44 | IPv4/UDP/TCP igual que antes; netlink acepta `sockaddr_nl` (nulo = kernel), unicast por `nl_pid` y multicast por `nl_groups` (1/2/3 en uevent), `-ECONNREFUSED`/`-EAGAIN`/`-EPERM` sin `CAP_NET_ADMIN` salvo kernel; devuelve los bytes enviados |
| `recvfrom` | 45 | IPv4/UDP/TCP: en TCP `MSG_PEEK` copia sin consumir (wget); netlink copia un datagrama (o hace peek con `MSG_PEEK`), escribe `sockaddr_nl` de origen (pid emisor y grupo destino; kernel 0/1), admite `MSG_PEEK|MSG_TRUNC` devolviendo `datagram_len` sin consumir, cola vacía `-EAGAIN`, y valida el buffer antes de leer |
| `sendmsg` | 46 | cableado en `syscall/mod.rs`; recorre iovecs/`msghdr` y control en IPv4, `AF_UNIX` y `AF_NETLINK` (IPv4 TCP devuelve escritura parcial por MSS; IPv4 UDP exige `sockaddr_in` o peer conectado). `AF_UNIX` datagram usa `sockaddr_un` pathname/abstract (con o sin NUL final) o el peer conectado (`ENOENT` pathname ausente, `EDESTADDRREQ` sin destino, `ENOTCONN` stream sin peer, `EPROTOTYPE`/`EINVAL`/`EFAULT`); stream copia solo la capacidad del canal (`UNIX_STREAM_CAPACITY`) y devuelve escritura parcial sin `EMSGSIZE` de 256 KiB, seqpacket/datagram conservan límites y asocia `SCM_RIGHTS` y credenciales del emisor al primer byte. `SCM_CREDENTIALS` explícito se valida contra el emisor y se conserva en datagramas y streams. `SCM_RIGHTS` clona referencias compartidas del `FdObject` del emisor sin slots ocultos ni dependencia de su `RLIMIT_NOFILE` (`EBADF` si no existen; payload vacío/desalineado `-EINVAL`, `SCM_MAX_FD=253`); el receptor las instala respetando su `RLIMIT_NOFILE` y marca `MSG_CTRUNC` si no caben, compartiendo el mismo `FdObject` también entre slots. Netlink valida `sockaddr_nl`, rechaza `SCM_RIGHTS` y aplica `SCM_CREDENTIALS` explícito contra el emisor con límite de 256 KiB |
| `sendmmsg` | 307 | `(fd, msgvec, vlen, flags)`: recorre `struct mmsghdr` (64 bytes; `msghdr` + `msg_len` en offset 56) reutilizando la ruta de `sendmsg`; `vlen` recortado a `UIO_MAXIOV=1024`, escribe `msg_len` por entrada enviada y devuelve la cuenta; error del primer mensaje o lote parcial si falla uno posterior; punteros inválidos `-EFAULT`, flags desconocidos `-EINVAL`, fd inválido `-EBADF` |
| `recvmsg` | 47 | todas las familias: reparte iovecs, escribe nombre de origen (`sockaddr_nl`, `sockaddr_un`/`sockaddr_in`), valida control (`-EINVAL`/`-EFAULT`), entrega `SCM_CREDENTIALS` en netlink/AF_UNIX con `SO_PASSCRED`, `SCM_RIGHTS` en `AF_UNIX` (instala como el mismo `FdObject` compartido, también cross-slot, los fds que caben; aplica `MSG_CMSG_CLOEXEC`, marca `MSG_CTRUNC` y cierra los no entregados), cmsgs de timestamp OLD/NEW y `NETLINK_PKTINFO` con `source_groups` si el socket lo activa; en netlink admite `MSG_PEEK` y `MSG_TRUNC` (devuelve `datagram_len` y no consume), `MSG_TRUNC` para datos truncados; `MSG_PEEK` sigue rechazado en otras familias |
| `shutdown` | 48 | `how` 0 (`SHUT_RD`) es no-op; 1/2 (`SHUT_WR`/`SHUT_RDWR`) envían FIN en TCP y son no-op en UDP; `how > 2` `-EINVAL` |
| `bind` | 49 | IPv4: valida IP/puerto y devuelve `-EADDRNOTAVAIL`/`-EADDRINUSE`; netlink: `nl_pid = 0` autobind, pid duplicado `-EADDRINUSE`, rebind coherente, grupos `KOBJECT_UEVENT` 1/2/3 (otros bits `-EINVAL`) y snapshot al unir el grupo 1 |
| `listen` | 50 | solo TCP; un socket enlazado convierte su reserva de `bind` en listener y uno sin `bind` reserva un puerto efímero; crea el listener pasivo de `kernel-net` con el backlog recortado a `TCP_MAX_BACKLOG` (0/negativo -> 1), repite `listen` como no-op, un socket conectado `-EINVAL`, UDP `-EOPNOTSUPP`, puerto ocupado `-EADDRINUSE` |
| `getsockname` | 51 | escribe `sockaddr_in` local y `addrlen = 16`; en un listener y en una conexión aceptada informa el puerto de escucha; sin puerto devuelve `0.0.0.0:0`; `sockaddr` nulo, `addrlen_ptr` nulo o buffer inválido `-EFAULT`; capacidad `< 16` `-EINVAL` |
| `getpeername` | 52 | escribe el peer fijado por `connect` o el origen de una conexión aceptada; sin peer `-ENOTCONN`; mismos errores de buffer que `getsockname` |
| `getsockopt` | 55 | `SOL_SOCKET` (`SO_ERROR`, `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_RCVBUF`/`SO_SNDBUF` con el valor duplicado guardado, timeouts, `SO_PASSCRED`, `SO_PASSPIDFD`, `SO_PASSRIGHTS`, `SO_ACCEPTCONN`, `SO_PEERCRED` en `AF_UNIX` con `struct ucred` de 12 bytes, `SO_PEERGROUPS`
con array de `gid_t` y timestamps OLD/NEW) y `SOL_NETLINK` (`NETLINK_LIST_MEMBERSHIPS` y booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`); escribe el tamaño exacto y fija `optlen`; nivel/opción desconocidos `-ENOPROTOOPT`, `optlen` corto/inválido `-EINVAL`/`-EFAULT`, fd no socket `-ENOTSOCK` |
| `setsockopt` | 54 | `SOL_SOCKET` (timestamps OLD/NEW, `SO_TIMESTAMPING` de 4/8 bytes, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`, `SO_RCVBUF`/`SO_SNDBUF` con entrada limitada a 4 MiB y almacenamiento `max(2*val, mínimo)` Linux, `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` con `CAP_NET_ADMIN` y sin tope de entrada), `IPPROTO_IP`/`IP_TOS`, `IPPROTO_TCP`/`TCP_NODELAY` y `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP` y booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`); valida tamaños y punteros y devuelve `EPERM` en `*BUFFORCE` sin capacidad |
| `socketpair` | 53 | crea un par `AF_UNIX` conectado `SOCK_STREAM`, `SOCK_DGRAM` o `SOCK_SEQPACKET` con `SOCK_CLOEXEC`/`SOCK_NONBLOCK`; escribe los dos fds en `sv`; dominio/tipo/protocolo inválidos `-EINVAL`/`-EPROTONOSUPPORT`, puntero nulo `-EFAULT` |
| `fallocate` | 285 | ficheros regulares escribibles: `mode=0` extiende con ceros hasta `offset+len`, `FALLOC_FL_KEEP_SIZE=1` no-op validado; otros modos `-EOPNOTSUPP`; argumentos inválidos `-EINVAL`/`-EFBIG`, fd no regular o RO `-EBADF` |
| `mount` | 165 | opera en el namespace de montaje del proceso llamante; `source` nulo -> `""`; `fstype` nulo habilita `MS_BIND`/`MS_REC` (fichero o directorio, tipos coincidentes), `MS_MOVE`, `MS_REMOUNT` (solo flags mutables) y propagación (`MS_SHARED`/`MS_SLAVE`/`MS_PRIVATE`/`MS_UNBINDABLE`, no-op con target existente); sin `fstype` ni operación `-EINVAL`; `data` se copia (máx 4096 bytes) y con `tmpfs` se aplica (`mode=`/`size=`); el perfil Linux inyecta `mode=1777` cuando falta `mode=`; con `fstype`, `target` absoluto y directorio existente, drivers `proc` (fuerza `RDONLY`), `tmpfs`, `devtmpfs`, `devpts`, `sysfs`, `cgroup2`, `overlay` y `ext4` (fuente `/dev/vda1` o `vda1` en el registro de devfs, siempre `RDONLY`; fuente vacía/extra/no registrada `-ENODEV`); otro `fstype` `-ENODEV`; mapea `MS_RDONLY`/`MS_NOSUID`/`MS_NODEV`/`MS_NOEXEC`/`MS_RELATIME`/`MS_NOATIME`/`MS_NODIRATIME`/`MS_SYNCHRONOUS`/`MS_MANDLOCK`; target ya montado se sobremonta (último gana, sin `-EEXIST`) |
| `umount2` | 166 | `MNT_DETACH` elimina el montaje y sus montajes hijos; `MNT_FORCE` se acepta como umount normal y `UMOUNT_NOFOLLOW` como no-op; flags desconocidos `-EINVAL`; `/` `-EBUSY`, target sin montaje `-ENOENT`, umount normal con hijos `-EBUSY` |
| `open_tree` / `fspick` / `mount_setattr` | 428 / 433 / 442 | `open_tree` referencia o clona (`OPEN_TREE_CLONE`, requiere `CAP_SYS_ADMIN`) un árbol de montaje; `mount_setattr` aplica `MOUNT_ATTR_*` por ruta o fd de montaje (rechaza `propagation`/`IDMAP`/`userns_fd`); `fspick` devuelve `-EOPNOTSUPP` honesto |
| `move_mount` | 429 | adjunta un montaje de `fsmount`/`open_tree` (fd + `MOVE_MOUNT_F_EMPTY_PATH=4`) o por ruta a un destino existente y directorio (`-ENOENT`/`-ENOTDIR`); soporta `AT_FDCWD`/dirfd y `MOVE_MOUNT_T_EMPTY_PATH=0x40`; consume el fd (segundo move `-EINVAL`); `MOVE_MOUNT_BENEATH`/flags desconocidos `-EINVAL` |
| `fsopen` | 430 | acepta `"tmpfs"`, `"proc"` y `"sysfs"` (`-ENODEV` para otro `fstype`); `FSOPEN_CLOEXEC=1`; requiere `CAP_SYS_ADMIN`; devuelve un `FdObject::FsContext` |
| `fsconfig` | 431 | enum Linux `SET_FLAG=0`..`CMD_CREATE_EXCL=8`; valida punteros de usuario (`-EFAULT`) y opciones de `tmpfs` (`mode`/`size`/`uid`/`gid`/`nr_inodes`/flags), `proc` o `sysfs` (`hidepid`/`gid`/`subset`/flags); `CMD_CREATE` realiza el superbloque con las opciones aplicadas y `CMD_RECONFIGURE` las reaplica y actualiza flags de los montajes ya creados; tolera 5=create y 6=reconfigure legados |
| `fsmount` | 432 | exige contexto listo; `FSMOUNT_CLOEXEC=1`; valida `MOUNT_ATTR_*` (`RDONLY=1`, `NOSUID=2`, `NODEV=4`, `NOEXEC=8`, atime, `NOSYMFOLLOW`); crea el `FdObject::Mount` sobre la raíz del contexto (tmpfs o proc) en un target interno oculto hasta `move_mount` |
| `unshare` / `setns` | 272 / 308 | namespaces de montaje (`CLONE_NEWNS=0x20000`) y UTS (`CLONE_NEWUTS=0x04000000`); exigen `CAP_SYS_ADMIN`; `unshare` clona el namespace actual del llamante, `setns` lo sustituye por un clon del descriptor `/proc/.../ns/{mnt,uts}` (el `nstype` debe coincidir con el tipo del fd o ser 0); `unshare(0)` devuelve 0 y otros bits o `nstype` no soportados `-EINVAL` |
| `sethostname` / `setdomainname` | 170 / 171 | `(name, len)`: longitud `0..=64`, `len` negativo o mayor que 64 `-EINVAL`, puntero inválido `-EFAULT`, exige `CAP_SYS_ADMIN`; actualiza solo el hostname/domainname del namespace UTS del llamante |
| `settimeofday` | 164 | `(tv, tz)`: valida `timeval` (`tv_sec >= 0`, `tv_usec` en `0..1e6`) y `timezone` (`tz_dsttime == 0`, minutos oeste en ±24 h), exige `CAP_SYS_TIME`; `tz` se ignora; el par nulo es no-op; ajusta el epoch real de segundos (`tv_sec - monotonic_seconds`), por lo que el resto fraccionario sigue al reloj monótono y los tiempos anteriores al origen monótono dan `-EINVAL` |
| `openat2` | 437 | `struct open_how` v0 (24 bytes; tamaños mayores con cola a cero), valida flags/modo Linux y la máscara `RESOLVE_*` 0x3f (bits desconocidos o `RESOLVE_BENEATH|RESOLVE_IN_ROOT` juntos `-EINVAL`); delega en `openat`, con contención/`NO_SYMLINKS` best-effort en el path walker; `mode != 0` sin `O_CREAT`/`O_TMPFILE` o modo > `0o7777` `-EINVAL` |
| `fadvise64` | 221 | valida fd, `advice` 0..=5 y offsets no negativos; no-op para ficheros regulares y directorios; pipes/PTY/sockets/dispositivos de carácter `-ESPIPE`, objetos anónimos `-EINVAL`, fd cerrado `-EBADF` |
| `copy_file_range` | 326 | copia entre ficheros regulares en trozos de 4 KiB vía `pread`/`pwrite`, con offsets explícitos (`loff_t *`, deben ser escribibles y no negativos) o cursores; `flags != 0` `-EINVAL`; fd no regular `-EINVAL`, sin permiso de lectura/escritura `-EBADF`, puntero inválido `-EFAULT`; actualiza cursores/offsets por los bytes transferidos |
| `setxattrat` | 463 | `(dirfd, path, at_flags, name, args, size)` con `struct xattr_args` v0 (`value`, `size`, `flags`; `size >= 16` y cola a cero); acepta `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`; usa el mismo path resuelto y validación `XATTR_CREATE`/`XATTR_REPLACE` que `setxattr` |
| `add_key` / `name_to_handle_at` / `bpf` / `rseq` | 248 / 303 / 321 / 334 | sin subsistema real: validan punteros, longitudes, flags/buffers y devuelven `-EOPNOTSUPP` para peticiones válidas (`add_key`, `name_to_handle_at`, `bpf`, registro `rseq`); el desregistro `rseq` válido devuelve 0; argumentos inválidos devuelven `-EINVAL`/`-EFAULT`/`-E2BIG` sin caer en el log genérico de ENOSYS |
| `seccomp` | 317 | `SET_MODE_STRICT` y `SET_MODE_FILTER` con BPF clásico verificado, acciones `KILL_PROCESS`/`KILL_THREAD`/`TRAP`/`ERRNO`/`LOG`/`ALLOW` y `TSYNC`/`LOG`/`SPEC_ALLOW`/`TSYNC_ESRCH`; exige `no_new_privs` o `CAP_SYS_ADMIN`; `NEW_LISTENER`/notificación de usuario y `GET_NOTIF_SIZES` devuelven `-EOPNOTSUPP` |
| `mremap` | 25 | redimensiona, mueve o duplica un mapeo de la región alta (una única VMA); `MREMAP_MAYMOVE=1`, `MREMAP_FIXED=2` (exige `MAYMOVE` y destino no solapado), `MREMAP_DONTUNMAP=4` (solo anónimo privado, `new_size == old_size`, sin `FIXED`, copia a frames nuevos y conserva el origen sin userfaultfd); crece encoge en sitio o mueve PTE; errores `-EINVAL`/`-EFAULT`/`-ENOMEM` |
| `splice` | 275 | mueve bytes entre `pipe -> fichero`, `fichero -> pipe` y `pipe -> pipe` en trozos de 4 KiB; dos ficheros `-EINVAL`; offsets explícitos solo en ficheros (`-ESPIPE` en pipes); flags `MOVE=1`/`NONBLOCK=2`/`MORE=4`/`GIFT=8` (hints), desconocidos `-EINVAL`; sin `Pending::Splice` un pipe bloqueante sin progreso devuelve `-EAGAIN`; EOF devuelve lo transferido; no hay `tee` |
| `ioprio_set`/`ioprio_get` | 251/252 | `which` `WHO_PROCESS=1`/`WHO_PGRP=2`/`WHO_USER=3` (`who` con signo, `0` = actual); word `class << 13 \| data`: `NONE` (data 0), `BE`/`RT` niveles `0..=7`, `IDLE` ignora data; `RT` sin `CAP_SYS_ADMIN` `-EPERM`; cambiar otro proceso exige `CAP_SYS_NICE` o uid/euid/suid coincidente; clase/selector/word inválido `-EINVAL`, sin objetivo `-ESRCH`; tabla lateral por PID (por defecto 0) heredada por `fork`/`clone_thread` con `inherit_priority` |
| `mmap` | 9 | región alta de 4 GiB con tabla de hasta 65536 VMAs bajo demanda y fusión de adyacentes compatibles; anónimo exige `MAP_PRIVATE\|MAP_ANONYMOUS` y consulta el hook `set_exec_map_policy` para W+X; fichero admite `MAP_PRIVATE` RO/RX/RW con copia privada y `MAP_SHARED` RO/RW cuando el inodo declara `shared_writable` (tmpfs); RO/RX de `CpioFs`/ext4 RO y `MAP_SHARED` de tmpfs comparten páginas del page cache con pin por PTE; `MAP_SHARED` escribible en otros inodos `-EINVAL`; `MAP_FIXED` reemplaza el rango; `len == 0`/offset no alineado o fuera del fichero `-EINVAL`; sin hueco/frames `-ENOMEM` |
| `mprotect` | 10 | valida cobertura y PTEs, materializa `PROT_NONE` y consulta el hook neutral `process::vma::set_exec_map_policy` para W^X (el perfil Linux instala la regla de VMAs anónimas privadas; en nativo el default rechaza W+X; rechaza W^X en fichero/dispositivo con `-EINVAL` sin cambios parciales); un mapeo privado pinned que pasa a RW se privatiza (copia desde el page cache y suelta los pins); un `MAP_SHARED` de tmpfs a RW conserva pin y PTE `SHARED` y marca `shared_dirty`; en otros inodos un `MAP_SHARED` a RW devuelve `-EINVAL`; el rango bajo sigue siendo no-op |
| `munmap` | 11 | desmapea la región alta, libera frames privados, escribe de vuelta las páginas sucias de VMAs `MAP_SHARED` escribibles (tmpfs) antes de soltar los pins, recorta/divide VMAs; el rango bajo sigue siendo no-op |
| `msync` | 26 | exige exactamente uno de `MS_SYNC`/`MS_ASYNC`, rechaza bits desconocidos y dirección no alineada, acepta `MS_INVALIDATE` sin invalidar páginas pinneadas y hace writeback síncrono de los rangos sucios `MAP_SHARED`; el rango bajo es no-op; rango alto no cubierto `-ENOMEM` |
| `brk` | 12 | `0` devuelve el break actual; crece mapeando páginas zeroed; si no cabe devuelve el break actual sin error; decrecer desmapea y libera las páginas completamente por encima del nuevo break |
| `getdents` | 78 | `struct linux_dirent` (cabecera 18 bytes, nombre NUL alineado a 8) empaquetado en `abi-linux/src/dispatch/fs/io.rs` desde el mismo offset que `getdents64` |
| `getdents64` | 217 | `linux_dirent64` empaquetado en `abi-linux/src/dispatch/fs/io.rs` desde el offset del fichero |
| `fcntl` | 72 | `F_GETFD`/`F_SETFD` modelan `FD_CLOEXEC`; `F_DUPFD`/`F_DUPFD_CLOEXEC` duplican desde `arg`; `F_GETFL`/`F_SETFL` consultan y fijan `O_NONBLOCK` en pipes, PTY, eventfd, sockets de red, consola y ficheros regulares (el flag vive en la descripción abierta y se comparte por `dup`/`fork`); `F_SETLK`/`F_SETLKW`/`F_GETLK` (5/6/7) y `F_OFD_GETLK`/`F_OFD_SETLK`/`F_OFD_SETLKW` (36/37/38) validan fd y `struct flock` (32 bytes) y `*_GETLK` responde `F_UNLCK` (sin tabla de conflictos todavía); `systemd-sysusers` usa las variantes OFD para `/etc/.pwd.lock`; fd cerrado `-EBADF`; resto `-EINVAL` |
| `flock` | 73 | advisory lock por open-file-description: `LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB` opcional; la clave es estable por inodo (`cache_id`, `filesystem_id + ino` en 9P o dominio sintético por montaje en devtmpfs/procfs/sysfs/overlay, sin colisiones entre filesystems) y el owner vive en el `FileObject`, `CharObject` o extremo de FIFO, así que `dup`/`fork` lo comparten y dos `open` separados compiten; un conflicto sin `LOCK_NB` duerme con `Pending::Flock` y se reintenta al liberar; `LOCK_UN` o el cierre del último duplicado libera; están soportados ficheros, nodos de carácter como `/dev/console` y FIFOs; pipes anónimos/sockets/eventfd/epoll/PTY devuelven `-EINVAL`; conflicto con `LOCK_NB` `-EAGAIN`; la conversión `SH`/`EX` del mismo owner actualiza el modo |
| `poll` | 7 | `nfds <= 1024`; valida el array de `pollfd` (8 bytes) y consulta `fd_poll`: consola lista en la dirección permitida, ficheros en `POLLIN`/`POLLOUT`, pipes según datos/espacio/EOF/peer cerrado (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), eventfd con `POLLIN` si el contador no es cero y `POLLOUT` si no está lleno, fd epoll `POLLIN` mientras tenga intereses listos (anidamiento), fd cerrado `POLLNVAL`, fd negativo ignorado; `timeout` en ms redondeado a ticks nominales (`0` sondeo, negativo infinito); si no hay nadie listo duerme con `Pending::Poll`; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `ppoll` | 271 | como `poll` pero el timeout es `timespec` (nulo = infinito, `tv_nsec` fuera de rango `-EINVAL`); un puntero `sigmask` no nulo instala esa máscara durante la espera (`begin_wait_sigmask`), se restaura al volver o al entregar el handler, y una señal entregable cancela con `-EINTR` |
| `epoll_create1` | 291 | crea un `FdObject::Epoll` compartido por `dup`/`fork`; solo acepta `EPOLL_CLOEXEC` (0o2000000), otro flag `-EINVAL`; devuelve el fd |
| `epoll_ctl` | 233 | `ADD`/`DEL`/`MOD` sobre intereses `(fd, events, data, token)` con estado por registro (`EPOLLET`/`EPOLLONESHOT`, `edge_seen`, `last_revents`, `last_counter`); si el fd se cerró y su número se reutilizó, el interés viejo se purga antes de aplicar la operación (un `ADD` nuevo sobrescribe, `DEL`/`MOD` dan `-ENOENT`); evento `epoll_event` packed de 12 bytes; `EPOLLET` (0x80000000) se rearma al perder readiness o con `MOD`; `EPOLLONESHOT` (0x40000000) desarma hasta `MOD`; el contador de pipe/eventfd distingue actividad nueva; acepta eventfd/timerfd/sockets/inotify/eventos anidados y rechaza ficheros regulares con `-EPERM` salvo mountinfo/hostname; la consulta de readiness de un epoll anidado no consume el borde de mountinfo; fd cerrado `-EBADF`, duplicado vivo `-EEXIST`, ausente `-ENOENT`, operación inválida `-EINVAL` |
| `epoll_wait`/`epoll_pwait` | 232/281 | `maxevents` 1..=1024; recoge los intereses listos y descarta fds cerrados o con token distinto; con `EPOLLET` entrega solo borde nuevo (transición/contador) y con `EPOLLONESHOT` salta el interés desarmado; escribe `epoll_event` packed; si no hay ninguno duerme con `Pending::Epoll` y el timeout en ms (o `timespec` en `pwait`); `-EINVAL`/`-EFAULT`/`-EINTR` |
| `clock_gettime` | 228 | REALTIME(0), MONOTONIC(1), PROCESS/THREAD_CPUTIME(2/3), MONOTONIC_RAW(4), COARSE(5/6) y BOOTTIME(7); lee `arch::monotonic_nanos()` calibrado (TSC; fallback ticks) y escribe `Timespec` con nanosegundos; clockid desconocido `-EINVAL`, puntero inválido `-EFAULT` |
| `clock_getres` | 229 | periodo del TSC calibrado (1 ns típico) o un tick nominal de 10 ms en el fallback; `*_COARSE` 1 ms |
| `gettimeofday` | 96 | escribe `Timeval` con el reloj REALTIME (epoch RTC + monótono calibrado); timezone ignorada |
| `time` | 201 | devuelve los segundos REALTIME (epoch RTC + monótono calibrado) y, si `tloc != NULL`, los escribe como `i64` |
| `nanosleep`/`clock_nanosleep` | 35/230 | duermen con deadline monótono sobre `Pending::Poll` vacío; `TIMER_ABSTIME` convierte desde el reloj pedido; `EINTR` y el restante se escriben al volver del handler; `timespec` inválido `-EINVAL`, valor 0 devuelve 0 |
| `timer_create`..`timer_delete` | 222-226 | timers POSIX por tgid (tabla de 64): `SIGEV_SIGNAL`/`SIGEV_NONE`/`SIGEV_THREAD_ID`, sigevent por defecto `SIGALRM`, `timer_t` de 32 bits, `TIMER_ABSTIME`, rearme periódico, overrun e `SI_TIMER`; `SIGEV_THREAD` `-EINVAL` |
| `ioperm`/`get_mempolicy` | 173/239 | `ioperm` valida el rango y devuelve `-EPERM` (sin bitmap de E/S); `get_mempolicy` acepta `MPOL_F_NODE`/`MPOL_F_ADDR`/`MPOL_F_MEMS_ALLOWED` y publica `MPOL_DEFAULT` con máscara de un nodo |
| `getitimer`/`setitimer`/`alarm` | 36/38/37 | `ITIMER_REAL` por PID con deadline en nanosegundos monótonos del reloj calibrado; `alarm` reutiliza el timer y devuelve segundos restantes redondeados hacia arriba; `setitimer`/`getitimer` usan `struct itimerval` con dos `timeval` en microsegundos (no `timespec`), validan punteros y soportan intervalo; `ITIMER_VIRTUAL`/`ITIMER_PROF` `-EINVAL`; al vencer se encola `SIGALRM` en el hook de timer y en el bucle idle; el periodo real de tick LAPIC se calibra una vez contra el TSC para convertir deadlines |
| `getpriority`/`setpriority` | 140/141 | validan `which` (`PRIO_PROCESS`/`PRIO_PGRP`/`PRIO_USER`), `who` (`0` = llamador) y nice `-20..=19`; `getpriority` devuelve `20 - nice` (20 por defecto); el nice se traduce a nivel neutral por PID (`abi-linux/src/dispatch/process/priority.rs`) que heredan `fork`/`clone_thread`, y el hook `set_priority_weight_hook` instala la tabla CFS Linux en el scheduler de services; permisos Linux con `CAP_SYS_NICE` para otro usuario o bajar el nice (`-EPERM`/`-EACCES`) |
| `vhangup` | 153 | devuelve 0 como no-op controlado (la consola serie no se cuelga; systemd usa `TIOCVHANGUP`) |
| `keyctl` | 250 | stub de keyrings: `KEYCTL_GET_KEYRING_ID`/`JOIN_SESSION_KEYRING` y `REVOKE`/`LINK` devuelven 0 (sin keyring real) y el resto `-ENOSYS` |
| `openat` | 257 | `AT_FDCWD` o un `dirfd` de directorio real; una ruta absoluta ignora el descriptor; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; valida flags y modo antes de copiar la ruta |
| `getpid`/`gettid` | 39/186 | PID del proceso actual |
| `getppid` | 110 | PPID del proceso actual (0 para PID 1) |
| `getuid`/`geteuid`/`getgid`/`getegid` | 102/107/104/108 | leen las credenciales del slot actual (`0` antes de `process::init`); `fork`/`CLONE_THREAD` copian la credencial del padre |
| `getresuid`/`getresgid` | 118/120 | escriben tres `u32` con los IDs real/efectivo/salvado; cualquier puntero inválido `-EFAULT` |
| `setuid`/`setgid` | 105/106 | con `euid == 0`/`CAP_SETUID` o `CAP_SETGID` fijan real/efectivo/salvado (y `fsuid`/`fsgid`); sin privilegio solo si el ID coincide con real/efectivo/salvado; `-EPERM` si no; `0xFFFF_FFFF` `-EINVAL` |
| `setreuid`/`setregid`/`setresuid`/`setresgid` | 113/114/117/119 | `-1` deja el ID intacto; con privilegio aceptan cualquier ID; sin privilegio exigen que cada ID nuevo esté entre los actuales; `setre*` actualizan el salvado según Linux; `-EPERM` si no |
| `setgroups`/`getgroups` | 116/115 | `setgroups` exige `CAP_SETGID` o `euid == 0`, limita la lista a `MAX_GROUPS = 32` (`-EINVAL` si no cabe) y copia `u32` LE (`-EFAULT`); `getgroups` con `size == 0` devuelve la cuenta, `size < ngroups` `-EINVAL` y un buffer inválido `-EFAULT` |
| `capget`/`capset` | 125/126 | versiones 1 (`0x1998_0330`, una entrada), 2 (`0x2007_1026`) y 3 (`0x2008_0522`, dos `CapUserData` de 12 bytes); `capget` resuelve PID 0/actual al slot llamante y otro PID con `credentials_of` (sin mediación de permisos, documentado), escribe tantas entradas como pida la versión (v1 no toca la segunda), no reescribe el header en éxito, devuelve 0 con `data == NULL`, y con versión desconocida escribe de vuelta `LINUX_CAPABILITY_VERSION_3` en `version` (preservando `pid`; `EFAULT` si falla) antes de `-EINVAL`; `capset` lee 1 o 2 entradas según versión (v1 deja la palabra alta a 0), exige effective ⊆ permitted, permitted ⊆ old.permitted y ⊆ bounding, restringe inheritable a `old.inheritable \| old.permitted` sin `CAP_SETPCAP` y a `old.inheritable \| old.bounding` siempre, permite activar effective desde permitted, escribe solo el llamante (`-EPERM`/`-ESRCH` para otro PID) y limpia el ambient fuera de permitted ∩ inheritable; puntero inválido `-EFAULT`, bits > `CAP_LAST_CAP` truncados |
| `setfsuid`/`setfsgid` | 122/123 | devuelven siempre el `fsuid`/`fsgid` anterior; cambian solo con `euid == 0`/`CAP_SET*` o si el ID coincide con real/efectivo/salvado/fs actual; nunca fallan por permisos |
| `uname` | 63 | rellena `struct utsname` con `abi_linux::identity` (identidad de producto reexportada de `kavrion-abi` más `SYSNAME="Linux"`): `SYSNAME="Linux"`, nodename/domainname del namespace UTS actual (por defecto `kavrion` y `(none)`), `RELEASE="0.1.0-kavrion"`, `VERSION="#1 Kavrion 0.1.0"` y `MACHINE="x86_64"`; puntero inválido `-EFAULT`. La identidad de `/proc` se instala desde `repos/abi-linux/src/linux_views/` con `ProcIdentity`/`set_proc_identity` (`ostype` `Kavrion` en nativo y `Linux` en compat) |
| `sysinfo` | 99 | `struct sysinfo` x86_64 de 112 bytes con offsets verificados: uptime en segundos del reloj monótono calibrado, `totalram`/`freeram` del frame allocator, `sharedram` de los bytes del page cache, `procs` del snapshot de procesos y `mem_unit = 1`; `loads`, swap, high y buffer quedan a 0; puntero nulo o corto `-EFAULT` |
| `getrusage` | 98 | `(who, usage)`: acepta `RUSAGE_SELF` (0), `RUSAGE_CHILDREN` (-1) y `RUSAGE_THREAD` (1); el resto `-EINVAL`; escribe el `struct rusage` de 144 bytes con `ru_utime`/`ru_stime` (`timeval` en microsegundos) desde la contabilidad de CPU por proceso y el resto de contadores a cero; `RUSAGE_CHILDREN` queda a cero; puntero inválido `-EFAULT` |
| `syslog` | 103 | `(type, bufp, len)`: `OPEN`/`CLOSE` no-op; `READ_ALL` copia el texto del ring del kernel, `READ` devuelve una línea con cursor global, `READ_CLEAR`/`CLEAR` vacían el ring con `CAP_SYSLOG`, `SIZE_UNREAD`/`SIZE_BUFFER` informan tamaños y `CONSOLE_OFF`/`ON`/`LEVEL` validan el nivel 1..=8 con `CAP_SYSLOG`; lectura permitida con `dmesg_restrict=0` por defecto; tipo desconocido `-EINVAL`, búfer inválido `-EFAULT` |
| `sched_get_priority_max`/`min` | 146/147 | `SCHED_OTHER`/`BATCH`/`IDLE`/`DEADLINE`/`EXT` -> `0`; `SCHED_FIFO`/`RR` -> `99`/`1`; política desconocida `-EINVAL` |
| `prctl` | 157 | `PR_GET_DUMPABLE` (3) devuelve 1; `PR_SET_NAME` (15), `PR_SET_DUMPABLE` (4), `PR_SET_NO_NEW_PRIVS` (38), `PR_SET_PDEATHSIG` (1) y `PR_SET_CHILD_SUBREAPER` (36) devuelven 0 sin leer punteros; `PR_SET`/`GET_KEEPCAPS` (8/9), `PR_SET`/`GET_SECUREBITS` (28/27, no se pueden limpiar los `*_LOCKED`), `PR_CAPBSET_READ`/`DROP` (23/24) y `PR_CAP_AMBIENT` (47: `IS_SET`, `RAISE`, `LOWER`, `CLEAR_ALL`); el resto `-EINVAL`; las opciones de credenciales sin tabla de procesos `-EAGAIN` |
| `arch_prctl` | 158 | `ARCH_SET_FS`/`ARCH_GET_FS`; GS no soportado (`-EINVAL`); puntero de `GET_FS` inválido `-EFAULT` |
| `set_tid_address` | 218 | PID actual (no lee el puntero) |
| `set_robust_list` | 273 | guarda `head`/`len` en el proceso; `len` debe ser 24 (si no `-EINVAL`), `head == 0` permitido y un `head` no nulo debe caber en la ventana de usuario (`-EFAULT`); no recorre la lista al salir |
| `get_robust_list` | 274 | devuelve `head`/`len` del proceso actual (`pid == 0` o su PID); cualquier otro PID `-ESRCH`; escribe dos `u64` LE y valida ambos punteros antes de escribir (`-EFAULT`) |
| `getrandom` | 318 | usa `virtio_rng::fill_random` si el dispositivo está disponible y, si no, xorshift64* sembrado con TSC/PID/puntero; `len == 0` 0; acepta `GRND_NONBLOCK` (1), `GRND_RANDOM` (2) y `GRND_INSECURE` (4) porque el PRNG de respaldo siempre tiene entropía; bits desconocidos `-EINVAL`; buffer inválido `-EFAULT` |
| `umask` | 95 | guarda la máscara u32 del proceso y devuelve la anterior; el servicio neutral arranca con `DEFAULT_UMASK = 0` y el perfil Linux instala `0o022` con `set_default_umask` en `abi-linux/src/dispatch/process/exec/mod.rs`; la creación de inodos aplica la máscara en `abi-linux/src/dispatch/fs/mod.rs` (`open(O_CREAT)`/`creat`, `mkdir`/`mkdirat`, `mknod`/`mknodat`, solo bits rwx) y no a `chmod` |
| `rt_sigaction` | 13 | `sig` 1..=64 y `sigsetsize == 8`; lee el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8, `restorer`@16, `mask`@24), escribe el anterior en `oldact` y guarda la acción por proceso/slot; `SIGKILL`/`SIGSTOP` no capturables (`-EINVAL` si `handler > SIG_IGN`); `-EFAULT`/`-EAGAIN` |
| `rt_sigprocmask` | 14 | `how` 0/1/2 (BLOCK/UNBLOCK/SETMASK) y `sigsetsize == 8`; aplica `set` u64, escribe `oldset` y devuelve la máscara anterior; `SIGKILL` no se puede bloquear (se limpia el bit); `-EINVAL`/`-EFAULT` |
| `rt_sigpending` | 127 | escribe `pending & !blocked` (máscara u64 de señales 1..=64); puntero inválido `-EFAULT` |
| `rt_sigsuspend` | 130 | `sigsetsize == 8`; lee `mask` (o 0 si es nulo), guarda la máscara anterior, instala la nueva y marca `in_sigsuspend`; si hay cualquier señal entregable pendiente devuelve 0 sin dormir; si no, marca el proceso `Blocked` y devuelve 0 (el hook guarda el frame y cambia); `-EINVAL`/`-EFAULT` |
| `rt_sigreturn` | 15 | restaura el frame y la máscara guardados por `signals::deliver` (cualquier señal); acepta pila baja o región alta; valida el magic en `user_rsp+176`, los selectores ring 3 y RIP/RSP dentro de la ventana baja o alta; devuelve el `rax` guardado o `-EFAULT` si el frame o el magic no son válidos |
| `kill` | 62 | `sig == 0`: comprueba existencia (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = pgrp `-pid`); `1..=64`: pending en todos los destinos y despierta un `Blocked` que no bloquee la señal; `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` paran el grupo y `SIGCONT` lo reanuda; `SIGKILL` despierta grupos parados para poder terminarlos; `-ESRCH`/`-EINVAL` |
| `tgkill` | 234 | `tgid` debe existir y `tid` puede ser cualquier hilo del grupo; `sig == 0` comprueba existencia; `1..=64` encola solo en ese hilo; la entrega del hook aplica las mismas reglas de stop/reanudación; `-ESRCH`/`-EINVAL` |
| `getpgrp` | 111 | `pgid` del proceso actual |
| `getpgid` | 121 | `pgid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `setpgid` | 109 | mueve el actual o un hijo directo a un grupo de la misma sesión; `pgid == 0` usa el PID objetivo; repetir el mismo `pgid` es no-op; líder de sesión/grupo inexistente `-EPERM`; PID desconocido `-ESRCH` (simplificación: un hijo que hizo `execve` aún puede moverse) |
| `setsid` | 112 | crea sesión con `pgid = sid = pid`, limpia su terminal de control y falla con `-EPERM` si ya es líder (`pgid == pid`) |
| `getsid` | 124 | `sid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `vfork` | 58 | igual que `fork`; `clone`/`clone3` con `CLONE_VFORK` sí suspenden al padre con `Pending::Vfork` hasta el `execve`/exit del hijo |
| `clone` | 56 | sin `CLONE_THREAD` se sirve con `fork`; `CLONE_NEWUTS` crea un hijo con un namespace UTS nuevo copiado del padre (exige `CAP_SYS_ADMIN`); `CLONE_THREAD|CLONE_VM` crea un hilo con slot líder, pila/TLS propios y `ptid`/`ctid`; otros flags de namespace `-EINVAL` |
| `clone3` | 435 | `struct clone_args` VER0/VER1/VER2 (64/80/88); despacha al `clone`/`fork` existente; `CLONE_NEWUTS` se admite en el camino de fork (`CAP_SYS_ADMIN`; prohibido con `CLONE_THREAD`), mientras `CLONE_NEWNS` y otros namespaces, `set_tid_size`, `cgroup`/`CLONE_INTO_CGROUP`, `stack_size` sin `stack` y `exit_signal > 64` `-EINVAL` (el fork sigue notificando con `SIGCHLD`); `CLONE_PIDFD` publica un pidfd `O_CLOEXEC` como `int` en `args.pidfd`; los flags de TLS/TID solo aplican con `CLONE_THREAD` |
| `fork` | 57 | clona el address space; 0 en el hijo, PID en el padre; tabla llena `-ENOMEM` (no `-EAGAIN` por falta de slot) |
| `execve` | 59 | busca el programa en el initramfs, clona/carga el address space y reinicia el frame; acepta hasta 128 `argv` y 256 `envp` con cadenas de hasta 4096 bytes; errores: `-ENOENT`, `-EACCES`, `-ENOEXEC`, `-E2BIG`, `-ENOMEM`, `-EFAULT` |
| `futex` | 202 | `FUTEX_WAIT`/`WAIT_BITSET`/`WAKE`/`WAKE_BITSET` con o sin `FUTEX_PRIVATE_FLAG` y operaciones PI `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`; el dominio es `(tgid, uaddr)`, compartido por los hilos del proceso. `WAIT` compara el `u32`, devuelve `-EAGAIN` si cambió, bloquea con `Pending::Futex` y acepta timeout relativo con `-ETIMEDOUT`; `WAIT_BITSET` exige `val3 != 0` y usa deadline absoluto monótono o realtime; `WAKE` despierta hasta `val`; `LOCK_PI` guarda el TID del propietario y en contienda bloquea con `FUTEX_WAITERS`, `UNLOCK_PI` valida el propietario (`EPERM` si no) y transfiere la propiedad al primer waiter (sonda de glibc incluida), `TRYLOCK_PI` devuelve `EAGAIN` si está tomado y `EDEADLK` si ya es del llamante. `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD` y las operaciones PI de condvar siguen `-ENOSYS`; sin futex compartido entre procesos distintos |
| `wait4` | 61 | `pid > 0` exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador y `pid < -1` el grupo `-pid`; cosecha un zombie y escribe el wait status POSIX ya codificado (`(exit & 0xff) << 8` o señal + `0x80` core); con `WUNTRACED` reporta un hijo `Stopped` sin cosecharlo (`señal << 8 \| 0x7f`) y con `WCONTINUED` reporta `0xffff` una vez por reanudación; con hijos vivos y `WNOHANG` devuelve 0; sin `WNOHANG` marca el proceso `Blocked` con `Pending::Wait` y devuelve 0 (el hook completa con el PID en el siguiente evento); `-ECHILD` sin hijos, `-EFAULT` si el puntero de estado no es escribible; `rusage` se ignora |
| `sched_yield` | 24 | avanza el `vruntime` del actual un quantum (`advance(vruntime, 1, weight)`) y devuelve 0; el hook de salida elige al mínimo |
| `exit`/`exit_group` | 60/231 | `exit` de un hilo libera su slot; `exit` de proceso/`exit_group` deja el líder zombie, cierra fds una vez y libera el root; PID 1 reporta el estado una vez |
| resto | | `-ENOSYS`; log único `kernel: enosys <nr>` para 0..=511 |


## Log del kernel y /proc nuevos

`repos/services/src/console/klog.rs` captura las líneas completas con prefijo `kernel:` que
pasan por `KernelConsole` en un ring fijo de 256 registros de hasta 256 bytes
(sin asignaciones en la ruta de consola) con timestamp monótono y secuencia.
Expone el formato Linux `priority,seq,usec,flags;mensaje` en `/dev/kmsg`
(`character device 1:11` registrado por `abi-linux/src/linux_views/kmsg.rs` al
instalar las vistas Linux, con cursor y escritura `O_NONBLOCK` para journald;
el payload omite el prefijo `kernel: `
para que journald lo añada una sola vez como `SYSLOG_IDENTIFIER=kernel`, y
`/proc/kmsg` (0400 root)/`syslog(2)` (103) restituyen ese prefijo en texto plano. `/proc/loadavg` existe con `0.00 0.00 0.00 running/total last_pid`
derivado del snapshot de procesos; `/proc/<pid>/stat` publica `utime`/`stime` en
ticks `USER_HZ=100` desde nanosegundos acumulados por la CPU (ticks de timer en
modo usuario y tiempo de dispatch de syscalls en modo kernel). Límites: las líneas
de usuarios en `/dev/console` no se registran; `/proc/kmsg` es una foto no
destructiva; el log no persiste entre reinicios y no hay `dmesg_restrict`
configurable.

## Syscalls de F6

Añadidos a la tabla: 77 `ftruncate`, 247 `waitid`, 253 `inotify_init`,
443 `quotactl_fd` (`abi-linux` define `nr::QUOTACTL_FD` y el módulo `quota`),
254 `inotify_add_watch`, 255 `inotify_rm_watch`, 294 `inotify_init1`,
319 `memfd_create`, y 1033/1034 `F_ADD_SEALS`/`F_GET_SEALS` en `fcntl`.
El bloque wave-1 añade 25 `mremap`, 81 `fchdir`, 251/252 `ioprio_set`/
`ioprio_get`, 275 `splice`, el estado edge/oneshot de epoll y el inotify real
por identidad `(fs_key, ino)` con `DELETE_SELF`/`MOVE_SELF`/`UNMOUNT`/
`IN_ONESHOT`/`Q_OVERFLOW` (sin `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`).
Las oleadas de seguridad/escritorio añaden `open_tree`/`mount_setattr`/`fspick`
(este último `-EOPNOTSUPP`), `unshare`/`setns` de montaje, `seccomp`, permisos
VFS DAC, file capabilities, `statfs`/`fstatfs`, `faccessat2`, `fchmodat2`,
`rt_sigtimedwait` y `kcmp`.
`recvmsg` (47), `sendmsg` (46) y `sendmmsg` (307) están cableados en
`syscall/mod.rs` para todas las familias y comparten iovecs/control; `sendmmsg`
recorre lotes de `mmsghdr` y `sendmsg` de stream grande respeta la capacidad
del canal con escritura parcial; `recvmsg` añade `SCM_CREDENTIALS` en
netlink/AF_UNIX con `SO_PASSCRED` y cmsgs de timestamp (`SO_TIMESTAMP(_NEW)`,
`SO_TIMESTAMPNS(_NEW)`, `SO_TIMESTAMPING(_NEW)`). Los uevent del kernel salen
del grupo 1 con pid 0 y credenciales 0/0/0, el grupo 2 es el multicast de udev
usuario-usuario y los writes a `/sys/.../uevent` se reenvían por el hook de
`repos/abi-linux/src/dispatch/net/netlink/uevent.rs`. `setsockopt`/`getsockopt` cubren `SO_TIMESTAMP*`,
`SO_TIMESTAMPING*`, `SO_PASSRIGHTS`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` y
`SOL_NETLINK` ADD/DROP/LIST_MEMBERSHIPS y booleanas; `NETLINK_ROUTE` cubre rutas/vecinos con multicast y `NETLINK_GENERIC` un controlador mínimo. `sendmsg`/`recvmsg` AF_UNIX cubren
datagramas y streams con `SCM_RIGHTS` (referencia compartida, instalación en el
receptor de la misma referencia `FdObject` compartida con `fd_install_shared` (sin slots ocultos) aunque emisor y
receptor estén en slots distintos, `MSG_CMSG_CLOEXEC` y cierre de los no
entregados) además de las opciones de buffer, `SO_PEERCRED`, `SO_PEERGROUPS`,
`SO_PASSPIDFD` y los sockets ICMP ping/raw.
